<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Alexander Mäule <info@software-by-design.de>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\VaultCheck\Service;

use OCA\VaultCheck\Db\ItemEntity;
use OCA\VaultCheck\Db\ItemMapper;
use OCA\VaultCheck\Exception\VaultException;

/**
 * Personal-zone item store (VC-02).
 *
 * - POST is idempotent on item_id: a replay returns the existing row.
 * - PUT is CAS on base_version (409 version_conflict for the loser).
 * - Foreign and missing ids are indistinguishable (uniform 404 not_found).
 * - Ciphertext cap 64 KiB on the stored envelope string; 10k active-item
 *   quota per user.
 * - DELETE writes a tombstone (hard-purged after 90 d by RetentionPurgeJob).
 */
class ItemService
{
	public const MAX_CIPHERTEXT_BYTES = 65536;
	public const QUOTA_ITEMS = 10000;

	public function __construct(
		private readonly ItemMapper $items,
		private readonly AuditService $audit,
		private readonly CursorService $cursor,
		private readonly ?VaultKeyService $vaultKeys = null,
	) {
	}

	/**
	 * Lockdown gate (VC-01): while the vault is frozen, item mutations
	 * require a key-verified session; reads keep serving ciphertext.
	 */
	private function assertMutationAllowed(string $uid, string $sessionId): void
	{
		if ($this->vaultKeys === null) {
			return;
		}
		$vault = $this->vaultKeys->getVault($uid);
		if ($vault !== null && $vault->getLockdownAt() !== null
			&& !$this->vaultKeys->isKeyVerified($uid, $sessionId)) {
			throw new VaultException('lockdown_active', 'Vault is frozen — verify your key to continue', 403);
		}
	}

	/**
	 * @param array<string,mixed> $params {item_id, ciphertext, wrapped_cek}
	 * @return array{item:ItemEntity,replayed:bool}
	 */
	public function create(string $uid, array $params, ?string $ip, string $sessionId = ''): array
	{
		$this->assertMutationAllowed($uid, $sessionId);
		$itemId = self::itemId($params);
		$ciphertext = self::ciphertextField($params, 'ciphertext');
		$wrappedCek = self::ciphertextField($params, 'wrapped_cek', 'wrappedCek');
		VaultKeyService::assertValidEnvelope($ciphertext, 'ciphertext');
		VaultKeyService::assertValidEnvelope($wrappedCek, 'wrapped_cek', VaultKeyService::WRAPPED_KEY_BYTES);

		// ADV-17a: existing-check + quota count + insert run inside one
		// transaction that row-locks the user's vault row, so concurrent
		// creates cannot both pass the 10k quota check (check-then-insert
		// race). The audit record stays outside/after commit, and only
		// for non-replayed creates.
		$result = $this->items->transaction(function () use ($uid, $itemId, $ciphertext, $wrappedCek): array {
			$this->items->lockUserVault($uid);

			$existing = $this->items->findByUidAndItemId($uid, $itemId);
			if ($existing !== null) {
				return ['item' => $existing, 'replayed' => true];
			}
			if ($this->items->countActiveByUid($uid) >= self::QUOTA_ITEMS) {
				throw new VaultException('quota_exceeded', 'Item quota exceeded', 429);
			}
			$now = new \DateTime('now', new \DateTimeZone('UTC'));
			$item = new ItemEntity();
			$item->setItemId($itemId);
			$item->setUid($uid);
			$item->setVersion(1);
			$item->setCiphertext($ciphertext);
			$item->setWrappedCek($wrappedCek);
			$item->setTombstone(0);
			$item->setDeletedAt(null);
			$item->setCreatedAt($now);
			$item->setUpdatedAt($now);
			try {
				$item = $this->items->insert($item);
			} catch (\Throwable $e) {
				// Lost a concurrent-create race on (uid,item_id): the replay
				// path answers with the winner's row, never a second item.
				$winner = $this->items->findByUidAndItemId($uid, $itemId);
				if ($winner !== null) {
					return ['item' => $winner, 'replayed' => true];
				}
				throw $e;
			}
			return ['item' => $item, 'replayed' => false];
		});
		if (!$result['replayed']) {
			$this->audit->record($uid, 'item_create', $itemId, $ip);
		}
		return $result;
	}

	/**
	 * @param array<string,mixed> $params {base_version, ciphertext?, wrapped_cek?}
	 */
	public function update(string $uid, string $itemId, array $params, ?string $ip, string $sessionId = ''): ItemEntity
	{
		$this->assertMutationAllowed($uid, $sessionId);
		$item = $this->items->findByUidAndItemId($uid, $itemId);
		if ($item === null || (int)$item->getTombstone() === 1) {
			throw new VaultException('not_found', 'Item not found', 404);
		}
		[, $baseVersion] = VaultKeyService::pickParam($params, 'base_version', 'baseVersion');
		if (!is_int($baseVersion)) {
			throw new VaultException('validation_failed', 'base_version (int) is required', 422);
		}
		if ($baseVersion !== (int)$item->getVersion()) {
			throw new VaultException('version_conflict', 'Item version conflict — refresh and retry', 409);
		}
		[$hasCipher, $ciphertext] = VaultKeyService::pickParam($params, 'ciphertext');
		if ($hasCipher) {
			if (!is_string($ciphertext)) {
				throw new VaultException('validation_failed', 'Invalid ciphertext', 422);
			}
			self::assertCiphertextSize($ciphertext);
			VaultKeyService::assertValidEnvelope($ciphertext, 'ciphertext');
			$item->setCiphertext($ciphertext);
		}
		[$hasWrap, $wrappedCek] = VaultKeyService::pickParam($params, 'wrapped_cek', 'wrappedCek');
		if ($hasWrap) {
			if (!is_string($wrappedCek)) {
				throw new VaultException('validation_failed', 'Invalid wrapped_cek', 422);
			}
			VaultKeyService::assertValidEnvelope($wrappedCek, 'wrapped_cek', VaultKeyService::WRAPPED_KEY_BYTES);
			$item->setWrappedCek($wrappedCek);
		}
		$expectedVersion = (int)$item->getVersion();
		$item->setVersion($expectedVersion + 1);
		$item->setUpdatedAt(new \DateTime('now', new \DateTimeZone('UTC')));
		if (!$this->items->updateCas($item, $expectedVersion)) {
			// Lost a concurrent PUT/DELETE race — exactly one writer wins.
			throw new VaultException('version_conflict', 'Item version conflict — refresh and retry', 409);
		}
		$this->audit->record($uid, 'item_update', $itemId, $ip);
		return $item;
	}

	public function delete(string $uid, string $itemId, ?string $ip, string $sessionId = ''): ItemEntity
	{
		$this->assertMutationAllowed($uid, $sessionId);
		$item = $this->items->findByUidAndItemId($uid, $itemId);
		if ($item === null) {
			throw new VaultException('not_found', 'Item not found', 404);
		}
		if ((int)$item->getTombstone() === 1) {
			return $item; // idempotent re-delete
		}
		$now = new \DateTime('now', new \DateTimeZone('UTC'));
		$expectedVersion = (int)$item->getVersion();
		$item->setTombstone(1);
		$item->setDeletedAt($now);
		$item->setVersion($expectedVersion + 1);
		$item->setUpdatedAt($now);
		if (!$this->items->updateCas($item, $expectedVersion)) {
			// Lost one CAS race: reload once and retry the CAS once
			// against the fresh version (a concurrent PUT bumped it).
			$fresh = $this->items->findByUidAndItemId($uid, $itemId);
			if ($fresh === null) {
				throw new VaultException('not_found', 'Item not found', 404);
			}
			if ((int)$fresh->getTombstone() === 1) {
				return $fresh; // a concurrent delete won — same outcome
			}
			$retryVersion = (int)$fresh->getVersion();
			$fresh->setTombstone(1);
			$fresh->setDeletedAt($now);
			$fresh->setVersion($retryVersion + 1);
			$fresh->setUpdatedAt($now);
			if (!$this->items->updateCas($fresh, $retryVersion)) {
				throw new VaultException('version_conflict', 'Item version conflict — refresh and retry', 409);
			}
			$this->audit->record($uid, 'item_delete', $itemId, $ip);
			return $fresh;
		}
		$this->audit->record($uid, 'item_delete', $itemId, $ip);
		return $item;
	}

	/**
	 * Delta stream. No cursor → full stream. Valid cursor → rows after it.
	 * Forged/foreign cursor → full stream with sync_reset:true (restart).
	 *
	 * @return array{items:list<ItemEntity>,next_cursor:?string,sync_reset:bool}
	 */
	public function list(string $uid, ?string $since): array
	{
		if ($since === null || $since === '') {
			$items = $this->items->findAllForUser($uid);
			return [
				'items' => $items,
				'next_cursor' => $this->nextCursor($uid, $items, null),
				'sync_reset' => false,
			];
		}
		$payload = $this->cursor->decode($since, $uid);
		if ($payload === null) {
			$items = $this->items->findAllForUser($uid);
			return [
				'items' => $items,
				'next_cursor' => $this->nextCursor($uid, $items, null),
				'sync_reset' => true,
			];
		}
		$items = $this->items->findSince($uid, $payload['ts'], $payload['id']);
		return [
			'items' => $items,
			'next_cursor' => $this->nextCursor($uid, $items, $since),
			'sync_reset' => false,
		];
	}

	/** @param list<ItemEntity> $items */
	private function nextCursor(string $uid, array $items, ?string $fallback): ?string
	{
		if ($items === []) {
			return $fallback;
		}
		$last = $items[count($items) - 1];
		return $this->cursor->encode($uid, $last->getUpdatedAt(), (int)$last->getId());
	}

	public function eraseUser(string $uid): void
	{
		$this->items->deleteByUid($uid);
	}

	// ── field validation ──────────────────────────────────────────────────

	/**
	 * ADV-04 intake: item_id is a canonical UUIDv4, enforced at the door.
	 * This also pins the PHP/JS AAD canonicalisation (fixed alphabet, no
	 * slashes/unicode/commas to drift between JSON encoders).
	 *
	 * @param array<string,mixed> $params
	 */
	private static function itemId(array $params): string
	{
		[, $value] = VaultKeyService::pickParam($params, 'item_id', 'itemId');
		if (!is_string($value)
			|| preg_match('/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i', $value) !== 1) {
			throw new VaultException('validation_failed', 'Invalid item_id', 422);
		}
		return $value;
	}

	/** @param array<string,mixed> $params */
	private static function ciphertextField(array $params, string $field, string ...$aliases): string
	{
		[, $value] = VaultKeyService::pickParam($params, $field, ...$aliases);
		if (!is_string($value) || $value === '') {
			throw new VaultException('validation_failed', sprintf('Missing or invalid field: %s', $field), 422);
		}
		if ($field === 'ciphertext') {
			self::assertCiphertextSize($value);
		}
		return $value;
	}

	private static function assertCiphertextSize(string $ciphertext): void
	{
		if (strlen($ciphertext) > self::MAX_CIPHERTEXT_BYTES) {
			throw new VaultException('item_too_large', 'Ciphertext exceeds 64 KiB cap', 413);
		}
		$env = json_decode($ciphertext, true);
		if (is_array($env) && isset($env['c']) && is_string($env['c'])) {
			$raw = VaultKeyService::decodeB64($env['c']);
			if ($raw !== null && strlen($raw) > self::MAX_CIPHERTEXT_BYTES) {
				throw new VaultException('item_too_large', 'Ciphertext exceeds 64 KiB cap', 413);
			}
		}
	}

	/** @return array<string,mixed> wire shape for one item */
	public static function serialize(ItemEntity $item): array
	{
		$fmt = static fn (?\DateTime $dt): ?string => $dt?->format(DATE_ATOM);
		return [
			'item_id' => $item->getItemId(),
			'version' => (int)$item->getVersion(),
			'ciphertext' => $item->getCiphertext(),
			'wrapped_cek' => $item->getWrappedCek(),
			'tombstone' => (int)$item->getTombstone() === 1,
			'deleted_at' => $fmt($item->getDeletedAt()),
			'created_at' => $fmt($item->getCreatedAt()),
			'updated_at' => $fmt($item->getUpdatedAt()),
		];
	}
}
