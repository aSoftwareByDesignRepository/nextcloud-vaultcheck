<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Alexander Mäule <info@software-by-design.de>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\VaultCheck\Service;

use OCA\VaultCheck\Db\ItemEntity;
use OCA\VaultCheck\Db\ItemMapper;
use OCA\VaultCheck\Db\ItemRevEntity;
use OCA\VaultCheck\Db\ItemRevMapper;
use OCA\VaultCheck\Exception\VaultException;
use OCA\VaultCheck\Support\UniqueConflict;

/**
 * Item store (VC-02 personal zone + VC-08 collection zone).
 *
 * - POST is idempotent on item_id (per zone); PUT is CAS on
 *   base_version (409 version_conflict for the loser).
 * - Foreign and missing ids are indistinguishable (uniform 404
 *   not_found); collection viewers attempting writes get 403
 *   insufficient_role (VC-02 AC).
 * - Every PUT/DELETE first writes the prior ciphertext to
 *   vc_item_rev (VC-15, retention 10/item) inside the same
 *   transaction as the CAS update.
 * - DELETE writes a tombstone (hard-purged after 90 d by
 *   RetentionPurgeJob, revisions purged with the parent).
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
		private readonly ?CollectionService $collections = null,
		private readonly ?ItemRevMapper $revisions = null,
		private readonly ?CollectionSeatGate $seatGate = null,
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

	/** @return list<int> collections where uid is an active member */
	private function activeCollectionIds(string $uid): array
	{
		return $this->collections?->activeCollectionIds($uid) ?? [];
	}

	/**
	 * Resolve the item uid may see: own personal row, else a row in a
	 * collection where uid is an active member. $minRole applies to
	 * collection rows only (personal rows are owner-only by resolver).
	 * Anything else is the uniform 404 — no existence oracle (VC-08).
	 */
	private function resolveVisible(string $uid, string $itemId, ?string $minRole = null): ItemEntity
	{
		$personal = $this->items->findByUidAndItemId($uid, $itemId);
		if ($personal !== null) {
			return $personal;
		}
		foreach ($this->activeCollectionIds($uid) as $collId) {
			$item = $this->items->findByCollectionAndItemId($collId, $itemId);
			if ($item !== null) {
				if ($minRole !== null && $this->collections !== null) {
					$role = $this->collections->effectiveRole($collId, $uid);
					if ($role === null || CollectionService::roleRank($role) < CollectionService::roleRank($minRole)) {
						throw new VaultException('insufficient_role', 'Insufficient role for this collection', 403);
					}
				}
				// VC-20.1 seat gate: unseated members see the uniform 404 —
				// a withheld item is indistinguishable from an absent one.
				if ($this->seatGate !== null && !$this->seatGate->access($uid)['allowed']) {
					throw new VaultException('not_found', 'Item not found', 404);
				}
				return $item;
			}
		}
		throw new VaultException('not_found', 'Item not found', 404);
	}

	/** Snapshot the pre-write state as a revision (VC-15). */
	private function saveRevision(ItemEntity $item): void
	{
		if ($this->revisions === null) {
			return;
		}
		$rev = new ItemRevEntity();
		$rev->setCollectionId($item->getCollectionId());
		$rev->setItemId($item->getItemId());
		$rev->setVersion((int)$item->getVersion());
		$rev->setAad((string)json_encode([
			'item_id' => $item->getItemId(),
			'version' => (int)$item->getVersion(),
			'schema' => 1,
		]));
		$rev->setCiphertext($item->getCiphertext());
		$rev->setWrappedCek($item->getWrappedCek());
		$rev->setSavedAt(new \DateTime('now', new \DateTimeZone('UTC')));
		$this->revisions->saveRevision($rev);
	}

	/**
	 * @param array<string,mixed> $params {item_id, ciphertext, wrapped_cek, collection_id?}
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

		// VC-12 request-sourced items: source/untrusted ride as server
		// columns (the client also mirrors them in the plaintext) so
		// the untrusted gate survives every client.
		$itemSource = self::sourceField($params);
		$itemUntrusted = self::untrustedField($params) ? 1 : 0;

		[, $collRaw] = VaultKeyService::pickParam($params, 'collection_id', 'collectionId');
		$collectionId = null;
		if ($collRaw !== null && $collRaw !== '') {
			if (!is_int($collRaw) || $collRaw < 1 || $this->collections === null) {
				throw new VaultException('validation_failed', 'Invalid collection_id', 422);
			}
			$collectionId = $collRaw;
			// Non-members get the uniform 404; viewers 403 (VC-02 AC).
			$this->collections->assertActiveRole($uid, $collectionId, 'editor');
			// VC-20.1: writes into shared zones need a seat (or grace).
			$this->seatGate?->assertWriteAllowed($uid);
		}

		// ADV-17a: existing-check + quota count + insert run inside one
		// transaction that row-locks the author's vault row, so
		// concurrent creates cannot both pass the quota check.
		$result = $this->items->transaction(function () use ($uid, $itemId, $ciphertext, $wrappedCek, $collectionId, $itemSource, $itemUntrusted): array {
			$this->items->lockUserVault($uid);

			$existing = $collectionId === null
				? $this->items->findByUidAndItemId($uid, $itemId)
				: $this->items->findByCollectionAndItemId($collectionId, $itemId);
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
			$item->setCollectionId($collectionId);
			$item->setVersion(1);
			$item->setCiphertext($ciphertext);
			$item->setWrappedCek($wrappedCek);
			$item->setSource($itemSource);
			$item->setUntrusted($itemUntrusted);
			$item->setTombstone(0);
			$item->setDeletedAt(null);
			$item->setCreatedAt($now);
			$item->setUpdatedAt($now);
			$item->setSyncSeq($this->items->nextSyncSeq());
			try {
				$item = $this->items->insert($item);
			} catch (\Throwable $e) {
				// Lost a concurrent-create race on the zone unique index:
				// the replay path answers with the winner's row. Other database
				// failures propagate instead of masquerading as replays.
				if (!UniqueConflict::isUniqueConstraintViolation($e)) {
					throw $e;
				}
				$winner = $collectionId === null
					? $this->items->findByUidAndItemId($uid, $itemId)
					: $this->items->findByCollectionAndItemId($collectionId, $itemId);
				if ($winner !== null) {
					return ['item' => $winner, 'replayed' => true];
				}
				throw new VaultException('item_exists', 'An item with this id already exists in this zone', 409, $e);
			}
			return ['item' => $item, 'replayed' => false];
		});
		if (!$result['replayed']) {
			$this->audit->record($uid, 'item_create', $itemId, $ip);
		}
		return $result;
	}

	/**
	 * CAS update. Optional `collection_id` (int) moves a personal item
	 * into a collection the caller editors (VC-10 quick-share finish);
	 * the client must re-wrap the CEK under the collection key in the
	 * same PUT. Personal→shared only — no silent exfiltration path
	 * back out of a shared zone.
	 *
	 * @param array<string,mixed> $params {base_version, ciphertext?, wrapped_cek?, collection_id?}
	 */
	public function update(string $uid, string $itemId, array $params, ?string $ip, string $sessionId = ''): ItemEntity
	{
		$this->assertMutationAllowed($uid, $sessionId);
		[, $baseVersion] = VaultKeyService::pickParam($params, 'base_version', 'baseVersion');
		if (!is_int($baseVersion)) {
			throw new VaultException('validation_failed', 'base_version (int) is required', 422);
		}

		[$hasMove, $moveRaw] = VaultKeyService::pickParam($params, 'collection_id', 'collectionId');
		$moveTo = null;
		if ($hasMove && $moveRaw !== null && $moveRaw !== '') {
			if (!is_int($moveRaw) || $moveRaw < 1 || $this->collections === null) {
				throw new VaultException('validation_failed', 'Invalid collection_id', 422);
			}
			$moveTo = $moveRaw;
		}

		$item = $this->resolveVisible($uid, $itemId, 'editor');
		if ((int)$item->getTombstone() === 1) {
			throw new VaultException('not_found', 'Item not found', 404);
		}
		if ($moveTo !== null) {
			if ($item->getCollectionId() !== null) {
				throw new VaultException('validation_failed', 'Item already belongs to a collection', 422);
			}
			$this->collections->assertActiveRole($uid, $moveTo, 'editor');
			// VC-20.1: moving into a shared zone needs a seat (or grace).
			$this->seatGate?->assertWriteAllowed($uid);
			[$hasWrap] = VaultKeyService::pickParam($params, 'wrapped_cek', 'wrappedCek');
			if (!$hasWrap) {
				throw new VaultException('validation_failed', 'wrapped_cek is required when moving zones', 422);
			}
		}
		if ($baseVersion !== (int)$item->getVersion()) {
			throw new VaultException('version_conflict', 'Item version conflict — refresh and retry', 409);
		}

		// Revision snapshot = pre-write state (captured before setters).
		$prior = new ItemEntity();
		$prior->setItemId($item->getItemId());
		$prior->setUid($item->getUid());
		$prior->setCollectionId($item->getCollectionId());
		$prior->setVersion((int)$item->getVersion());
		$prior->setCiphertext($item->getCiphertext());
		$prior->setWrappedCek($item->getWrappedCek());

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
		// VC-12 owner-trust action: PUT {untrusted:false} clears the
		// request-origin flag (role gate already enforced above via
		// resolveVisible editor). Source itself is immutable here.
		$untrustedVal = self::untrustedField($params, $hasUntrustedParam);
		if ($hasUntrustedParam) {
			$item->setUntrusted($untrustedVal ? 1 : 0);
		}
		if ($moveTo !== null) {
			$item->setCollectionId($moveTo);
		}

		$expectedVersion = (int)$item->getVersion();
		$item->setVersion($expectedVersion + 1);
		$this->items->transaction(function () use ($item, $expectedVersion, $prior): void {
			// Stamp inside the transaction (Atlas Lens 1): updated_at is
			// wall-clock decoration; sync_seq is the commit-order truth.
			$item->setUpdatedAt(new \DateTime('now', new \DateTimeZone('UTC')));
			$item->setSyncSeq($this->items->nextSyncSeq());
			$this->saveRevision($prior);
			try {
				$casOk = $this->items->updateCas($item, $expectedVersion);
			} catch (\Throwable $e) {
				if (UniqueConflict::isUniqueConstraintViolation($e)) {
					throw new VaultException('item_exists', 'An item with this id already exists in the target zone', 409, $e);
				}
				throw $e;
			}
			if (!$casOk) {
				throw new VaultException('version_conflict', 'Item version conflict — refresh and retry', 409);
			}
		});
		$this->audit->record($uid, 'item_update', $itemId, $ip);
		return $item;
	}

	/**
	 * Owner trust approval for request-sourced items (SEC-13/OC-5):
	 * personal-zone only, untrusted flag cleared. Idempotent.
	 */
	public function trust(string $uid, string $itemId, ?string $ip, string $sessionId = ''): ItemEntity
	{
		$this->assertMutationAllowed($uid, $sessionId);
		$item = $this->resolveVisible($uid, $itemId);
		if ((int)$item->getTombstone() === 1 || $item->getCollectionId() !== null) {
			throw new VaultException('not_found', 'Item not found', 404);
		}
		if ((int)$item->getUntrusted() === 1) {
			$now = new \DateTime('now', new \DateTimeZone('UTC'));
			$this->items->transaction(function () use ($item, $now): void {
				$this->items->clearUntrusted((int)$item->getId(), $now);
			});
			$item->setUntrusted(0);
			$item->setUpdatedAt($now);
			$this->audit->record($uid, 'item_trust', $itemId, $ip);
		}
		return $item;
	}

	public function delete(string $uid, string $itemId, ?string $ip, string $sessionId = ''): ItemEntity
	{
		$this->assertMutationAllowed($uid, $sessionId);
		$item = $this->resolveVisible($uid, $itemId, 'editor');
		if ((int)$item->getTombstone() === 1) {
			return $item; // idempotent re-delete
		}
		$now = new \DateTime('now', new \DateTimeZone('UTC'));
		$prior = clone $item;
		$attempt = function (ItemEntity $row) use ($now, $prior): bool {
			$expected = (int)$row->getVersion();
			$row->setTombstone(1);
			$row->setDeletedAt($now);
			$row->setVersion($expected + 1);
			$row->setUpdatedAt($now);
			$row->setSyncSeq($this->items->nextSyncSeq());
			$prior->setVersion($expected);
			if (!$this->items->updateCas($row, $expected)) {
				return false; // no revision for a write that lost the CAS race
			}
			$this->saveRevision($prior);
			return true;
		};
		$won = $this->items->transaction(fn (): bool => $attempt($item));
		if (!$won) {
			// Lost one CAS race: reload once and retry once (concurrent PUT).
			$fresh = $this->resolveVisible($uid, $itemId, 'editor');
			if ((int)$fresh->getTombstone() === 1) {
				return $fresh; // a concurrent delete won — same outcome
			}
			$prior = clone $fresh;
			$attempt2 = function (ItemEntity $row) use ($now, $prior): bool {
				$expected = (int)$row->getVersion();
				$row->setTombstone(1);
				$row->setDeletedAt($now);
				$row->setVersion($expected + 1);
				$row->setUpdatedAt($now);
				$row->setSyncSeq($this->items->nextSyncSeq());
				$prior->setVersion($expected);
				if (!$this->items->updateCas($row, $expected)) {
					return false; // no revision for a write that lost the CAS race
				}
				$this->saveRevision($prior);
				return true;
			};
			if (!$this->items->transaction(fn (): bool => $attempt2($fresh))) {
				throw new VaultException('version_conflict', 'Item version conflict — refresh and retry', 409);
			}
			$this->audit->record($uid, 'item_delete', $itemId, $ip);
			return $fresh;
		}
		$this->audit->record($uid, 'item_delete', $itemId, $ip);
		return $item;
	}

	/**
	 * Revision list (VC-15): newest first, ciphertext-only. Any active
	 * member (incl. viewer) may read history they can decrypt.
	 *
	 * @return list<array<string,mixed>>
	 */
	public function revisions(string $uid, string $itemId): array
	{
		$item = $this->resolveVisible($uid, $itemId);
		$fmt = static fn (?\DateTime $dt): ?string => $dt?->format(DATE_ATOM);
		return array_map(static fn (ItemRevEntity $r): array => [
			'version' => (int)$r->getVersion(),
			'aad' => $r->getAad(),
			'ciphertext' => $r->getCiphertext(),
			'wrapped_cek' => $r->getWrappedCek(),
			'saved_at' => $fmt($r->getSavedAt()),
		], $this->revisions?->findForItem($item->getCollectionId(), $itemId) ?? []);
	}

	/**
	 * Delta stream over the caller's zones (own personal + active
	 * collections). Membership is re-validated per call (SEC-B05):
	 * a removed member's collection rows vanish from their stream.
	 *
	 * @return array{items:list<ItemEntity>,next_cursor:?string,sync_reset:bool}
	 */
	public function list(string $uid, ?string $since): array
	{
		$collIds = $this->activeCollectionIds($uid);
		$access = $this->seatGate?->access($uid) ?? ['has_seat' => true, 'grace_until' => null, 'allowed' => true];
		$syncReset = false;
		if ($since === null || $since === '') {
			$items = $this->items->findAllVisible($uid, $collIds);
		} else {
			$payload = $this->cursor->decode($since, $uid);
			if ($payload === null) {
				$items = $this->items->findAllVisible($uid, $collIds);
				$syncReset = true;
			} else {
				$items = $this->items->findVisibleSince($uid, $collIds, $payload['seq']);
			}
		}
		// The cursor is a watermark over the FETCHED set — withheld rows are
		// consumed by it (they re-deliver on the post-grant sync_reset, not
		// by pinning the cursor back).
		$nextCursor = $this->nextCursor($uid, $items, $since === '' ? null : $since);
		$withheld = 0;
		if (!$access['allowed']) {
			$visible = [];
			foreach ($items as $item) {
				if ($item->getCollectionId() === null) {
					$visible[] = $item;
				} else {
					$withheld++;
				}
			}
			$items = $visible;
		}
		if ($this->seatGate !== null && $this->seatGate->flipToAllowed($uid, $access['allowed'])) {
			$syncReset = true;
		}
		return [
			'items' => $items,
			'next_cursor' => $nextCursor,
			'sync_reset' => $syncReset,
			'seat' => $this->seatGate?->seatBlock($uid, $collIds, $withheld),
		];
	}

	/** @param list<ItemEntity> $items */
	private function nextCursor(string $uid, array $items, ?string $fallback): ?string
	{
		if ($items === []) {
			return $fallback;
		}
		// Cursor anchors at the highest commit-order sequence seen, not
		// the last row in display order (Atlas Lens 1): a full sync over
		// pre-seq rows (all seq=0) mints seq 0 and no write is skipped.
		$seq = 0;
		foreach ($items as $item) {
			$seq = max($seq, (int)$item->getSyncSeq());
		}
		return $this->cursor->encode($uid, $seq);
	}

	/** Erasure: personal rows + their revisions (shared rows survive). */
	public function eraseUser(string $uid): void
	{
		if ($this->revisions !== null) {
			foreach ($this->items->findAllVisible($uid, []) as $item) {
				$this->revisions->deleteForItem(null, $item->getItemId());
			}
		}
		$this->items->deleteByUid($uid);
	}

	/**
	 * VC-12 item origin: 'vault' (default) or 'request'. Anything else
	 * is a client bug — refuse loudly instead of storing junk state.
	 *
	 * @param array<string,mixed> $params
	 */
	public static function sourceField(array $params): string
	{
		[$has, $value] = VaultKeyService::pickParam($params, 'source');
		if (!$has || $value === null || $value === '') {
			return 'vault';
		}
		if ($value !== 'vault' && $value !== 'request') {
			throw new VaultException('validation_failed', 'Invalid source', 422);
		}
		return $value;
	}

	/**
	 * VC-12 untrusted flag (bool-ish intake). $present reports whether
	 * the field was supplied at all (update-trust semantics).
	 *
	 * @param array<string,mixed> $params
	 */
	public static function untrustedField(array $params, ?bool &$present = null): bool
	{
		[$has, $value] = VaultKeyService::pickParam($params, 'untrusted');
		$present = $has;
		if (!$has) {
			return false;
		}
		if ($value === true || $value === 1 || $value === '1') {
			return true;
		}
		if ($value === false || $value === 0 || $value === '0' || $value === null) {
			return false;
		}
		throw new VaultException('validation_failed', 'Invalid untrusted flag', 422);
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
			'collection_id' => $item->getCollectionId() === null ? null : (int)$item->getCollectionId(),
			'version' => (int)$item->getVersion(),
			'ciphertext' => $item->getCiphertext(),
			'wrapped_cek' => $item->getWrappedCek(),
			'source' => (string)($item->getSource() ?? 'vault'),
			'untrusted' => (int)($item->getUntrusted() ?? 0) === 1,
			'tombstone' => (int)$item->getTombstone() === 1,
			'deleted_at' => $fmt($item->getDeletedAt()),
			'created_at' => $fmt($item->getCreatedAt()),
			'updated_at' => $fmt($item->getUpdatedAt()),
		];
	}
}
