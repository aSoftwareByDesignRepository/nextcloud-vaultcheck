<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Alexander Mäule <info@software-by-design.de>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\VaultCheck\Service;

use OCA\VaultCheck\Db\DmsEntity;
use OCA\VaultCheck\Db\DmsMapper;
use OCA\VaultCheck\Db\HandoverEntity;
use OCA\VaultCheck\Db\HandoverMapper;
use OCA\VaultCheck\Db\ItemMapper;
use OCA\VaultCheck\Exception\VaultException;
use OCA\VaultCheck\Support\UniqueConflict;
use OCP\ICache;
use OCP\IUserManager;
use Psr\Log\LoggerInterface;

/**
 * VC-19 dead man's switch (trusted handover).
 *
 * Aliveness is cryptographic only: last_alive_at advances exclusively
 * via unseal proofs (verifyUnlock hook + POST /vault/alive). Ambient
 * traffic can never refresh it. Mutations require a key-verified
 * session and refuse while the owner's vault is in lockdown — same
 * freeze class as tokens/claims.
 *
 * Release state machine: armed → pending_release (check-in deadline
 * passed; veto window runs) → released (trustee packages claimable).
 * Any proof of life while armed/pending_release re-arms the switch.
 * Released does not roll back on check-in — the owner revokes
 * individual trustee packages instead.
 */
class DmsService
{
	public const STATE_ARMED = 'armed';
	public const STATE_PENDING = 'pending_release';
	public const STATE_RELEASED = 'released';

	public const PKG_SEALED = 'sealed';
	public const PKG_RELEASED = 'released';
	public const PKG_CLAIMED = 'claimed';
	public const PKG_REVOKED = 'revoked';

	public const MIN_CHECKIN_DAYS = 7;
	public const MAX_CHECKIN_DAYS = 365;
	public const MAX_VETO_DAYS = 365;
	public const MAX_TRUSTEES = 20;
	/** sealed_blob JSON upper bound (VMK+recovery key+scoped CKs sealed). */
	public const MAX_SEALED_BLOB_BYTES = 65536;
	private const FETCH_QUOTA_PER_HOUR = 30;

	public function __construct(
		private readonly DmsMapper $dms,
		private readonly HandoverMapper $handovers,
		private readonly ItemMapper $items,
		private readonly VaultKeyService $vaultKeys,
		private readonly CollectionService $collections,
		private readonly AuditService $audit,
		private readonly IUserManager $userManager,
		private readonly LoggerInterface $logger,
		private readonly DmsNotificationService $notify,
		private readonly ICache $cache,
	) {
	}

	private static function now(): \DateTime
	{
		return new \DateTime('now', new \DateTimeZone('UTC'));
	}

	/** First DMS config write: duplicate owner_uid is a deterministic 409, never a raw 500. */
	private function insertDmsRow(DmsEntity $row): DmsEntity
	{
		try {
			return $this->dms->insert($row);
		} catch (\Throwable $e) {
			if (UniqueConflict::isUniqueConstraintViolation($e)) {
				throw new VaultException('dms_config_conflict', 'Dead man\'s switch config conflict — refresh and retry', 409, $e);
			}
			throw $e;
		}
	}

	/** owner_uid is immutable; translate residual unique collisions to the write contract. */
	private function updateDmsRow(DmsEntity $row): DmsEntity
	{
		try {
			return $this->dms->update($row);
		} catch (\Throwable $e) {
			if (UniqueConflict::isUniqueConstraintViolation($e)) {
				throw new VaultException('dms_config_conflict', 'Dead man\'s switch config conflict — refresh and retry', 409, $e);
			}
			throw $e;
		}
	}

	/** Trustee package natural-key collisions are deterministic conflicts. */
	private function insertHandoverRow(HandoverEntity $row): HandoverEntity
	{
		try {
			return $this->handovers->insert($row);
		} catch (\Throwable $e) {
			if (UniqueConflict::isUniqueConstraintViolation($e)) {
				throw new VaultException('handover_conflict', 'Trustee package conflict — refresh and retry', 409, $e);
			}
			throw $e;
		}
	}

	/** handover immutable-key residual collisions use the same stable write contract. */
	private function updateHandoverRow(HandoverEntity $row): HandoverEntity
	{
		try {
			return $this->handovers->update($row);
		} catch (\Throwable $e) {
			if (UniqueConflict::isUniqueConstraintViolation($e)) {
				throw new VaultException('handover_conflict', 'Trustee package conflict — refresh and retry', 409, $e);
			}
			throw $e;
		}
	}

	private static function fmt(?\DateTime $dt): ?string
	{
		return $dt?->format(DATE_ATOM);
	}

	private function requireNoLockdown(string $uid): void
	{
		$vault = $this->vaultKeys->requireVault($uid);
		if ($vault->getLockdownAt() !== null) {
			throw new VaultException('lockdown_active', 'The vault is locked down — unfreeze it first', 403);
		}
	}

	private function requireKeyVerified(string $uid, string $sessionId): void
	{
		if (!$this->vaultKeys->isKeyVerified($uid, $sessionId)) {
			throw new VaultException('forbidden', 'A key-verified session is required', 403);
		}
	}

	private static function stringField(array $params, string $field, string ...$aliases): string
	{
		[, $value] = VaultKeyService::pickParam($params, $field, ...$aliases);
		if (!is_string($value) || $value === '') {
			throw new VaultException('validation_failed', sprintf('Missing or invalid field: %s', $field), 422);
		}
		return $value;
	}

	private function quota(string $bucket, string $uid): void
	{
		$key = 'vaultcheck_dms_' . $bucket . '_' . $uid;
		$count = (int)$this->cache->get($key);
		if ($count >= self::FETCH_QUOTA_PER_HOUR) {
			throw new VaultException('quota_exceeded', 'Too many requests — try again later', 429);
		}
		$this->cache->set($key, $count + 1, 3600);
	}

	// ── owner config ────────────────────────────────────────────────────

	/**
	 * Create or update the owner's switch config. Requires a key-verified
	 * session (re-auth per spec). First save arms the switch starting now.
	 *
	 * @param array<string,mixed> $params {checkin_days?, warn_days?|warn_days_csv?, veto_window_days?}
	 */

	public function putConfig(string $uid, array $params, string $sessionId, ?string $ip): DmsEntity
	{
		$this->requireNoLockdown($uid);
		$this->requireKeyVerified($uid, $sessionId);
		$now = self::now();
		// Atlas Lens 1: vault-row lock serializes config writes per owner —
		// the read-checkin-modify-write cycle and the first-insert race both
		// commit atomically instead of last-writer-wins on a stale entity.
		$result = $this->items->transaction(function () use ($uid, $params, $now): array {
			$this->items->lockUserVault($uid);
			$row = $this->dms->findByOwner($uid);
			$wasConfigured = $row !== null;
			$row ??= $this->newRow($uid, $now);

			$oldCheckin = (int)$row->getCheckinDays();
			[, $checkin] = VaultKeyService::pickParam($params, 'checkin_days', 'checkinDays');
			if ($checkin !== null) {
				if (!is_int($checkin) || $checkin < self::MIN_CHECKIN_DAYS || $checkin > self::MAX_CHECKIN_DAYS) {
					throw new VaultException('validation_failed', 'checkin_days must be an int between ' . self::MIN_CHECKIN_DAYS . ' and ' . self::MAX_CHECKIN_DAYS, 422);
				}
				$row->setCheckinDays($checkin);
			}
			[, $veto] = VaultKeyService::pickParam($params, 'veto_window_days', 'vetoWindowDays');
			if ($veto !== null) {
				if (!is_int($veto) || $veto < 0 || $veto > self::MAX_VETO_DAYS) {
					throw new VaultException('validation_failed', 'veto_window_days must be an int between 0 and ' . self::MAX_VETO_DAYS, 422);
				}
				$row->setVetoWindowDays($veto);
			}
			$warn = $this->parseWarnDays($params, (int)$row->getCheckinDays());
			if ($warn !== null) {
				$row->setWarnDays((string)json_encode($warn));
				$row->setWarnSentList([]);
			}

			if (!$wasConfigured) {
				$row->setLastAliveAt($now);
				$this->insertDmsRow($row);
			} else {
				$row->setUpdatedAt($now);
				$this->updateDmsRow($row);
			}
			return ['row' => $row, 'wasConfigured' => $wasConfigured, 'oldCheckin' => $oldCheckin];
		});
		$row = $result['row'];
		$this->audit->record($uid, 'dms_config', null, $ip);

		// Anti-takeover: a shortened interval accelerates release — the
		// trustees who would benefit are told about the change.
		if ($result['wasConfigured'] && (int)$row->getCheckinDays() < $result['oldCheckin']) {
			foreach ($this->activeTrustees($uid) as $trustee) {
				$this->notify->trusteeConfigChanged($trustee, $uid);
			}
		}
		return $row;
	}

	/**
	 * @param array<string,mixed> $params
	 * @return list<int>|null null when the caller did not send warn_days
	 */
	private function parseWarnDays(array $params, int $checkinDays): ?array
	{
		[$present, $raw] = VaultKeyService::pickParam($params, 'warn_days', 'warnDays', 'warn_days_csv', 'warnDaysCsv');
		if (!$present) {
			return null;
		}
		if (is_string($raw)) {
			$raw = array_filter(array_map('trim', explode(',', $raw)), static fn (string $s): bool => $s !== '');
		}
		if (!is_array($raw)) {
			throw new VaultException('validation_failed', 'warn_days must be a list of ints', 422);
		}
		$days = [];
		foreach ($raw as $v) {
			$n = is_int($v) ? $v : (is_string($v) && ctype_digit($v) ? (int)$v : null);
			if ($n === null || $n < 1 || $n > $checkinDays) {
				throw new VaultException('validation_failed', 'Each warn_days entry must be an int between 1 and checkin_days', 422);
			}
			$days[] = $n;
		}
		$days = array_values(array_unique($days));
		rsort($days);
		if ($days === []) {
			throw new VaultException('validation_failed', 'warn_days must not be empty', 422);
		}
		return $days;
	}

	private function newRow(string $uid, \DateTime $now): DmsEntity
	{
		$row = new DmsEntity();
		$row->setOwnerUid($uid);
		$row->setCheckinDays(30);
		$row->setWarnDays('[14,7,1]');
		$row->setVetoWindowDays(3);
		$row->setLastAliveAt(null);
		$row->setState(self::STATE_ARMED);
		$row->setPendingSince(null);
		$row->setWarnSentList([]);
		$row->setCreatedAt($now);
		$row->setUpdatedAt($now);
		return $row;
	}

	/** @return list<string> uids of trustees holding a non-revoked package */
	private function activeTrustees(string $ownerUid): array
	{
		$uids = [];
		foreach ($this->handovers->findByOwner($ownerUid) as $pkg) {
			if ($pkg->getState() !== self::PKG_REVOKED) {
				$uids[] = $pkg->getTrusteeUid();
			}
		}
		return $uids;
	}

	// ── aliveness ───────────────────────────────────────────────────────

	/**
	 * Refresh last_alive_at after a key-possession proof (unlock hook or
	 * POST /vault/alive). A proof during pending_release re-arms the
	 * switch and resets the veto window. Released is NOT rolled back —
	 * the owner revokes trustee packages instead. No-op for users
	 * without a DMS config: the proof is still valid, it just feeds
	 * nothing.
	 */

	public function touchAlive(string $uid): void
	{
		// Atlas Lens 1: proof-of-life commits under the DMS row lock with a
		// fresh re-read — an alive proof racing the release leg can neither
		// resurrect a released switch nor be overwritten by its stale entity.
		$this->items->transaction(function () use ($uid): void {
			$this->dms->lockByOwner($uid);
			$row = $this->dms->findByOwner($uid);
			if ($row === null) {
				return;
			}
			$now = self::now();
			$row->setLastAliveAt($now);
			if ($row->getState() === self::STATE_PENDING) {
				$row->setState(self::STATE_ARMED);
				$row->setPendingSince(null);
			}
			if ($row->getState() === self::STATE_ARMED) {
				$row->setWarnSentList([]);
			}
			$row->setUpdatedAt($now);
			$this->updateDmsRow($row);
		});
	}

	/**
	 * One-tap veto from a notification. Requires a key-verified session
	 * (the veto IS the check-in proof — vetoing must not be doable with
	 * a bare session token). Idempotent while armed; rejected once
	 * released (that direction is a real state change).
	 */
	public function veto(string $uid, string $sessionId, ?string $ip): DmsEntity
	{
		$this->requireKeyVerified($uid, $sessionId);
		$row = $this->dms->findByOwner($uid);
		if ($row === null) {
			throw new VaultException('not_found', 'No dead man\'s switch configured', 404);
		}
		if ($row->getState() === self::STATE_RELEASED) {
			throw new VaultException('dms_release_committed', 'The handover is already released — revoke a trustee instead', 409);
		}
		$this->touchAlive($uid);
		$this->audit->record($uid, 'dms_veto', null, $ip);
		$row = $this->dms->findByOwner($uid);
		assert($row !== null);
		return $row;
	}

	// ── trustee packages ────────────────────────────────────────────────

	/**
	 * Register or re-seal a trustee package. The client seals
	 * {VMK, recovery_key, scoped collection CKs} to the trustee's pubkey;
	 * the server stores ciphertext only. Scope is server-validated: every
	 * scoped collection must be active and managed solely by the owner —
	 * a collection other managers can still open needs no handover.
	 * Re-sealing clears rekey_required.
	 *
	 * @param array<string,mixed> $params {trustee_uid, sealed_package, scope?|collections?}
	 */
	public function addTrustee(string $owner, array $params, string $sessionId, ?string $ip): HandoverEntity
	{
		$this->requireNoLockdown($owner);
		$this->requireKeyVerified($owner, $sessionId);
		if ($this->dms->findByOwner($owner) === null) {
			throw new VaultException('not_found', 'Configure the dead man\'s switch first', 404);
		}
		$trustee = self::stringField($params, 'trustee_uid', 'trusteeUid', 'uid');
		if ($trustee === $owner || !$this->userManager->userExists($trustee)) {
			throw new VaultException('validation_failed', 'The trustee must be another existing account', 422);
		}
		if ($this->vaultKeys->pubkeyFor($trustee) === null) {
			throw new VaultException('pubkey_not_found', 'The trustee has no vault key yet', 404);
		}
		$sealed = self::stringField($params, 'sealed_package', 'sealedPackage', 'sealed_blob', 'sealedBlob');
		if (strlen($sealed) > self::MAX_SEALED_BLOB_BYTES) {
			throw new VaultException('validation_failed', 'sealed_package is too large', 422);
		}
		VaultKeyService::assertValidSealEnvelope($sealed, 'sealed_package', null);


		$scope = $this->parseScope($owner, $params);
		// Atlas Lens 1: pair-existence + trustee cap + write commit under the
		// owner's vault lock — concurrent adds can no longer both pass the
		// cap check or collide on the pair unique index as a raw 500.
		$result = $this->items->transaction(function () use ($owner, $trustee, $sealed, $scope): array {
			$this->items->lockUserVault($owner);
			$pkg = $this->handovers->findByOwnerTrustee($owner, $trustee);
			$existingTrustees = count($this->activeTrustees($owner));
			if ($pkg === null && $existingTrustees >= self::MAX_TRUSTEES) {
				throw new VaultException('quota_exceeded', 'Too many trustees', 429);
			}
			$now = self::now();
			$isNew = $pkg === null;
			$oldScope = $isNew ? null : $pkg->getScopeJson();
			if ($pkg === null) {
				$pkg = new HandoverEntity();
				$pkg->setHandoverId(bin2hex(random_bytes(16)));
				$pkg->setOwnerUid($owner);
				$pkg->setTrusteeUid($trustee);
				$pkg->setState(self::PKG_SEALED);
				$pkg->setCreatedAt($now);
			}
			$pkg->setSealedBlob($sealed);
			$pkg->setScopeJson((string)json_encode(['collections' => $scope]));
			$pkg->setRekeyRequired(0);
			if ($pkg->getState() === self::PKG_SEALED || $pkg->getState() === self::PKG_REVOKED) {
				$pkg->setState(self::PKG_SEALED);
				$pkg->setRevokedAt(null);
			}
			$pkg->setUpdatedAt($now);
			$isNew ? $this->insertHandoverRow($pkg) : $this->updateHandoverRow($pkg);
			// Mail the trustee only on new packages or a scope change — a
			// routine re-seal of an unchanged package stays silent (MOMOS
			// finding: per-call mail was an uncapped harassment channel).
			$mailTrustee = $isNew || $oldScope !== $pkg->getScopeJson();
			return ['pkg' => $pkg, 'mailTrustee' => $mailTrustee];
		});
		$pkg = $result['pkg'];
		$this->audit->record($owner, 'dms_trustee_add', $pkg->getHandoverId(), $ip);
		if ($result['mailTrustee']) {
			$this->notify->trusteeAdded($trustee, $owner);
		}
		return $pkg;
	}

	/**
	 * @param array<string,mixed> $params
	 * @return list<int> sole-manager collection ids in scope
	 */
	private function parseScope(string $owner, array $params): array
	{
		[, $raw] = VaultKeyService::pickParam($params, 'collections');
		if ($raw === null) {
			[, $scopeRaw] = VaultKeyService::pickParam($params, 'scope');
			$raw = is_array($scopeRaw) ? ($scopeRaw['collections'] ?? null) : null;
		}
		$scope = [];
		foreach (is_array($raw) ? $raw : [] as $cid) {
			if (!is_int($cid) && !(is_string($cid) && ctype_digit($cid))) {
				throw new VaultException('validation_failed', 'scope.collections must be int ids', 422);
			}
			$scope[] = (int)$cid;
		}
		$scope = array_values(array_unique($scope));
		foreach ($scope as $cid) {
			$this->assertSoleManager($owner, $cid);
		}
		return $scope;
	}

	/**
	 * Handover scope rule: only collections where the owner is the sole
	 * active manager belong in a package — other managers already hold
	 * the CK, and including a multi-manager collection would leak a CK
	 * the owner alone cannot vouch for. Effective role (group-elevated
	 * managers included) and membership expiry are both honored.
	 */
	private function assertSoleManager(string $owner, int $collectionId): void
	{
		$this->collections->assertActiveRole($owner, $collectionId, 'manager');
		$managers = 0;
		$now = self::now();
		foreach ($this->collections->listMembers($owner, $collectionId)['members'] as $m) {
			$expires = $m['expires_at'] ?? null;
			$expired = $expires !== null && new \DateTime($expires) <= $now;
			if (($m['status'] ?? '') === 'active' && !$expired
				&& ($m['effective_role'] ?? $m['role'] ?? '') === 'manager') {
				$managers++;
			}
		}
		if ($managers !== 1) {
			throw new VaultException('validation_failed', 'Only collections you manage alone can be handed over', 422);
		}
	}

	/** Owner revokes a package — tombstoned, trustee claims get a uniform 404. */

	public function removeTrustee(string $owner, string $handoverId, string $sessionId, ?string $ip): void
	{
		$this->requireNoLockdown($owner);
		$this->requireKeyVerified($owner, $sessionId);
		$pkg = $this->handovers->findByHandoverId($handoverId);
		if ($pkg === null || $pkg->getOwnerUid() !== $owner || $pkg->getState() === self::PKG_REVOKED) {
			throw new VaultException('not_found', 'Trustee package not found', 404);
		}
		// Atlas Lens 1: atomic revoke CAS — a racing claim either committed
		// first (revoke still tombstones) or loses outright; never both.
		if (!$this->handovers->revokeCas($handoverId, self::now())) {
			throw new VaultException('not_found', 'Trustee package not found', 404);
		}
		$this->audit->record($owner, 'dms_trustee_remove', $handoverId, $ip);
		$this->notify->trusteeRemoved($pkg->getTrusteeUid(), $owner);
	}

	// ── trustee side ────────────────────────────────────────────────────

	/**
	 * Trustee claims a released package (idempotent re-fetch once claimed).
	 * The sealed blob is served only at released/claimed — never while
	 * sealed. Revoked or foreign packages collapse to a uniform 404.
	 */

	public function claimPackage(string $trustee, string $handoverId, ?string $ip): array
	{
		$this->quota('fetch', $trustee);
		$pkg = $this->findTrusteePackage($trustee, $handoverId);
		if ($pkg->getState() === self::PKG_SEALED) {
			throw new VaultException('dms_release_pending', 'This handover is not released yet', 409);
		}
		$this->requireNoLockdown($pkg->getOwnerUid());
		if ($pkg->getState() === self::PKG_RELEASED) {
			$now = self::now();
			// Atlas Lens 1: claim is an atomic released->claimed CAS. Losing
			// it to a concurrent revoke surfaces the uniform 404; losing it
			// to a concurrent claim is the idempotent re-fetch path.
			if ($this->handovers->claimCas($handoverId, $now)) {
				$pkg->setState(self::PKG_CLAIMED);
				$pkg->setClaimedAt($now);
				$pkg->setUpdatedAt($now);
				$this->audit->record($trustee, 'dms_claim', $handoverId, $ip);
				$this->notify->claimed($pkg->getOwnerUid(), $trustee);
			} else {
				$pkg = $this->findTrusteePackage($trustee, $handoverId);
				if ($pkg->getState() === self::PKG_SEALED) {
					throw new VaultException('dms_release_pending', 'This handover is not released yet', 409);
				}
			}
		}
		return [
			'handover_id' => $pkg->getHandoverId(),
			'owner_uid' => $pkg->getOwnerUid(),
			'state' => $pkg->getState(),
			'scope' => json_decode($pkg->getScopeJson(), true),
			'sealed_package' => $pkg->getSealedBlob(),
		];
	}

	/**
	 * Read the owner's item ciphertexts covered by a CLAIMED package:
	 * the personal zone plus every scoped collection. Read-only,
	 * audited, rate-limited — same class as agent fetch.
	 *
	 * @return array{items:list<array<string,mixed>>,scope:array<string,mixed>}
	 */

	public function handoverItems(string $trustee, string $handoverId, ?string $ip): array
	{
		$this->quota('fetch', $trustee);
		// Atlas Lens 1: state re-check + item read hold the package row lock —
		// a revoke landing mid-read blocks until the read commits, so items
		// can never be served from a just-revoked package.
		return $this->items->transaction(function () use ($trustee, $handoverId, $ip): array {
			$this->handovers->lockByHandoverId($handoverId);
			$pkg = $this->findTrusteePackage($trustee, $handoverId);
			if ($pkg->getState() !== self::PKG_CLAIMED) {
				throw $pkg->getState() === self::PKG_SEALED
					? new VaultException('dms_release_pending', 'This handover is not released yet', 409)
					: new VaultException('forbidden', 'Claim the handover before reading items', 403);
			}
			$this->requireNoLockdown($pkg->getOwnerUid());
			$this->audit->record($trustee, 'dms_handover_fetch', $handoverId, $ip);

			$owner = $pkg->getOwnerUid();
			$items = [];
			foreach ($this->items->findAllVisible($owner, $pkg->scopeCollections()) as $item) {
				if ((int)$item->getTombstone() === 0) {
					$items[] = ItemService::serialize($item);
				}
			}
			return [
				'items' => $items,
				'scope' => json_decode($pkg->getScopeJson(), true),
				'collection_wraps' => $this->ownerCollectionWraps($owner, $pkg->scopeCollections()),
			];
		});
	}

	/**
	 * Item CEKs in scoped collections are wrapped to the collection key,
	 * not the VMK — the trustee also needs the owner's own member wrap
	 * rows to understand versioning? No: the sealed package carries the
	 * CKs themselves. The wrap rows are NOT returned (they decrypt
	 * nothing for the trustee). This returns each scoped collection's
	 * id+key_version so the client can sanity-check staleness.
	 *
	 * @param list<int> $collectionIds
	 * @return list<array{collection_id:int,name:string,key_version:int}>
	 */
	private function ownerCollectionWraps(string $owner, array $collectionIds): array
	{
		$out = [];
		foreach ($collectionIds as $cid) {
			try {
				$access = $this->collections->assertActiveRole($owner, $cid, 'viewer');
				$coll = $access['collection'];
				$out[] = [
					'collection_id' => $cid,
					'name' => (string)$coll->getName(),
					'key_version' => (int)$coll->getKeyVersion(),
				];
			} catch (VaultException) {
				// Collection gone — its CK is useless now; skip silently.
			}
		}
		return $out;
	}

	private function findTrusteePackage(string $trustee, string $handoverId): HandoverEntity
	{
		$pkg = $this->handovers->findByHandoverId($handoverId);
		if ($pkg === null || $pkg->getTrusteeUid() !== $trustee || $pkg->getState() === self::PKG_REVOKED) {
			throw new VaultException('not_found', 'Handover not found', 404);
		}
		return $pkg;
	}

	// ── wire shape (SEC-B11: state + last_alive timestamps visible) ────

	/** @return array<string,mixed> GET /dms owner+trustee view */
	public function stateFor(string $uid): array
	{
		$row = $this->dms->findByOwner($uid);
		$out = [
			'configured' => $row !== null,
			'state' => $row?->getState() ?? null,
			'trustees' => [],
			'incoming' => [],
		];
		if ($row !== null) {
			$lastAlive = $row->getLastAliveAt();
			$deadline = $lastAlive === null ? null : (clone $lastAlive)->add(new \DateInterval('P' . $row->getCheckinDays() . 'D'));
			$pendingSince = $row->getPendingSince();
			$vetoEnds = $pendingSince === null ? null : (clone $pendingSince)->add(new \DateInterval('P' . $row->getVetoWindowDays() . 'D'));
			$out += [
				'checkin_days' => (int)$row->getCheckinDays(),
				'warn_days' => $row->warnDaysList(),
				'veto_window_days' => (int)$row->getVetoWindowDays(),
				'last_alive_at' => self::fmt($lastAlive),
				'deadline_at' => self::fmt($deadline),
				'pending_since' => self::fmt($pendingSince),
				'veto_ends_at' => self::fmt($vetoEnds),
			];
			foreach ($this->handovers->findByOwner($uid) as $pkg) {
				$out['trustees'][] = $this->serializePackage($pkg, forOwner: true);
			}
		}
		foreach ($this->handovers->findForTrustee($uid) as $pkg) {
			if ($pkg->getState() !== self::PKG_REVOKED) {
				$out['incoming'][] = $this->serializePackage($pkg, forOwner: false);
			}
		}
		return $out;
	}

	/**
	 * sealed_blob is exposed to the trustee ONLY at released/claimed
	 * (they cannot see package contents early) and never to the owner
	 * side listing (they already have the plaintext).
	 *
	 * @return array<string,mixed>
	 */
	private function serializePackage(HandoverEntity $pkg, bool $forOwner): array
	{
		$peer = $forOwner ? $pkg->getTrusteeUid() : $pkg->getOwnerUid();
		$out = [
			'handover_id' => $pkg->getHandoverId(),
			'owner_uid' => $pkg->getOwnerUid(),
			'trustee_uid' => $pkg->getTrusteeUid(),
			'peer' => $peer,
			'peer_name' => $this->userManager->get($peer)?->getDisplayName() ?? $peer,
			'state' => $pkg->getState(),
			'rekey_required' => (int)$pkg->getRekeyRequired() === 1,
			'scope' => json_decode($pkg->getScopeJson(), true),
			'created_at' => self::fmt($pkg->getCreatedAt()),
			'released_at' => self::fmt($pkg->getReleasedAt()),
			'claimed_at' => self::fmt($pkg->getClaimedAt()),
		];
		if (!$forOwner && in_array($pkg->getState(), [self::PKG_RELEASED, self::PKG_CLAIMED], true)) {
			$out['sealed_package'] = $pkg->getSealedBlob();
		}
		return $out;
	}

	// ── transition job ──────────────────────────────────────────────────

	/**
	 * One state-machine step for every configured switch (cron leg).
	 * Extracted so the unit test can drive it with a fixed $now.
	 */

	public function runTransitions(?\DateTime $now = null): void
	{
		$now ??= self::now();
		foreach ($this->dms->findAll() as $row) {
			try {
				$this->transitionOwner($row->getOwnerUid(), $now);
			} catch (\Throwable $e) {
				$this->logger->warning('vaultcheck DMS transition failed for ' . $row->getOwnerUid() . ': ' . $e->getMessage());
			}
		}
	}

	/**
	 * One state-machine step under the DMS row lock (Atlas Lens 1): the
	 * row is re-read after locking, and the release leg flips the switch
	 * AND every sealed package in the SAME transaction via per-package
	 * CAS — a crash mid-loop can no longer strand sealed packages behind
	 * a released switch. Notifications/audit fire only after commit.
	 */
	private function transitionOwner(string $owner, \DateTime $now): void
	{
		$outcome = $this->items->transaction(function () use ($owner, $now): array {
			$this->dms->lockByOwner($owner);
			$row = $this->dms->findByOwner($owner);
			if ($row === null) {
				return ['kind' => 'none'];
			}
			if ($row->getState() === self::STATE_ARMED) {
				$lastAlive = $row->getLastAliveAt();
				if ($lastAlive === null) {
					return ['kind' => 'none'];
				}
				$deadline = (clone $lastAlive)->modify('+' . $row->getCheckinDays() . ' days');
				if ($now >= $deadline) {
					$row->setState(self::STATE_PENDING);
					$row->setPendingSince($now);
					$row->setUpdatedAt($now);
					$this->updateDmsRow($row);
					return ['kind' => 'pending', 'vetoDays' => (int)$row->getVetoWindowDays()];
				}
				$remaining = $deadline->getTimestamp() - $now->getTimestamp();
				$sent = $row->warnSentList();
				$crossed = [];
				foreach ($row->warnDaysList() as $day) {
					if (!in_array($day, $sent, true) && $remaining <= $day * 86400) {
						$crossed[] = $day;
					}
				}
				if ($crossed !== []) {
					$row->setWarnSentList(array_merge($sent, $crossed));
					$row->setUpdatedAt($now);
					$this->updateDmsRow($row);
					return ['kind' => 'warn', 'days' => min($crossed)];
				}
				return ['kind' => 'none'];
			}
			if ($row->getState() === self::STATE_PENDING) {
				$pendingSince = $row->getPendingSince() ?? $now;
				$lastAlive = $row->getLastAliveAt();
				if ($lastAlive !== null && $lastAlive > $pendingSince) {
					$row->setState(self::STATE_ARMED);
					$row->setPendingSince(null);
					$row->setWarnSentList([]);
					$row->setUpdatedAt($now);
					$this->updateDmsRow($row);
					return ['kind' => 'none'];
				}
				$vetoEnds = (clone $pendingSince)->modify('+' . $row->getVetoWindowDays() . ' days');
				if ($now >= $vetoEnds) {
					$row->setState(self::STATE_RELEASED);
					$row->setPendingSince(null);
					$row->setUpdatedAt($now);
					$this->updateDmsRow($row);
					$trustees = [];
					foreach ($this->handovers->findByOwner($owner) as $pkg) {
						if ($pkg->getState() === self::PKG_SEALED && $this->handovers->releaseCas($pkg->getHandoverId(), $now)) {
							$pkg->setState(self::PKG_RELEASED);
							$pkg->setReleasedAt($now);
							$pkg->setUpdatedAt($now);
							$trustees[] = $pkg->getTrusteeUid();
						}
					}
					return ['kind' => 'released', 'trustees' => $trustees];
				}
			}
			return ['kind' => 'none'];
		});

		if ($outcome['kind'] === 'pending') {
			$this->audit->record($owner, 'dms_pending', null, null);
			$this->notify->pendingOpened($owner, (int)$outcome['vetoDays']);
		} elseif ($outcome['kind'] === 'warn') {
			$this->notify->warnOwner($owner, (int)$outcome['days']);
		} elseif ($outcome['kind'] === 'released') {
			foreach ($outcome['trustees'] as $trustee) {
				$this->notify->availableToTrustee($trustee, $owner);
			}
			$this->audit->record($owner, 'dms_released', null, null);
			$this->notify->releasedToOwner($owner);
		}
	}

	/**
	 * CK rotation aftermath (VC-19 AC): packages scoped to a rotated
	 * collection carry a now-stale CK — flag them and surface to the
	 * owner so they re-seal. Called by CollectionService::rotate via a
	 * lazy hook (no construction-time DI cycle).
	 */

	public function flagRekeyRequired(int $collectionId): void
	{
		$notified = [];
		foreach ($this->handovers->findScopedToCollection($collectionId) as $pkg) {
			$now = self::now();
			// Atlas Lens 1: rekey flag is a one-shot CAS — a package claimed
			// concurrently is never flagged after the fact, and the flag is
			// applied (and audited/notified) exactly once.
			if (!$this->handovers->rekeyCas($pkg->getHandoverId(), $now)) {
				continue;
			}
			$pkg->setRekeyRequired(1);
			$pkg->setUpdatedAt($now);
			$this->audit->record($pkg->getOwnerUid(), 'dms_rekey', $pkg->getHandoverId(), null);
			if (!isset($notified[$pkg->getOwnerUid()])) {
				$notified[$pkg->getOwnerUid()] = true;
				$this->notify->rekeyRequired($pkg->getOwnerUid());
			}
		}
	}

	// ── erasure ─────────────────────────────────────────────────────────

	/** Owner account deleted: config + all their packages go with them. */
	public function eraseOwner(string $uid): void
	{
		$this->dms->deleteByOwner($uid);
		$this->handovers->deleteByOwner($uid);
	}

	/**
	 * Trustee account deleted: their packages are undeliverable — drop
	 * them and surface the loss to each affected owner.
	 */
	public function eraseTrustee(string $uid): void
	{
		foreach ($this->handovers->findForTrustee($uid) as $pkg) {
			if ($pkg->getState() !== self::PKG_REVOKED) {
				$this->notify->trusteeRemoved($uid, $pkg->getOwnerUid());
			}
		}
		$this->handovers->deleteByTrustee($uid);
	}
}
