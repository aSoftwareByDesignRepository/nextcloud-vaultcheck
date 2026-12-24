<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Alexander Mäule <info@software-by-design.de>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\VaultCheck\Service;

use OCA\VaultCheck\Db\CollectionEntity;
use OCA\VaultCheck\Db\CollectionMapper;
use OCA\VaultCheck\Db\CollGroupEntity;
use OCA\VaultCheck\Db\CollGroupMapper;
use OCA\VaultCheck\Db\CollMemberEntity;
use OCA\VaultCheck\Db\CollMemberMapper;
use OCA\VaultCheck\Db\ItemMapper;
use OCA\VaultCheck\Exception\VaultException;
use OCA\VaultCheck\Support\UniqueConflict;
use OCP\IConfig;
use OCP\IGroupManager;
use OCP\IUserManager;
use Psr\Log\LoggerInterface;

/**
 * Collections: store, membership, roles, wrap handover, CK rotation
 * (VC-08 + VC-09). The server stores ciphertext and seals only; it
 * never sees a collection key or plaintext name.
 *
 * AuthZ discipline (VC-08): non-members and tombstoned collections
 * answer the uniform 404 not_found everywhere; role failures for
 * members answer 403 insufficient_role (VC-02 AC).
 */
class CollectionService
{
	public const ROLES = ['viewer', 'editor', 'manager'];

	public function __construct(
		private readonly CollectionMapper $collections,
		private readonly CollMemberMapper $members,
		private readonly CollGroupMapper $groups,
		private readonly ItemMapper $items,
		private readonly AuditService $audit,
		private readonly VaultKeyService $vaultKeys,
		private readonly IUserManager $userManager,
		private readonly IGroupManager $groupManager,
		private readonly IConfig $config,
		private readonly LoggerInterface $logger,
		private readonly ?\Closure $dmsRekeyHook = null,
	) {
	}

	public static function roleRank(string $role): int
	{
		return match ($role) {
			'viewer' => 1,
			'editor' => 2,
			'manager' => 3,
			default => 0,
		};
	}

	private static function now(): \DateTime
	{
		return new \DateTime('now', new \DateTimeZone('UTC'));
	}

	private static function notFound(): VaultException
	{
		return new VaultException('not_found', 'Collection not found', 404);
	}


	private static function memberConflict(): VaultException
	{
		return new VaultException('member_conflict', 'Collection membership changed — reload and retry', 409);
	}

	/** CAS-write a member row or fail the whole mutation with 409 (Atlas Lens 1). */
	private function updateMemberOrConflict(CollMemberEntity $row, int $expectedVersion): void
	{
		if (!$this->members->updateCas($row, $expectedVersion)) {
			throw self::memberConflict();
		}
	}

	/** CAS-write for background group sync: a concurrent direct mutation wins silently. */
	private function updateMemberCasQuiet(CollMemberEntity $row, int $expectedVersion): bool
	{
		return $this->members->updateCas($row, $expectedVersion);
	}

	/** Tombstone items + collection flip. Caller must hold the collection lock. */
	private function tombstoneLocked(CollectionEntity $coll, \DateTime $now): bool
	{
		foreach ($this->items->findByCollection((int)$coll->getId()) as $item) {
			if ((int)$item->getTombstone() === 1) {
				continue;
			}
			$expected = (int)$item->getVersion();
			$item->setTombstone(1);
			$item->setDeletedAt($now);
			$item->setVersion($expected + 1);
			$item->setUpdatedAt($now);
			$item->setSyncSeq($this->items->nextSyncSeq());
			$this->items->updateCas($item, $expected); // race loser already tombstoned it
		}
		$coll->setTombstone(1);
		$coll->setDeletedAt($now);
		$coll->setUpdatedAt($now);
		return $this->collections->markTombstonedCas((int)$coll->getId(), $now);
	}

	// ── membership resolution ─────────────────────────────────────────────

	private function isExpired(CollMemberEntity $m): bool
	{
		return $m->getExpiresAt() !== null && $m->getExpiresAt() <= self::now();
	}

	/**
	 * Effective role for uid in a collection: stored row role elevated
	 * by any linked-group grant the user currently holds (VC-09 max).
	 * Returns null when there is no usable membership.
	 */
	public function effectiveRole(int $collectionId, string $uid): ?string
	{
		$row = $this->members->findMember($collectionId, $uid);
		if ($row === null || $row->getStatus() === 'removed' || $this->isExpired($row)) {
			return null;
		}
		$role = $row->getRole();
		$user = $this->userManager->get($uid);
		if ($user !== null) {
			foreach ($this->groupManager->getUserGroups($user) as $group) {
				$link = $this->groups->findLink($collectionId, $group->getGID());
				if ($link !== null && self::roleRank($link->getRole()) > self::roleRank($role)) {
					$role = $link->getRole();
				}
			}
		}
		return $role;
	}

	/** Active-member role or uniform 404 (no partial access pre-ack). */
	public function assertActiveRole(string $uid, int $collectionId, string $minRole): array
	{
		$coll = $this->collections->findById($collectionId);
		if ($coll === null || (int)$coll->getTombstone() === 1) {
			throw self::notFound();
		}
		$role = $this->effectiveRole($collectionId, $uid);
		if ($role === null) {
			throw self::notFound();
		}
		$row = $this->members->findMember($collectionId, $uid);
		if ($row === null || $row->getStatus() !== 'active') {
			throw self::notFound();
		}
		if (self::roleRank($role) < self::roleRank($minRole)) {
			throw new VaultException('insufficient_role', 'Insufficient role for this collection', 403);
		}
		return ['collection' => $coll, 'member' => $row, 'role' => $role];
	}

	/** @return list<int> collections where uid holds an active, unexpired membership */
	public function activeCollectionIds(string $uid): array
	{
		return $this->members->findActiveCollectionIds($uid, self::now());
	}

	/**
	 * Collections where $uid currently holds an effective manager role
	 * (direct or group-elevated). Used for manager-scoped visibility such as
	 * agent-grant listing; every operation still re-asserts the role.
	 *
	 * @return list<int>
	 */
	public function managedCollectionIds(string $uid): array
	{
		$ids = [];
		foreach ($this->activeCollectionIds($uid) as $id) {
			if (self::roleRank($this->effectiveRole($id, $uid) ?? '') >= self::roleRank('manager')) {
				$ids[] = $id;
			}
		}
		return $ids;
	}

	/** Any-status membership (own pending leg: ack, list) or uniform 404. */
	private function ownMembership(string $uid, int $collectionId): array
	{
		$coll = $this->collections->findById($collectionId);
		$row = $coll === null ? null : $this->members->findMember($collectionId, $uid);
		if ($coll === null || (int)$coll->getTombstone() === 1 || $row === null
			|| $row->getStatus() === 'removed' || $this->isExpired($row)) {
			throw self::notFound();
		}
		return ['collection' => $coll, 'member' => $row];
	}

	// ── create / list ─────────────────────────────────────────────────────

	/**
	 * @param array<string,mixed> $params {name_ct, wrapped_ck, idempotency_key?}
	 * @return array{collection:CollectionEntity,member:CollMemberEntity,replayed:bool}
	 */

	public function createCollection(string $uid, array $params, ?string $ip): array
	{
		[, $nameCt] = VaultKeyService::pickParam($params, 'name_ct', 'nameCt');
		if (!is_string($nameCt) || $nameCt === '') {
			throw new VaultException('validation_failed', 'Missing or invalid field: name_ct', 422);
		}
		VaultKeyService::assertValidEnvelope($nameCt, 'name_ct');
		[, $wrappedCk] = VaultKeyService::pickParam($params, 'wrapped_ck', 'wrappedCk');
		if (!is_string($wrappedCk) || $wrappedCk === '') {
			throw new VaultException('validation_failed', 'Missing or invalid field: wrapped_ck', 422);
		}
		VaultKeyService::assertValidSealEnvelope($wrappedCk, 'wrapped_ck');

		[, $idemRaw] = VaultKeyService::pickParam($params, 'idempotency_key', 'idempotencyKey');
		$idemKey = is_string($idemRaw) && $idemRaw !== '' && strlen($idemRaw) <= 64 ? $idemRaw : null;
		if ($idemKey !== null) {
			$existing = $this->collections->findByIdemKey($uid, $idemKey);
			if ($existing !== null && (int)$existing->getTombstone() !== 1) {
				$member = $this->members->findMember((int)$existing->getId(), $uid);
				if ($member !== null) {
					return ['collection' => $existing, 'member' => $member, 'replayed' => true];
				}
			}
		}

		$now = self::now();
		$coll = new CollectionEntity();
		$coll->setNameCt($nameCt);
		$coll->setKeyVersion(1);
		$coll->setCreatedBy($uid);
		$coll->setRotationPending(0);
		$coll->setIdemKey($idemKey);
		$coll->setTombstone(0);
		$coll->setDeletedAt(null);
		$coll->setCreatedAt($now);
		$coll->setUpdatedAt($now);

		// Atlas Lens 1: collection + creator membership commit atomically —
		// a failed member insert must not orphan a manager-less collection.
		try {
			$result = $this->items->transaction(function () use ($coll, $uid, $wrappedCk, $now): array {
				$coll = $this->collections->insert($coll);
				$member = new CollMemberEntity();
				$member->setCollectionId((int)$coll->getId());
				$member->setUid($uid);
				$member->setRole('manager');
				$member->setWrappedCk($wrappedCk);
				$member->setStatus('active');
				$member->setSource('direct');
				$member->setAddedBy($uid);
				$member->setExpiresAt(null);
				$member->setVersion(1);
				$member->setCreatedAt($now);
				$member->setAckedAt($now);
				$member->setUpdatedAt($now);
				$member = $this->members->insert($member);
				return ['collection' => $coll, 'member' => $member, 'replayed' => false];
			});
		} catch (\Throwable $e) {
			// Lost a concurrent-create race on the idem unique index: replay
			// the winner's rows instead of a raw 500 (house pattern, ItemService).
			// A non-unique failure is not a replayable collision.
			if (UniqueConflict::isUniqueConstraintViolation($e) && $idemKey !== null) {
				$existing = $this->collections->findByIdemKey($uid, $idemKey);
				if ($existing !== null && (int)$existing->getTombstone() !== 1) {
					$member = $this->members->findMember((int)$existing->getId(), $uid);
					if ($member !== null) {
						return ['collection' => $existing, 'member' => $member, 'replayed' => true];
					}
				}
			}
			if (UniqueConflict::isUniqueConstraintViolation($e)) {
				throw new VaultException('collection_conflict', 'Collection conflict — refresh and retry', 409, $e);
			}
			throw $e;
		}

		$this->audit->record($uid, 'coll_create', (string)$result['collection']->getId(), $ip);
		return $result;
	}

	/**
	 * My memberships (pending + active) with collection envelope data.
	 * Group links are included for collections the caller manages.
	 *
	 * @return list<array<string,mixed>>
	 */
	public function listForUser(string $uid): array
	{
		$out = [];
		foreach ($this->members->findForUser($uid) as $row) {
			if ($this->isExpired($row)) {
				continue;
			}
			$coll = $this->collections->findById((int)$row->getCollectionId());
			if ($coll === null || (int)$coll->getTombstone() === 1) {
				continue;
			}
			$role = $this->effectiveRole((int)$coll->getId(), $uid) ?? $row->getRole();
			$entry = self::serializeMembership($coll, $row, $role);
			if ($row->getStatus() === 'active' && self::roleRank($role) >= self::roleRank('manager')) {
				$entry['groups'] = array_map(
					static fn (CollGroupEntity $g): array => ['gid' => $g->getGid(), 'role' => $g->getRole()],
					$this->groups->findByCollection((int)$coll->getId()),
				);
				$entry['members'] = array_map(
					fn (CollMemberEntity $m): array => $this->serializeMemberRow($m),
					$this->members->findByCollection((int)$coll->getId()),
				);
			}
			$out[] = $entry;
		}
		return $out;
	}

	/** Member roster for editor+ (wrap fulfillment VC-09, management VC-10). */
	/**
	 * Manager audit view (VC-10): grant/revoke/rotate history for one
	 * collection. Metadata only — actions, actors, timestamps; audit
	 * rows never carry payload secrets (SEC-B02 hashes IPs).
	 */
	public function listAudit(string $uid, int $collectionId): array
	{
		$this->assertActiveRole($uid, $collectionId, 'manager');
		$rows = $this->audit->forCollection($collectionId);
		$out = [];
		foreach ($rows as $row) {
			$out[] = [
				'action' => $row->getAction(),
				'actor_uid' => $row->getUid(),
				'created_at' => $row->getCreatedAt()?->format('c'),
			];
		}
		return ['activity' => $out];
	}

	public function listMembers(string $uid, int $collectionId): array
	{
		$this->assertActiveRole($uid, $collectionId, 'editor');
		return [
			'members' => array_map(
				fn (CollMemberEntity $m): array => $this->serializeMemberRow($m),
				$this->members->findByCollection($collectionId),
			),
			'groups' => array_map(
				static fn (CollGroupEntity $g): array => ['gid' => $g->getGid(), 'role' => $g->getRole()],
				$this->groups->findByCollection($collectionId),
			),
		];
	}

	// ── rename / delete ───────────────────────────────────────────────────


	public function rename(string $uid, int $collectionId, array $params, ?string $ip): CollectionEntity
	{
		[, $nameCt] = VaultKeyService::pickParam($params, 'name_ct', 'nameCt');
		if (!is_string($nameCt) || $nameCt === '') {
			throw new VaultException('validation_failed', 'Missing or invalid field: name_ct', 422);
		}
		VaultKeyService::assertValidEnvelope($nameCt, 'name_ct');
		// Atlas Lens 1: re-read under the collection lock; the conditional
		// write loses cleanly (uniform 404) against a concurrent tombstone.
		return $this->items->transaction(function () use ($uid, $collectionId, $nameCt, $ip): CollectionEntity {
			$this->collections->lockCollection($collectionId);
			['collection' => $coll] = $this->assertActiveRole($uid, $collectionId, 'manager');
			if (!$this->collections->updateNameIfActive((int)$coll->getId(), $nameCt, self::now())) {
				throw self::notFound();
			}
			$coll->setNameCt($nameCt);
			$this->audit->record($uid, 'coll_rename', (string)$collectionId, $ip);
			return $coll;
		});
	}

	public function deleteCollection(string $uid, int $collectionId, ?string $ip): CollectionEntity
	{
		return $this->items->transaction(function () use ($uid, $collectionId, $ip): CollectionEntity {
			$this->collections->lockCollection($collectionId);
			['collection' => $coll] = $this->assertActiveRole($uid, $collectionId, 'manager');
			if (!$this->tombstoneLocked($coll, self::now())) {
				throw self::notFound();
			}
			$this->audit->record($uid, 'coll_delete', (string)$collectionId, $ip);
			return $coll;
		});
	}

	/** Tombstone collection + all items (30 d grace, then purge). Idempotent under lock. */
	private function tombstoneCollection(CollectionEntity $coll): void
	{
		$collId = (int)$coll->getId();
		$this->items->transaction(function () use ($collId): void {
			$this->collections->lockCollection($collId);
			$fresh = $this->collections->findById($collId);
			if ($fresh === null || (int)$fresh->getTombstone() === 1) {
				return;
			}
			$this->tombstoneLocked($fresh, self::now());
		});
	}

	// ── members ───────────────────────────────────────────────────────────

	private function parseRole(mixed $raw, string $default): string
	{
		if ($raw === null || $raw === '') {
			return $default;
		}
		if (!is_string($raw) || !in_array($raw, self::ROLES, true)) {
			throw new VaultException('validation_failed', 'Invalid role', 422);
		}
		return $raw;
	}

	private function parseExpiry(mixed $raw): ?\DateTime
	{
		if ($raw === null || $raw === '') {
			return null;
		}
		if (!is_string($raw)) {
			throw new VaultException('validation_failed', 'Invalid expires_at', 422);
		}
		try {
			$dt = new \DateTime($raw, new \DateTimeZone('UTC'));
		} catch (\Throwable) {
			throw new VaultException('validation_failed', 'Invalid expires_at', 422);
		}
		if ($dt <= self::now()) {
			throw new VaultException('validation_failed', 'expires_at must be in the future', 422);
		}
		return $dt;
	}

	/**
	 * Manager adds a member → pending row, wrapped_ck NULL (fulfilled
	 * by a member client ceremony, VC-09). Resurrects removed rows.
	 *
	 * @return array<string,mixed>
	 */

	public function addMember(string $actor, int $collectionId, array $params, ?string $ip): array
	{
		// F-02 ordering: deny before validating the target — otherwise the
		// 422-vs-403 split re-opens the existence oracle for non-managers.
		// The locked re-check inside the transaction stays for CAS.
		$this->assertActiveRole($actor, $collectionId, 'manager');
		[, $target] = VaultKeyService::pickParam($params, 'uid');
		if (!is_string($target) || $target === '' || !$this->targetVisibleTo($actor, $target)) {
			throw new VaultException('validation_failed', 'Unknown user', 422);
		}
		$role = $this->parseRole($params['role'] ?? null, 'viewer');
		[, $expRaw] = VaultKeyService::pickParam($params, 'expires_at', 'expiresAt');
		$expiresAt = $this->parseExpiry($expRaw);

		// Atlas Lens 1: existence re-check + write under the collection lock;
		// resurrecting a removed row is a CAS write, never a blind update.
		return $this->items->transaction(function () use ($actor, $collectionId, $target, $role, $expiresAt, $ip): array {
			$this->collections->lockCollection($collectionId);
			$this->assertActiveRole($actor, $collectionId, 'manager');
			$row = $this->members->findMember($collectionId, $target);
			if ($row !== null && $row->getStatus() !== 'removed') {
				throw new VaultException('member_exists', 'User is already a member of this collection', 409);
			}
			$now = self::now();
			$expected = null;
			if ($row === null) {
				$row = new CollMemberEntity();
				$row->setCollectionId($collectionId);
				$row->setUid($target);
				$row->setCreatedAt($now);
				$row->setVersion(1);
			} else {
				$expected = (int)$row->getVersion();
				$row->setVersion($expected + 1);
			}
			$row->setRole($role);
			$row->setWrappedCk(null);
			$row->setStatus('pending');
			$row->setSource('direct');
			$row->setAddedBy($actor);
			$row->setExpiresAt($expiresAt);
			$row->setAckedAt(null);
			$row->setUpdatedAt($now);
			if ($expected === null) {
				$row = $this->insertMemberRow($row);
			} else {
				$this->updateMemberOrConflict($row, $expected);
			}
			$this->audit->record($actor, 'member_add', (string)$collectionId, $ip);
			$out = $this->serializeMemberRow($row);
			$out['pubkey_pending'] = $this->vaultKeys->pubkeyFor($target) === null;
			return $out;
		});
	}

	/**
	 * Remove a member (manager+) or leave (self). Last-manager removal
	 * is blocked; removal of an active/wrapped member flags rotation.
	 */

	public function removeMember(string $actor, int $collectionId, string $target, ?string $ip): void
	{
		// Atlas Lens 1: the last-manager invariant, the CAS removal and the
		// rotation flag all commit under the collection lock — two concurrent
		// last-manager removals can no longer interleave into zero managers,
		// and a stale entity can never resurrect a removed row.
		$this->items->transaction(function () use ($actor, $collectionId, $target, $ip): void {
			$this->collections->lockCollection($collectionId);
			$coll = $this->collections->findById($collectionId);
			if ($coll === null || (int)$coll->getTombstone() === 1) {
				throw self::notFound();
			}
			$row = $this->members->findMember($collectionId, $target);
			if ($row === null || $row->getStatus() === 'removed') {
				throw self::notFound();
			}
			if ($target !== $actor) {
				$this->assertActiveRole($actor, $collectionId, 'manager');
			} elseif ($this->effectiveRole($collectionId, $actor) === null) {
				throw self::notFound();
			}

			if ($row->getStatus() === 'active'
				&& self::roleRank($this->effectiveRole($collectionId, $target) ?? $row->getRole()) >= self::roleRank('manager')
				&& $this->members->countActiveManagers($collectionId, $target) === 0) {
				throw new VaultException('last_manager', 'Promote another manager before removing the last one', 409);
			}

			$hadWrap = $row->getWrappedCk() !== null;
			$wasActive = $row->getStatus() === 'active';
			$expected = (int)$row->getVersion();
			$row->setStatus('removed');
			$row->setWrappedCk(null);
			$row->setVersion($expected + 1);
			$row->setUpdatedAt(self::now());
			$this->updateMemberOrConflict($row, $expected);

			if ($wasActive || $hadWrap) {
				$this->collections->setRotationPendingFlag($collectionId, 1);
				$coll->setRotationPending(1);
			}
			$this->audit->record($actor, 'member_remove', (string)$collectionId, $ip);
			if ($hadWrap) {
				$this->audit->record($actor, 'wrap_revoked', (string)$collectionId, $ip);
			}
			$this->evaluateLastMember($coll);
		});
	}

	private function evaluateLastMember(CollectionEntity $coll): void
	{
		if ($this->members->countActiveMembers((int)$coll->getId()) === 0) {
			$this->tombstoneCollection($coll);
		}
	}


	public function setMemberRole(string $actor, int $collectionId, string $target, array $params, ?string $ip): CollMemberEntity
	{
		$role = $this->parseRole($params['role'] ?? null, 'viewer');
		return $this->items->transaction(function () use ($actor, $collectionId, $target, $role, $ip): CollMemberEntity {
			$this->collections->lockCollection($collectionId);
			$this->assertActiveRole($actor, $collectionId, 'manager');
			$row = $this->members->findMember($collectionId, $target);
			if ($row === null || $row->getStatus() === 'removed') {
				throw self::notFound();
			}
			$current = $this->effectiveRole($collectionId, $target) ?? $row->getRole();
			if ($row->getStatus() === 'active'
				&& self::roleRank($current) >= self::roleRank('manager')
				&& self::roleRank($role) < self::roleRank('manager')
				&& $this->members->countActiveManagers($collectionId, $target) === 0) {
				throw new VaultException('last_manager', 'Promote another manager before demoting the last one', 409);
			}
			$expected = (int)$row->getVersion();
			$row->setRole($role);
			$row->setVersion($expected + 1);
			$row->setUpdatedAt(self::now());
			$this->updateMemberOrConflict($row, $expected);
			$this->audit->record($actor, 'member_role', (string)$collectionId, $ip);
			return $row;
		});
	}


	public function setMemberExpiry(string $actor, int $collectionId, string $target, array $params, ?string $ip): CollMemberEntity
	{
		[, $expRaw] = VaultKeyService::pickParam($params, 'expires_at', 'expiresAt');
		$expiresAt = $this->parseExpiry($expRaw);
		return $this->items->transaction(function () use ($actor, $collectionId, $target, $expiresAt, $ip): CollMemberEntity {
			$this->collections->lockCollection($collectionId);
			$this->assertActiveRole($actor, $collectionId, 'manager');
			$row = $this->members->findMember($collectionId, $target);
			if ($row === null || $row->getStatus() === 'removed') {
				throw self::notFound();
			}
			$expected = (int)$row->getVersion();
			$row->setExpiresAt($expiresAt);
			$row->setVersion($expected + 1);
			$row->setUpdatedAt(self::now());
			$this->updateMemberOrConflict($row, $expected);
			$this->audit->record($actor, 'member_role', (string)$collectionId, $ip);
			return $row;
		});
	}

	// ── wrap handover + ack (VC-09 ceremony server legs) ──────────────────

	/**
	 * Editor+ submits a CK seal for a pending member. The server
	 * cannot validate the seal against the pubkey; the recipient's
	 * ack is the acceptance proof. Stale key_version → 409 refetch.
	 */

	public function submitWrap(string $actor, int $collectionId, array $params, ?string $ip): CollMemberEntity
	{
		[, $target] = VaultKeyService::pickParam($params, 'uid');
		if (!is_string($target) || $target === '') {
			throw new VaultException('validation_failed', 'Missing or invalid field: uid', 422);
		}
		[, $keyVersion] = VaultKeyService::pickParam($params, 'key_version', 'keyVersion');
		if (!is_int($keyVersion)) {
			throw new VaultException('key_version_conflict', 'Collection key has rotated — refetch and re-seal', 409);
		}
		[, $wrappedCk] = VaultKeyService::pickParam($params, 'wrapped_ck', 'wrappedCk');
		if (!is_string($wrappedCk) || $wrappedCk === '') {
			throw new VaultException('validation_failed', 'Missing or invalid field: wrapped_ck', 422);
		}
		VaultKeyService::assertValidSealEnvelope($wrappedCk, 'wrapped_ck');

		// Atlas Lens 1: key_version is re-checked against the FRESH collection
		// row under the same lock rotation commits with — a seal made against
		// CK(n) can no longer land after CK(n+1) committed.
		return $this->items->transaction(function () use ($actor, $collectionId, $target, $keyVersion, $wrappedCk, $ip): CollMemberEntity {
			$this->collections->lockCollection($collectionId);
			['collection' => $coll] = $this->assertActiveRole($actor, $collectionId, 'editor');
			$row = $this->members->findMember($collectionId, $target);
			if ($row === null || $row->getStatus() === 'removed') {
				throw self::notFound();
			}
			if ($row->getStatus() !== 'pending') {
				throw new VaultException('wrap_not_pending', 'Member already holds the collection key', 409);
			}
			if ($keyVersion !== (int)$coll->getKeyVersion()) {
				throw new VaultException('key_version_conflict', 'Collection key has rotated — refetch and re-seal', 409);
			}
			if ($this->vaultKeys->pubkeyFor($target) === null) {
				throw new VaultException('pubkey_not_found', 'Recipient has no VaultCheck pubkey yet', 404);
			}
			$expected = (int)$row->getVersion();
			$row->setWrappedCk($wrappedCk);
			$row->setVersion($expected + 1);
			$row->setUpdatedAt(self::now());
			if (!$this->members->updateCas($row, $expected)) {
				throw new VaultException('key_version_conflict', 'Collection key has rotated — refetch and re-seal', 409);
			}
			$this->audit->record($actor, 'wrap_fulfilled', (string)$collectionId, $ip);
			return $row;
		});
	}

	/** Recipient acknowledges a fulfilled wrap → active (VC-08 ack gate). */

	public function ack(string $uid, int $collectionId, ?string $ip): CollMemberEntity
	{
		return $this->items->transaction(function () use ($uid, $collectionId, $ip): CollMemberEntity {
			$this->collections->lockCollection($collectionId);
			['member' => $row] = $this->ownMembership($uid, $collectionId);
			if ($row->getStatus() === 'active') {
				return $row; // idempotent
			}
			if ($row->getWrappedCk() === null) {
				throw new VaultException('wrap_not_ready', 'No key handover has arrived yet', 409);
			}
			$expected = (int)$row->getVersion();
			$now = self::now();
			$row->setStatus('active');
			$row->setAckedAt($now);
			$row->setVersion($expected + 1);
			$row->setUpdatedAt($now);
			if (!$this->members->updateCas($row, $expected)) {
				// A concurrent ack won the race — same outcome, idempotent success.
				$fresh = $this->members->findMember($collectionId, $uid);
				if ($fresh !== null && $fresh->getStatus() === 'active') {
					return $fresh;
				}
				throw self::memberConflict();
			}
			$this->audit->record($uid, 'member_ack', (string)$collectionId, $ip);
			return $row;
		});
	}

	/**
	 * MOMOS 2026-12-24 F-02: `userManager->get() !== null` alone made
	 * addMember a uid-existence oracle even when the admin restricted
	 * enumeration to own groups — every answer confirmed existence. Under
	 * `shareapi_restrict_user_enumeration_to_group` a foreign uid answers
	 * the same 'Unknown user' as a nonexistent one: nothing to learn.
	 */
	private function targetVisibleTo(string $actor, string $uid): bool
	{
		$target = $this->userManager->get($uid);
		if ($target === null) {
			return false;
		}
		if (!$this->config->getSystemValueBool('shareapi_restrict_user_enumeration_to_group', false)) {
			return true;
		}
		$actorUser = $this->userManager->get($actor);
		if ($actorUser === null) {
			return false;
		}
		return array_intersect(
			$this->groupManager->getUserGroupIds($actorUser),
			$this->groupManager->getUserGroupIds($target),
		) !== [];
	}

	/** Same restriction for group linkage: foreign gids are 'Unknown group'. */
	private function groupVisibleTo(string $actor, string $gid): bool
	{
		if (!$this->groupManager->groupExists($gid)) {
			return false;
		}
		if (!$this->config->getSystemValueBool('shareapi_restrict_user_enumeration_to_group', false)) {
			return true;
		}
		$actorUser = $this->userManager->get($actor);
		return $actorUser !== null
			&& in_array($gid, $this->groupManager->getUserGroupIds($actorUser), true);
	}

	// ── group linkage (VC-09) ─────────────────────────────────────────────


	public function linkGroup(string $actor, int $collectionId, array $params, ?string $ip): CollGroupEntity
	{
		// F-02 ordering: same deny-first gate as addMember.
		$this->assertActiveRole($actor, $collectionId, 'manager');
		[, $gid] = VaultKeyService::pickParam($params, 'gid');
		if (!is_string($gid) || $gid === '' || !$this->groupVisibleTo($actor, $gid)) {
			throw new VaultException('validation_failed', 'Unknown group', 422);
		}
		$role = $this->parseRole($params['role'] ?? null, 'viewer');
		return $this->items->transaction(function () use ($actor, $collectionId, $gid, $role, $ip): CollGroupEntity {
			$this->collections->lockCollection($collectionId);
			$this->assertActiveRole($actor, $collectionId, 'manager');
			$link = $this->groups->findLink($collectionId, $gid);
			if ($link === null) {
				$link = new CollGroupEntity();
				$link->setCollectionId($collectionId);
				$link->setGid($gid);
				$link->setCreatedAt(self::now());
				$link = $this->insertGroupLinkRow($link);
			}
			$link->setRole($role);
			$link->setAddedBy($actor);
			$link = $this->updateGroupLinkRow($link);
			$this->syncGroupMembers($collectionId, $gid, $role, $actor);
			$this->audit->record($actor, 'coll_group_link', (string)$collectionId, $ip);
			return $link;
		});
	}

	public function unlinkGroup(string $actor, int $collectionId, string $gid, ?string $ip): void
	{
		$this->items->transaction(function () use ($actor, $collectionId, $gid, $ip): void {
			$this->collections->lockCollection($collectionId);
			$this->assertActiveRole($actor, $collectionId, 'manager');
			$link = $this->groups->findLink($collectionId, $gid);
			if ($link === null) {
				throw self::notFound();
			}
			$this->groups->delete($link);
			$this->revokeGroupRows($collectionId, $gid);
			$this->audit->record($actor, 'coll_group_unlink', (string)$collectionId, $ip);
		});
	}

	/** Insert a membership natural key; a losing race re-reads the winner. */
	private function insertMemberRow(CollMemberEntity $row): CollMemberEntity
	{
		try {
			return $this->members->insert($row);
		} catch (\Throwable $e) {
			if (!UniqueConflict::isUniqueConstraintViolation($e)) {
				throw $e;
			}
			$winner = $this->members->findMember((int)$row->getCollectionId(), (string)$row->getUid());
			if ($winner !== null && $this->sameMembershipWrite($winner, $row)) {
				return $winner;
			}
			throw new VaultException('member_conflict', 'Collection membership conflict — refresh and retry', 409, $e);
		}
	}

	/** Two racing inserts converge only when they requested the same membership state. */
	private function sameMembershipWrite(CollMemberEntity $a, CollMemberEntity $b): bool
	{
		$aExpires = $a->getExpiresAt()?->format(DATE_ATOM);
		$bExpires = $b->getExpiresAt()?->format(DATE_ATOM);
		return $a->getRole() === $b->getRole()
			&& $a->getWrappedCk() === $b->getWrappedCk()
			&& $a->getStatus() === $b->getStatus()
			&& $a->getSource() === $b->getSource()
			&& $a->getAddedBy() === $b->getAddedBy()
			&& $aExpires === $bExpires;
	}

	/** Insert a group link natural key; a losing race re-reads the winner. */
	private function insertGroupLinkRow(CollGroupEntity $row): CollGroupEntity
	{
		try {
			return $this->groups->insert($row);
		} catch (\Throwable $e) {
			if (!UniqueConflict::isUniqueConstraintViolation($e)) {
				throw $e;
			}
			$winner = $this->groups->findLink((int)$row->getCollectionId(), (string)$row->getGid());
			if ($winner !== null) {
				return $winner;
			}
			throw new VaultException('group_link_conflict', 'Collection group link conflict — refresh and retry', 409, $e);
		}
	}

	/** Group-link unique columns are immutable; translate impossible residual collisions. */
	private function updateGroupLinkRow(CollGroupEntity $row): CollGroupEntity
	{
		try {
			return $this->groups->update($row);
		} catch (\Throwable $e) {
			if (UniqueConflict::isUniqueConstraintViolation($e)) {
				throw new VaultException('group_link_conflict', 'Collection group link conflict — refresh and retry', 409, $e);
			}
			throw $e;
		}
	}

	/** Create/refresh pending group-sourced rows for current group members. */
	private function syncGroupMembers(int $collectionId, string $gid, string $role, string $addedBy): void
	{
		$group = $this->groupManager->get($gid);
		if ($group === null) {
			return;
		}
		$now = self::now();
		foreach ($group->getUsers() as $user) {
			$uid = $user->getUID();
			$row = $this->members->findMember($collectionId, $uid);
			if ($row !== null && $row->getSource() === 'direct' && $row->getStatus() !== 'removed') {
				continue; // direct membership kept (effective role = max)
			}
			$expectedVersion = null;
			if ($row === null) {
				$row = new CollMemberEntity();
				$row->setCollectionId($collectionId);
				$row->setUid($uid);
				$row->setCreatedAt($now);
				$row->setVersion(1);
			} elseif ($row->getStatus() === 'removed') {
				$expectedVersion = (int)$row->getVersion();
				$row->setVersion($expectedVersion + 1);
			} else {
				continue; // already a group member (active/pending keeps wrap)
			}
			$row->setRole($role);
			$row->setWrappedCk(null);
			$row->setStatus('pending');
			$row->setSource('group');
			$row->setAddedBy($addedBy);
			$row->setAckedAt(null);
			$row->setUpdatedAt($now);
			if ($row->getId() === null) {
				$this->insertMemberRow($row);
			} elseif ($expectedVersion !== null) {
				$this->updateMemberCasQuiet($row, $expectedVersion);
			}
		}
	}

	/** Flip group-sourced rows (one group) to removed + rotation flag. */
	private function revokeGroupRows(int $collectionId, string $gid): void
	{
		$group = $this->groupManager->get($gid);
		$now = self::now();
		$needRotation = false;
		foreach ($this->members->findGroupRows($collectionId) as $row) {
			// Only rows whose membership came from THIS group leave; a
			// row sourced by another group keeps its path in.
			if ($group !== null && $group->getUsers() !== []) {
				$inGroup = false;
				foreach ($group->getUsers() as $u) {
					if ($u->getUID() === $row->getUid()) {
						$inGroup = true;
						break;
					}
				}
				if (!$inGroup) {
					continue;
				}
			}
			$coll = $this->collections->findById($collectionId);
			if ($coll === null || (int)$coll->getTombstone() === 1) {
				return;
			}
			$needRotation = $needRotation || $row->getStatus() === 'active' || $row->getWrappedCk() !== null;
			$expected = (int)$row->getVersion();
			$row->setStatus('removed');
			$row->setWrappedCk(null);
			$row->setVersion($expected + 1);
			$row->setUpdatedAt($now);
			$this->updateMemberCasQuiet($row, $expected);
		}
		if ($needRotation) {
			$this->collections->setRotationPendingFlag($collectionId, 1);
		}
	}

	/**
	 * Group-event sync entry points (called by the listener AFTER its
	 * IManager cross-check, SEC-A03 — payloads are never trusted here).
	 */

	public function applyGroupJoin(string $uid, string $gid): void
	{
		foreach ($this->groups->findByGid($gid) as $link) {
			$collId = (int)$link->getCollectionId();
			// Atlas Lens 1: group-event legs take the same collection lock and
			// CAS-write as direct mutations — a listener payload can never
			// resurrect a row a manager just removed.
			$this->items->transaction(function () use ($uid, $collId, $link): void {
				$this->collections->lockCollection($collId);
				$coll = $this->collections->findById($collId);
				if ($coll === null || (int)$coll->getTombstone() === 1) {
					return;
				}
				$row = $this->members->findMember($collId, $uid);
				if ($row !== null && $row->getStatus() !== 'removed') {
					return; // direct or existing group membership stands
				}
				$now = self::now();
				$expected = null;
				if ($row === null) {
					$row = new CollMemberEntity();
					$row->setCollectionId($collId);
					$row->setUid($uid);
					$row->setCreatedAt($now);
					$row->setVersion(1);
				} else {
					$expected = (int)$row->getVersion();
					$row->setVersion($expected + 1);
				}
				$row->setRole($link->getRole());
				$row->setWrappedCk(null);
				$row->setStatus('pending');
				$row->setSource('group');
				$row->setAddedBy(null);
				$row->setExpiresAt(null);
				$row->setAckedAt(null);
				$row->setUpdatedAt($now);
				if ($expected === null) {
					$this->insertMemberRow($row);
				} else {
					$this->updateMemberCasQuiet($row, $expected);
				}
			});
		}
	}


	public function applyGroupLeave(string $uid, string $gid): void
	{
		foreach ($this->groups->findByGid($gid) as $link) {
			$collId = (int)$link->getCollectionId();
			$this->items->transaction(function () use ($uid, $collId): void {
				$this->collections->lockCollection($collId);
				$row = $this->members->findMember($collId, $uid);
				if ($row === null || $row->getSource() !== 'group' || $row->getStatus() === 'removed') {
					return;
				}
				$needRotation = $row->getStatus() === 'active' || $row->getWrappedCk() !== null;
				$expected = (int)$row->getVersion();
				$row->setStatus('removed');
				$row->setWrappedCk(null);
				$row->setVersion($expected + 1);
				$row->setUpdatedAt(self::now());
				if (!$this->updateMemberCasQuiet($row, $expected)) {
					return;
				}
				if ($needRotation) {
					$this->collections->setRotationPendingFlag($collId, 1);
				}
			});
		}
	}

	/** NC group deleted → treated as all-removed for its links (VC-09). */

	public function applyGroupDeleted(string $gid): void
	{
		foreach ($this->groups->findByGid($gid) as $link) {
			$collId = (int)$link->getCollectionId();
			$this->items->transaction(function () use ($collId, $gid): void {
				$this->collections->lockCollection($collId);
				$freshLink = $this->groups->findLink($collId, $gid);
				if ($freshLink !== null) {
					$this->groups->delete($freshLink);
				}
				$now = self::now();
				$needRotation = false;
				foreach ($this->members->findGroupRows($collId) as $row) {
					$needRotation = $needRotation || $row->getStatus() === 'active' || $row->getWrappedCk() !== null;
					$expected = (int)$row->getVersion();
					$row->setStatus('removed');
					$row->setWrappedCk(null);
					$row->setVersion($expected + 1);
					$row->setUpdatedAt($now);
					$this->updateMemberCasQuiet($row, $expected);
				}
				if ($needRotation) {
					$this->collections->setRotationPendingFlag($collId, 1);
				}
				$coll = $this->collections->findById($collId);
				if ($coll !== null && (int)$coll->getTombstone() !== 1) {
					$this->evaluateLastMember($coll);
				}
			});
		}
	}

	// ── CK rotation (VC-09, ARCH-14/16) ───────────────────────────────────

	/**
	 * Atomic rotation commit: CAS key_version, apply new member seals
	 * and item CEK re-wraps in ONE transaction under the collection
	 * row lock (lock order: collection before items). The server
	 * requires wraps for exactly the active member set and item wraps
	 * for exactly the live item set — a partial ceremony never commits.
	 *
	 * @param array<string,mixed> $params {base_key_version, wraps:{uid:seal}, item_wraps:{item_id:envelope}}
	 */
	public function rotate(string $actor, int $collectionId, array $params, ?string $ip): CollectionEntity
	{
		// Manager-only (PRODUCT-SPEC role table): rotation overwrites every
		// member wrap + item CEK with server-unverifiable seals, so an
		// editor must never be able to brick/take over the collection
		// (Atlas Lens 2). Editors keep wrap fulfillment (submitWrap).
		$this->assertActiveRole($actor, $collectionId, 'manager');
		[, $baseRaw] = VaultKeyService::pickParam($params, 'base_key_version', 'baseKeyVersion');
		if (!is_int($baseRaw)) {
			throw new VaultException('validation_failed', 'base_key_version (int) is required', 422);
		}
		[, $wrapsRaw] = VaultKeyService::pickParam($params, 'wraps');
		[, $itemWrapsRaw] = VaultKeyService::pickParam($params, 'item_wraps', 'itemWraps');
		if (!is_array($wrapsRaw) || !is_array($itemWrapsRaw)) {
			throw new VaultException('validation_failed', 'wraps and item_wraps objects are required', 422);
		}

		$coll = $this->items->transaction(function () use ($actor, $collectionId, $baseRaw, $wrapsRaw, $itemWrapsRaw, $ip): CollectionEntity {
			$this->collections->lockCollection($collectionId);
			$coll = $this->collections->findById($collectionId);
			if ($coll === null || (int)$coll->getTombstone() === 1) {
				throw self::notFound();
			}
			// Role re-checked under the lock: a demotion racing the commit
			// must not slip a rotation through on the pre-lock assert.
			$this->assertActiveRole($actor, $collectionId, 'manager');
			if ($baseRaw !== (int)$coll->getKeyVersion()) {
				throw new VaultException('key_version_conflict', 'Collection key has rotated — refetch and re-rotate', 409);
			}

			$activeMembers = [];
			foreach ($this->members->findByCollection($collectionId) as $m) {
				if ($m->getStatus() === 'active' && !$this->isExpired($m)) {
					$activeMembers[$m->getUid()] = $m;
				}
			}
			foreach (array_keys($wrapsRaw) as $uid) {
				if (!isset($activeMembers[(string)$uid])) {
					throw new VaultException('validation_failed', 'Wrap for non-active member', 422);
				}
			}
			if (count($wrapsRaw) !== count($activeMembers)) {
				throw new VaultException('rotation_incomplete', 'Rotation must seal the new key to every active member', 422);
			}
			foreach ($wrapsRaw as $uid => $seal) {
				if (!is_string($seal)) {
					throw new VaultException('validation_failed', 'Invalid wrap seal', 422);
				}
				VaultKeyService::assertValidSealEnvelope($seal, 'wraps.' . $uid);
			}

			$liveItemIds = $this->items->findActiveItemIdsByCollection($collectionId);
			$wrapIds = array_map(strval(...), array_keys($itemWrapsRaw));
			$sortedA = $liveItemIds;
			$sortedB = $wrapIds;
			sort($sortedA);
			sort($sortedB);
			if ($sortedA !== $sortedB) {
				throw new VaultException('rotation_incomplete', 'Rotation must re-wrap every live item', 422);
			}
			foreach ($itemWrapsRaw as $itemId => $env) {
				if (!is_string($env)) {
					throw new VaultException('validation_failed', 'Invalid item wrap', 422);
				}
				VaultKeyService::assertValidEnvelope($env, 'item_wraps.' . $itemId, VaultKeyService::WRAPPED_KEY_BYTES);
			}

			$now = self::now();
			foreach ($wrapsRaw as $uid => $seal) {
				$m = $activeMembers[(string)$uid];
				$expected = (int)$m->getVersion();
				$m->setWrappedCk($seal);
				$m->setVersion($expected + 1);
				$m->setUpdatedAt($now);
				if (!$this->members->updateCas($m, $expected)) {
					throw self::memberConflict();
				}
			}
			// Pending wraps sealed against CK(n) die with the rotation: clear
			// them so a later ack can never activate an old-key seal (Lens 1).
			foreach ($this->members->findByCollection($collectionId) as $m) {
				if ($m->getStatus() === 'pending' && $m->getWrappedCk() !== null) {
					$expected = (int)$m->getVersion();
					$m->setWrappedCk(null);
					$m->setVersion($expected + 1);
					$m->setUpdatedAt($now);
					if (!$this->members->updateCas($m, $expected)) {
						throw self::memberConflict();
					}
				}
			}
			foreach ($itemWrapsRaw as $itemId => $env) {
				$item = $this->items->findByCollectionAndItemId($collectionId, (string)$itemId);
				if ($item !== null) {
					$this->items->updateWrappedCek((int)$item->getId(), $env, $now);
				}
			}

			$coll->setKeyVersion((int)$coll->getKeyVersion() + 1);
			$coll->setRotationPending(0);
			$coll->setUpdatedAt($now);
			if (!$this->collections->updateKeyVersionCas($coll, $baseRaw)) {
				throw new VaultException('key_version_conflict', 'Collection key has rotated — refetch and re-rotate', 409);
			}
			return $coll;
		});
		// The most destructive member-level op MUST leave a row in the
		// manager audit view — the whitelisted 'key_rotated' action was
		// previously dead (MOMOS 2026-12-15 finding 3).
		$this->audit->record($actor, 'key_rotated', (string)$collectionId, $ip);
		// VC-19: committed rotation → trustee packages scoped to this
		// collection carry a stale CK; flag them for owner re-seal.
		if ($this->dmsRekeyHook !== null) {
			try {
				($this->dmsRekeyHook)($collectionId);
			} catch (\Throwable $e) {
				$this->logger->warning('vaultcheck DMS rekey flag failed for collection ' . $collectionId . ': ' . $e->getMessage());
			}
		}
		return $coll;
	}

	// ── retention + erasure helpers ───────────────────────────────────────

	/** Flip expired memberships (daily job leg); sets rotation flags. */
	public function expireDueMemberships(): int
	{
		$now = self::now();
		$collIds = $this->members->expireDue($now);
		foreach ($collIds as $collId) {
			$coll = $this->collections->findById($collId);
			if ($coll !== null && (int)$coll->getTombstone() !== 1) {
				$coll->setRotationPending(1);
				$this->collections->setRotationPendingFlag($collId, 1);
			}
		}
		return count($collIds);
	}

	/**
	 * User-deletion leg (VC-02): evaluate last-member/last-manager
	 * consequences, flag rotation where the deleted user held a wrap,
	 * then delete their membership rows. Collections they managed
	 * keep living under remaining members.
	 */

	public function eraseUserMemberships(string $uid): void
	{
		$affected = [];
		$holderCollIds = [];
		foreach ($this->members->findAllByUid($uid) as $row) {
			$collId = (int)$row->getCollectionId();
			$affected[$collId] = true;
			if ($row->getStatus() === 'active' || $row->getWrappedCk() !== null) {
				$holderCollIds[] = $collId;
			}
		}
		foreach (array_unique($holderCollIds) as $collId) {
			$this->items->transaction(function () use ($collId): void {
				$this->collections->lockCollection($collId);
				$this->collections->setRotationPendingFlag($collId, 1);
			});
		}
		$this->members->deleteByUid($uid);
		// Collections whose last active member was the deleted user:
		// their ciphertext is unreadable now — tombstone path (30 d).
		foreach (array_keys($affected) as $collId) {
			$coll = $this->collections->findById($collId);
			if ($coll !== null && (int)$coll->getTombstone() !== 1) {
				$this->evaluateLastMember($coll);
			}
		}
	}

	// ── serialization ─────────────────────────────────────────────────────

	/** @return array<string,mixed> */
	public static function serializeMembership(CollectionEntity $coll, CollMemberEntity $row, string $effectiveRole): array
	{
		$fmt = static fn (?\DateTime $dt): ?string => $dt?->format(DATE_ATOM);
		return [
			'collection_id' => (int)$coll->getId(),
			'name_ct' => $coll->getNameCt(),
			'key_version' => (int)$coll->getKeyVersion(),
			'rotation_pending' => (int)$coll->getRotationPending() === 1,
			'role' => $effectiveRole,
			'status' => $row->getStatus(),
			'source' => $row->getSource(),
			'wrapped_ck' => $row->getWrappedCk(),
			'expires_at' => $fmt($row->getExpiresAt()),
			'created_at' => $fmt($coll->getCreatedAt()),
			'acked_at' => $fmt($row->getAckedAt()),
			'member_since' => $fmt($row->getCreatedAt()),
		];
	}

	/** @return array<string,mixed> */
	public function serializeMemberRow(CollMemberEntity $m): array
	{
		$fmt = static fn (?\DateTime $dt): ?string => $dt?->format(DATE_ATOM);
		$user = $this->userManager->get($m->getUid());
		return [
			'uid' => $m->getUid(),
			'display_name' => $user?->getDisplayName() ?? $m->getUid(),
			'role' => $m->getRole(),
			'effective_role' => $this->effectiveRole((int)$m->getCollectionId(), $m->getUid()) ?? $m->getRole(),
			'status' => $m->getStatus(),
			'source' => $m->getSource(),
			'has_wrap' => $m->getWrappedCk() !== null,
			'expires_at' => $fmt($m->getExpiresAt()),
			'created_at' => $fmt($m->getCreatedAt()),
			'acked_at' => $fmt($m->getAckedAt()),
		];
	}
}
