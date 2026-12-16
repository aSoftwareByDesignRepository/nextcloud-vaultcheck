<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Alexander Mäule <info@software-by-design.de>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\VaultCheck\Db;

use OCA\VaultCheck\Support\UniqueConflict;
use OCP\AppFramework\Db\DoesNotExistException;
use OCP\AppFramework\Db\QBMapper;
use OCP\IDBConnection;

/** @template-extends QBMapper<ItemEntity> */
class ItemMapper extends QBMapper
{
	public function __construct(IDBConnection $db)
	{
		parent::__construct($db, 'vc_item', ItemEntity::class);
	}

	/**
	 * Run $fn inside a DB transaction (ADV-17a). Delegates to
	 * IDBConnection::transactional() where the platform provides it;
	 * NC 35 only exposes begin/commit/rollBack, so fall back to those
	 * (no-op nesting: a closure run inside an outer transaction joins it).
	 *
	 * @template T
	 * @param callable():T $fn
	 * @return T
	 */
	public function transaction(callable $fn): mixed
	{
		if (method_exists($this->db, 'transactional')) {
			return $this->db->transactional($fn);
		}
		if ($this->db->inTransaction()) {
			return $fn();
		}
		$this->db->beginTransaction();
		try {
			$result = $fn();
			$this->db->commit();
			return $result;
		} catch (\Throwable $e) {
			$this->db->rollBack();
			throw $e;
		}
	}

	/**
	 * Row-lock the user's vault row (SELECT id FROM vc_vault WHERE
	 * uid=:uid FOR UPDATE) — serializes concurrent item creates per user
	 * so the quota check + insert cannot race (ADV-17a). Must be called
	 * inside {@see transaction()}; no-op when the user has no vault row
	 * (nothing to lock) or on platforms without row locks (SQLite).
	 */
	public function lockUserVault(string $uid): void
	{
		$platform = $this->db->getDatabaseProvider();
		if (!in_array($platform, [IDBConnection::PLATFORM_MYSQL, IDBConnection::PLATFORM_POSTGRES, IDBConnection::PLATFORM_ORACLE], true)) {
			return;
		}
		$qb = $this->db->getQueryBuilder();
		$qb->select('id')
			->from('*PREFIX*vc_vault')
			->where($qb->expr()->eq('uid', $qb->createNamedParameter($uid)));
		$sql = $qb->getSQL() . ' FOR UPDATE';
		$result = $this->db->executeQuery($sql, $qb->getParameters(), $qb->getParameterTypes());
		$result->fetchAll();
		$result->closeCursor();
	}

	/** Personal-zone row only (collection_id IS NULL), VC-02/VC-08. */
	public function findByUidAndItemId(string $uid, string $itemId): ?ItemEntity
	{
		$qb = $this->db->getQueryBuilder();
		$qb->select('*')->from($this->getTableName())
			->where($qb->expr()->eq('uid', $qb->createNamedParameter($uid)))
			->andWhere($qb->expr()->eq('item_id', $qb->createNamedParameter($itemId)))
			->andWhere($qb->expr()->isNull('collection_id'));
		try {
			return $this->findEntity($qb);
		} catch (DoesNotExistException) {
			return null;
		}
	}

	/** Collection-zone row by (collection_id, item_id), VC-08. */
	public function findByCollectionAndItemId(int $collectionId, string $itemId): ?ItemEntity
	{
		$qb = $this->db->getQueryBuilder();
		$qb->select('*')->from($this->getTableName())
			->where($qb->expr()->eq('collection_id', $qb->createNamedParameter($collectionId, \OCP\DB\QueryBuilder\IQueryBuilder::PARAM_INT)))
			->andWhere($qb->expr()->eq('item_id', $qb->createNamedParameter($itemId)));
		try {
			return $this->findEntity($qb);
		} catch (DoesNotExistException) {
			return null;
		}
	}

	/**
	 * Visible stream (VC-02 zone union): own personal rows plus every
	 * row of the given active collections, in sync order.
	 *
	 * @param list<int> $collectionIds
	 * @return list<ItemEntity>
	 */
	public function findAllVisible(string $uid, array $collectionIds): array
	{
		$qb = $this->db->getQueryBuilder();
		$qb->select('*')->from($this->getTableName())
			->where($qb->expr()->orX(
				$qb->expr()->andX(
					$qb->expr()->eq('uid', $qb->createNamedParameter($uid)),
					$qb->expr()->isNull('collection_id'),
				),
				...($collectionIds === [] ? [] : [
					$qb->expr()->in('collection_id', $qb->createParameter('vcCollIds')),
				]),
			))
			->orderBy('updated_at', 'ASC')->addOrderBy('id', 'ASC');
		if ($collectionIds !== []) {
			$qb->setParameter('vcCollIds', $collectionIds, \OCP\DB\QueryBuilder\IQueryBuilder::PARAM_INT_ARRAY);
		}
		return $this->findEntities($qb);
	}

	/**
	 * Allocate the next commit-order sync sequence (Atlas Lens 1).
	 * MUST run inside a transaction: the vc_sync_counter row lock
	 * serializes allocation, so sequence order == commit order and a
	 * delta cursor can never skip a same-second low-id commit again.
	 */
	public function nextSyncSeq(): int
	{
		return $this->nextSyncSeqAttempt(0);
	}

	private function nextSyncSeqAttempt(int $attempt): int
	{
		$qb = $this->db->getQueryBuilder();
		$qb->select('seq')->from('vc_sync_counter')
			->where($qb->expr()->eq('id', $qb->createNamedParameter(1, \OCP\DB\QueryBuilder\IQueryBuilder::PARAM_INT)));
		$platform = $this->db->getDatabaseProvider();
		if (in_array($platform, [\OCP\IDBConnection::PLATFORM_MYSQL, \OCP\IDBConnection::PLATFORM_POSTGRES, \OCP\IDBConnection::PLATFORM_ORACLE], true)) {
			$sql = $qb->getSQL() . ' FOR UPDATE';
			$result = $this->db->executeQuery($sql, $qb->getParameters(), $qb->getParameterTypes());
			$row = $result->fetch();
			$result->closeCursor();
		} else {
			$row = $qb->executeQuery()->fetch();
		}
		if ($row === false) {
			$ins = $this->db->getQueryBuilder();
			$ins->insert('vc_sync_counter')
				->values([
					'id' => $ins->createNamedParameter(1, \OCP\DB\QueryBuilder\IQueryBuilder::PARAM_INT),
					'seq' => $ins->createNamedParameter(0, \OCP\DB\QueryBuilder\IQueryBuilder::PARAM_INT),
				]);
			try {
				$ins->executeStatement();
			} catch (\Throwable $e) {
				if (!UniqueConflict::isUniqueConstraintViolation($e)) {
					throw $e;
				}
				// Concurrent first-allocation won the unique id=1 insert race;
				// re-read that winner below. Any other database failure is fatal.
			}
			if ($attempt >= 1) {
				throw new \RuntimeException('Sync counter winner row did not become visible after a unique collision');
			}
			return $this->nextSyncSeqAttempt($attempt + 1);
		}
		$next = (int)$row['seq'] + 1;
		$upd = $this->db->getQueryBuilder();
		$upd->update('vc_sync_counter')
			->set('seq', $upd->createNamedParameter($next, \OCP\DB\QueryBuilder\IQueryBuilder::PARAM_INT))
			->where($upd->expr()->eq('id', $upd->createNamedParameter(1, \OCP\DB\QueryBuilder\IQueryBuilder::PARAM_INT)));
		$upd->executeStatement();
		return $next;
	}

	/**
	 * Visible rows with sync_seq strictly after the cursor sequence,
	 * in commit order (Atlas Lens 1).
	 *
	 * @param list<int> $collectionIds
	 * @return list<ItemEntity>
	 */
	public function findVisibleSince(string $uid, array $collectionIds, int $seq): array
	{
		$qb = $this->db->getQueryBuilder();
		$zone = $collectionIds === []
			? $qb->expr()->andX(
				$qb->expr()->eq('uid', $qb->createNamedParameter($uid)),
				$qb->expr()->isNull('collection_id'),
			)
			: $qb->expr()->orX(
				$qb->expr()->andX(
					$qb->expr()->eq('uid', $qb->createNamedParameter($uid)),
					$qb->expr()->isNull('collection_id'),
				),
				$qb->expr()->in('collection_id', $qb->createParameter('vcCollIds')),
			);
		$qb->select('*')->from($this->getTableName())
			->where($zone)
			->andWhere($qb->expr()->gt('sync_seq', $qb->createNamedParameter($seq, \OCP\DB\QueryBuilder\IQueryBuilder::PARAM_INT)))
			->orderBy('sync_seq', 'ASC')->addOrderBy('id', 'ASC');
		if ($collectionIds !== []) {
			$qb->setParameter('vcCollIds', $collectionIds, \OCP\DB\QueryBuilder\IQueryBuilder::PARAM_INT_ARRAY);
		}
		return $this->findEntities($qb);
	}

	/**
	 * Rows authored by $uid (VC-17 export): own personal rows plus own
	 * rows inside the given active collections. Other members' rows
	 * are explicitly not exportable.
	 *
	 * @param list<int> $collectionIds
	 * @return list<ItemEntity>
	 */
	public function findAuthoredByUid(string $uid, array $collectionIds): array
	{
		$qb = $this->db->getQueryBuilder();
		$qb->select('*')->from($this->getTableName())
			->where($qb->expr()->eq('uid', $qb->createNamedParameter($uid)))
			->andWhere($qb->expr()->orX(
				$qb->expr()->isNull('collection_id'),
				...($collectionIds === [] ? [] : [
					$qb->expr()->in('collection_id', $qb->createParameter('vcExpCollIds')),
				]),
			))
			->orderBy('updated_at', 'ASC')->addOrderBy('id', 'ASC');
		if ($collectionIds !== []) {
			$qb->setParameter('vcExpCollIds', $collectionIds, \OCP\DB\QueryBuilder\IQueryBuilder::PARAM_INT_ARRAY);
		}
		return $this->findEntities($qb);
	}

	/** @return list<ItemEntity> every row of a collection (rotation, VC-09) */
	public function findByCollection(int $collectionId): array
	{
		$qb = $this->db->getQueryBuilder();
		$qb->select('*')->from($this->getTableName())
			->where($qb->expr()->eq('collection_id', $qb->createNamedParameter($collectionId, \OCP\DB\QueryBuilder\IQueryBuilder::PARAM_INT)))
			->orderBy('id', 'ASC');
		return $this->findEntities($qb);
	}

	/** @return list<string> item_ids of non-tombstone rows in a collection */
	public function findActiveItemIdsByCollection(int $collectionId): array
	{
		$qb = $this->db->getQueryBuilder();
		$qb->select('item_id')->from($this->getTableName())
			->where($qb->expr()->eq('collection_id', $qb->createNamedParameter($collectionId, \OCP\DB\QueryBuilder\IQueryBuilder::PARAM_INT)))
			->andWhere($qb->expr()->eq('tombstone', $qb->createNamedParameter(0, \OCP\DB\QueryBuilder\IQueryBuilder::PARAM_INT)));
		return array_map(static fn (array $r): string => (string)$r['item_id'], $qb->executeQuery()->fetchAll());
	}

	public function countActiveByUid(string $uid): int
	{
		$qb = $this->db->getQueryBuilder();
		$qb->select($qb->func()->count('*', 'cnt'))
			->from($this->getTableName())
			->where($qb->expr()->eq('uid', $qb->createNamedParameter($uid)))
			->andWhere($qb->expr()->eq('tombstone', $qb->createNamedParameter(0, \OCP\DB\QueryBuilder\IQueryBuilder::PARAM_INT)));
		$row = $qb->executeQuery()->fetch();
		return $row === false ? 0 : (int)($row['cnt'] ?? 0);
	}

	/**
	 * Erasure scope for a deleted user (VC-02): personal-zone rows only.
	 * Collection items they authored belong to the shared zone and must
	 * survive under the remaining members (VC-08).
	 */
	public function deleteByUid(string $uid): void
	{
		$qb = $this->db->getQueryBuilder();
		$qb->delete($this->getTableName())
			->where($qb->expr()->eq('uid', $qb->createNamedParameter($uid)))
			->andWhere($qb->expr()->isNull('collection_id'));
		$qb->executeStatement();
	}

	public function deleteByCollection(int $collectionId): void
	{
		$qb = $this->db->getQueryBuilder();
		$qb->delete($this->getTableName())
			->where($qb->expr()->eq('collection_id', $qb->createNamedParameter($collectionId, \OCP\DB\QueryBuilder\IQueryBuilder::PARAM_INT)));
		$qb->executeStatement();
	}

	/** @return list<array{collection_id:?int,item_id:string}> tombstones due for hard purge */
	public function findTombstonesBefore(\DateTime $before): array
	{
		$qb = $this->db->getQueryBuilder();
		$qb->select('collection_id', 'item_id')->from($this->getTableName())
			->where($qb->expr()->eq('tombstone', $qb->createNamedParameter(1, \OCP\DB\QueryBuilder\IQueryBuilder::PARAM_INT)))
			->andWhere($qb->expr()->lt('deleted_at', $qb->createNamedParameter($before->format('Y-m-d H:i:s'))));
		$rows = $qb->executeQuery()->fetchAll();
		return array_map(static fn (array $r): array => [
			'collection_id' => $r['collection_id'] === null ? null : (int)$r['collection_id'],
			'item_id' => (string)$r['item_id'],
		], $rows);
	}

	/**
	 * Atomic CAS update (VC-02 AC: concurrent PUTs on the same base
	 * version → exactly one wins). The UPDATE is conditioned on the
	 * expected version (and non-tombstone), so the loser affects zero
	 * rows instead of silently overwriting the winner's ciphertext —
	 * QBMapper::update() alone carries no version guard.
	 */
	public function updateCas(ItemEntity $item, int $expectedVersion): bool
	{
		$qb = $this->db->getQueryBuilder();
		$qb->update('vc_item')
			->set('collection_id', $qb->createNamedParameter($item->getCollectionId(), $item->getCollectionId() === null ? \OCP\DB\QueryBuilder\IQueryBuilder::PARAM_NULL : \OCP\DB\QueryBuilder\IQueryBuilder::PARAM_INT))
			->set('ciphertext', $qb->createNamedParameter($item->getCiphertext()))
			->set('wrapped_cek', $qb->createNamedParameter($item->getWrappedCek()))
			->set('version', $qb->createNamedParameter((int)$item->getVersion(), \OCP\DB\QueryBuilder\IQueryBuilder::PARAM_INT))
			->set('tombstone', $qb->createNamedParameter((int)$item->getTombstone(), \OCP\DB\QueryBuilder\IQueryBuilder::PARAM_INT))
			->set('source', $qb->createNamedParameter((string)($item->getSource() ?? 'vault')))
			->set('untrusted', $qb->createNamedParameter((int)($item->getUntrusted() ?? 0), \OCP\DB\QueryBuilder\IQueryBuilder::PARAM_INT))
			->set('deleted_at', $qb->createNamedParameter($item->getDeletedAt()?->format('Y-m-d H:i:s')))
			->set('updated_at', $qb->createNamedParameter($item->getUpdatedAt()?->format('Y-m-d H:i:s')))
			->set('sync_seq', $qb->createNamedParameter((int)$item->getSyncSeq(), \OCP\DB\QueryBuilder\IQueryBuilder::PARAM_INT))
			->where($qb->expr()->eq('id', $qb->createNamedParameter((int)$item->getId(), \OCP\DB\QueryBuilder\IQueryBuilder::PARAM_INT)))
			->andWhere($qb->expr()->eq('version', $qb->createNamedParameter($expectedVersion, \OCP\DB\QueryBuilder\IQueryBuilder::PARAM_INT)))
			->andWhere($qb->expr()->eq('tombstone', $qb->createNamedParameter(0, \OCP\DB\QueryBuilder\IQueryBuilder::PARAM_INT)));
		try {
			return (int)$qb->executeStatement() === 1;
		} catch (\Throwable $e) {
			if (!UniqueConflict::isUniqueConstraintViolation($e)) {
				throw $e;
			}
			// Preserve the driver exception for the service layer: it owns the
			// public item_exists/version_conflict contract.
			throw $e;
		}
	}

	/**
	 * Clear the request-link "untrusted" flag (SEC-13 owner approval).
	 * Guarded UPDATE on the row's own id — only an untrusted row flips.
	 * Bumps updated_at + sync_seq so delta clients observe the trust
	 * decision (Atlas Lens 1). Caller must hold a transaction.
	 */
	public function clearUntrusted(int $rowId, \DateTime $now): bool
	{
		$qb = $this->db->getQueryBuilder();
		$qb->update('vc_item')
			->set('untrusted', $qb->createNamedParameter(0, \OCP\DB\QueryBuilder\IQueryBuilder::PARAM_INT))
			->set('updated_at', $qb->createNamedParameter($now->format('Y-m-d H:i:s')))
			->set('sync_seq', $qb->createNamedParameter($this->nextSyncSeq(), \OCP\DB\QueryBuilder\IQueryBuilder::PARAM_INT))
			->where($qb->expr()->eq('id', $qb->createNamedParameter($rowId, \OCP\DB\QueryBuilder\IQueryBuilder::PARAM_INT)))
			->andWhere($qb->expr()->eq('untrusted', $qb->createNamedParameter(1, \OCP\DB\QueryBuilder\IQueryBuilder::PARAM_INT)));
		return (int)$qb->executeStatement() === 1;
	}

	/**
	 * SEC-13 land-time enforcement: an item created from a request-claim
	 * inbox entry is flagged request-sourced + untrusted server-side, so
	 * the marker does not depend on the landing client self-reporting.
	 */
	public function markRequestSourced(int $rowId, string $uid, \DateTime $now): bool
	{
		$qb = $this->db->getQueryBuilder();
		$qb->update('vc_item')
			->set('source', $qb->createNamedParameter('request'))
			->set('untrusted', $qb->createNamedParameter(1, \OCP\DB\QueryBuilder\IQueryBuilder::PARAM_INT))
			->set('updated_at', $qb->createNamedParameter($now->format('Y-m-d H:i:s')))
			->set('sync_seq', $qb->createNamedParameter($this->nextSyncSeq(), \OCP\DB\QueryBuilder\IQueryBuilder::PARAM_INT))
			->where($qb->expr()->eq('id', $qb->createNamedParameter($rowId, \OCP\DB\QueryBuilder\IQueryBuilder::PARAM_INT)))
			->andWhere($qb->expr()->eq('uid', $qb->createNamedParameter($uid)))
			->andWhere($qb->expr()->eq('tombstone', $qb->createNamedParameter(0, \OCP\DB\QueryBuilder\IQueryBuilder::PARAM_INT)));
		return (int)$qb->executeStatement() === 1;
	}

	/** @return list<ItemEntity> every non-tombstone row authored by uid (any zone) — VC-17 export */
	public function findAllAuthoredByUid(string $uid): array
	{
		$qb = $this->db->getQueryBuilder();
		$qb->select('*')->from($this->getTableName())
			->where($qb->expr()->eq('uid', $qb->createNamedParameter($uid)))
			->andWhere($qb->expr()->eq('tombstone', $qb->createNamedParameter(0, \OCP\DB\QueryBuilder\IQueryBuilder::PARAM_INT)))
			->orderBy('id', 'ASC');
		return $this->findEntities($qb);
	}

	/**
	 * Re-wrap a collection item's CEK in place (CK rotation, VC-09):
	 * ciphertext and version untouched (AAD-stable), only the wrap
	 * moves from CK(n) to CK(n+1). Caller holds the collection lock.
	 */
	public function updateWrappedCek(int $rowId, string $wrappedCek, \DateTime $now): void
	{
		$qb = $this->db->getQueryBuilder();
		$qb->update('vc_item')
			->set('wrapped_cek', $qb->createNamedParameter($wrappedCek))
			->set('updated_at', $qb->createNamedParameter($now->format('Y-m-d H:i:s')))
			->set('sync_seq', $qb->createNamedParameter($this->nextSyncSeq(), \OCP\DB\QueryBuilder\IQueryBuilder::PARAM_INT))
			->where($qb->expr()->eq('id', $qb->createNamedParameter($rowId, \OCP\DB\QueryBuilder\IQueryBuilder::PARAM_INT)));
		$qb->executeStatement();
	}

	/** Hard-purge tombstones deleted before $before ('Y-m-d H:i:s' UTC). */
	public function deleteTombstonesBefore(\DateTime $before): int
	{
		$qb = $this->db->getQueryBuilder();
		$qb->delete($this->getTableName())
			->where($qb->expr()->eq('tombstone', $qb->createNamedParameter(1, \OCP\DB\QueryBuilder\IQueryBuilder::PARAM_INT)))
			->andWhere($qb->expr()->lt('deleted_at', $qb->createNamedParameter($before->format('Y-m-d H:i:s'))));
		return (int)$qb->executeStatement();
	}
}
