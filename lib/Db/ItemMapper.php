<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Alexander Mäule <info@software-by-design.de>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\VaultCheck\Db;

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

	public function findByUidAndItemId(string $uid, string $itemId): ?ItemEntity
	{
		$qb = $this->db->getQueryBuilder();
		$qb->select('*')->from($this->getTableName())
			->where($qb->expr()->eq('uid', $qb->createNamedParameter($uid)))
			->andWhere($qb->expr()->eq('item_id', $qb->createNamedParameter($itemId)));
		try {
			return $this->findEntity($qb);
		} catch (DoesNotExistException) {
			return null;
		}
	}

	/** @return list<ItemEntity> all rows (incl. tombstones), sync order */
	public function findAllForUser(string $uid): array
	{
		$qb = $this->db->getQueryBuilder();
		$qb->select('*')->from($this->getTableName())
			->where($qb->expr()->eq('uid', $qb->createNamedParameter($uid)))
			->orderBy('updated_at', 'ASC')->addOrderBy('id', 'ASC');
		return $this->findEntities($qb);
	}

	/**
	 * Rows strictly after (ts,id) in sync order. $ts is 'Y-m-d H:i:s' UTC —
	 * the same string format the HMAC cursor carries (F6).
	 *
	 * @return list<ItemEntity>
	 */
	public function findSince(string $uid, string $ts, int $id): array
	{
		$qb = $this->db->getQueryBuilder();
		$qb->select('*')->from($this->getTableName())
			->where($qb->expr()->eq('uid', $qb->createNamedParameter($uid)))
			->andWhere($qb->expr()->orX(
				$qb->expr()->gt('updated_at', $qb->createNamedParameter($ts)),
				$qb->expr()->andX(
					$qb->expr()->eq('updated_at', $qb->createNamedParameter($ts)),
					$qb->expr()->gt('id', $qb->createNamedParameter($id, \OCP\DB\QueryBuilder\IQueryBuilder::PARAM_INT)),
				),
			))
			->orderBy('updated_at', 'ASC')->addOrderBy('id', 'ASC');
		return $this->findEntities($qb);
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

	public function deleteByUid(string $uid): void
	{
		$qb = $this->db->getQueryBuilder();
		$qb->delete($this->getTableName())
			->where($qb->expr()->eq('uid', $qb->createNamedParameter($uid)));
		$qb->executeStatement();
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
		$qb->update($this->getTableName())
			->set('ciphertext', $qb->createNamedParameter($item->getCiphertext()))
			->set('wrapped_cek', $qb->createNamedParameter($item->getWrappedCek()))
			->set('version', $qb->createNamedParameter((int)$item->getVersion(), \OCP\DB\QueryBuilder\IQueryBuilder::PARAM_INT))
			->set('tombstone', $qb->createNamedParameter((int)$item->getTombstone(), \OCP\DB\QueryBuilder\IQueryBuilder::PARAM_INT))
			->set('deleted_at', $qb->createNamedParameter($item->getDeletedAt()?->format('Y-m-d H:i:s')))
			->set('updated_at', $qb->createNamedParameter($item->getUpdatedAt()?->format('Y-m-d H:i:s')))
			->where($qb->expr()->eq('id', $qb->createNamedParameter((int)$item->getId(), \OCP\DB\QueryBuilder\IQueryBuilder::PARAM_INT)))
			->andWhere($qb->expr()->eq('version', $qb->createNamedParameter($expectedVersion, \OCP\DB\QueryBuilder\IQueryBuilder::PARAM_INT)))
			->andWhere($qb->expr()->eq('tombstone', $qb->createNamedParameter(0, \OCP\DB\QueryBuilder\IQueryBuilder::PARAM_INT)));
		return (int)$qb->executeStatement() === 1;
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
