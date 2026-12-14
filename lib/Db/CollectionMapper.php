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

/** @template-extends QBMapper<CollectionEntity> */
class CollectionMapper extends QBMapper
{
	public function __construct(IDBConnection $db)
	{
		parent::__construct($db, 'vc_collection', CollectionEntity::class);
	}

	public function findById(int $id): ?CollectionEntity
	{
		$qb = $this->db->getQueryBuilder();
		$qb->select('*')->from($this->getTableName())
			->where($qb->expr()->eq('id', $qb->createNamedParameter($id, \OCP\DB\QueryBuilder\IQueryBuilder::PARAM_INT)));
		try {
			return $this->findEntity($qb);
		} catch (DoesNotExistException) {
			return null;
		}
	}

	public function findByIdemKey(string $createdBy, string $idemKey): ?CollectionEntity
	{
		$qb = $this->db->getQueryBuilder();
		$qb->select('*')->from($this->getTableName())
			->where($qb->expr()->eq('created_by', $qb->createNamedParameter($createdBy)))
			->andWhere($qb->expr()->eq('idem_key', $qb->createNamedParameter($idemKey)));
		try {
			return $this->findEntity($qb);
		} catch (DoesNotExistException) {
			return null;
		}
	}

	/**
	 * Row-lock the collection (ARCH-16 lock order: collection row before
	 * item rows). Must run inside a transaction; no-op on SQLite.
	 */
	public function lockCollection(int $id): void
	{
		$platform = $this->db->getDatabaseProvider();
		if (!in_array($platform, [IDBConnection::PLATFORM_MYSQL, IDBConnection::PLATFORM_POSTGRES, IDBConnection::PLATFORM_ORACLE], true)) {
			return;
		}
		$qb = $this->db->getQueryBuilder();
		$qb->select('id')->from('*PREFIX*vc_collection')
			->where($qb->expr()->eq('id', $qb->createNamedParameter($id, \OCP\DB\QueryBuilder\IQueryBuilder::PARAM_INT)));
		$sql = $qb->getSQL() . ' FOR UPDATE';
		$result = $this->db->executeQuery($sql, $qb->getParameters(), $qb->getParameterTypes());
		$result->fetchAll();
		$result->closeCursor();
	}

	/** CAS bump of key_version (rotation commit, VC-09): exactly one wins. */
	public function updateKeyVersionCas(CollectionEntity $coll, int $expectedKeyVersion): bool
	{
		$qb = $this->db->getQueryBuilder();
		$qb->update($this->getTableName())
			->set('key_version', $qb->createNamedParameter((int)$coll->getKeyVersion(), \OCP\DB\QueryBuilder\IQueryBuilder::PARAM_INT))
			->set('rotation_pending', $qb->createNamedParameter((int)$coll->getRotationPending(), \OCP\DB\QueryBuilder\IQueryBuilder::PARAM_INT))
			->set('updated_at', $qb->createNamedParameter($coll->getUpdatedAt()?->format('Y-m-d H:i:s')))
			->where($qb->expr()->eq('id', $qb->createNamedParameter((int)$coll->getId(), \OCP\DB\QueryBuilder\IQueryBuilder::PARAM_INT)))
			->andWhere($qb->expr()->eq('key_version', $qb->createNamedParameter($expectedKeyVersion, \OCP\DB\QueryBuilder\IQueryBuilder::PARAM_INT)));
		return (int)$qb->executeStatement() === 1;
	}


	/** Rename only a live collection (Atlas Lens 1): a tombstone racing the rename loses instead of resurrecting. */
	public function updateNameIfActive(int $id, string $nameCt, \DateTime $updatedAt): bool
	{
		$qb = $this->db->getQueryBuilder();
		$qb->update($this->getTableName())
			->set('name_ct', $qb->createNamedParameter($nameCt))
			->set('updated_at', $qb->createNamedParameter($updatedAt->format('Y-m-d H:i:s')))
			->where($qb->expr()->eq('id', $qb->createNamedParameter($id, \OCP\DB\QueryBuilder\IQueryBuilder::PARAM_INT)))
			->andWhere($qb->expr()->eq('tombstone', $qb->createNamedParameter(0, \OCP\DB\QueryBuilder\IQueryBuilder::PARAM_INT)));
		return (int)$qb->executeStatement() === 1;
	}

	/** Tombstone CAS (Atlas Lens 1): exactly one deleter flips tombstone 0->1. */
	public function markTombstonedCas(int $id, \DateTime $now): bool
	{
		$qb = $this->db->getQueryBuilder();
		$qb->update($this->getTableName())
			->set('tombstone', $qb->createNamedParameter(1, \OCP\DB\QueryBuilder\IQueryBuilder::PARAM_INT))
			->set('deleted_at', $qb->createNamedParameter($now->format('Y-m-d H:i:s')))
			->set('updated_at', $qb->createNamedParameter($now->format('Y-m-d H:i:s')))
			->where($qb->expr()->eq('id', $qb->createNamedParameter($id, \OCP\DB\QueryBuilder\IQueryBuilder::PARAM_INT)))
			->andWhere($qb->expr()->eq('tombstone', $qb->createNamedParameter(0, \OCP\DB\QueryBuilder\IQueryBuilder::PARAM_INT)));
		return (int)$qb->executeStatement() === 1;
	}

	/** Collections tombstoned before $before ('Y-m-d H:i:s') — 30 d grace purge. */
	public function deleteTombstonedBefore(\DateTime $before): int
	{
		$qb = $this->db->getQueryBuilder();
		$qb->delete($this->getTableName())
			->where($qb->expr()->eq('tombstone', $qb->createNamedParameter(1, \OCP\DB\QueryBuilder\IQueryBuilder::PARAM_INT)))
			->andWhere($qb->expr()->lt('deleted_at', $qb->createNamedParameter($before->format('Y-m-d H:i:s'))));
		return (int)$qb->executeStatement();
	}

	/** @return list<CollectionEntity> every non-tombstoned collection (ops scan, ARCH-14) */
	public function findAllActive(): array
	{
		$qb = $this->db->getQueryBuilder();
		$qb->select('*')->from($this->getTableName())
			->where($qb->expr()->eq('tombstone', $qb->createNamedParameter(0, \OCP\DB\QueryBuilder\IQueryBuilder::PARAM_INT)));
		return $this->findEntities($qb);
	}

	/** Direct rotation_pending flag write (occ repair-wraps, ARCH-14): re-arm so the next manager unlock re-rotates. */
	public function setRotationPendingFlag(int $id, int $flag): void
	{
		$qb = $this->db->getQueryBuilder();
		$qb->update($this->getTableName())
			->set('rotation_pending', $qb->createNamedParameter($flag, \OCP\DB\QueryBuilder\IQueryBuilder::PARAM_INT))
			->where($qb->expr()->eq('id', $qb->createNamedParameter($id, \OCP\DB\QueryBuilder\IQueryBuilder::PARAM_INT)))
			->andWhere($qb->expr()->eq('tombstone', $qb->createNamedParameter(0, \OCP\DB\QueryBuilder\IQueryBuilder::PARAM_INT)));
		$qb->executeStatement();
	}

	/** @return list<CollectionEntity> tombstoned before cutoff (purge candidates) */
	public function findTombstonedBefore(\DateTime $before): array
	{
		$qb = $this->db->getQueryBuilder();
		$qb->select('*')->from($this->getTableName())
			->where($qb->expr()->eq('tombstone', $qb->createNamedParameter(1, \OCP\DB\QueryBuilder\IQueryBuilder::PARAM_INT)))
			->andWhere($qb->expr()->lt('deleted_at', $qb->createNamedParameter($before->format('Y-m-d H:i:s'))));
		return $this->findEntities($qb);
	}
}
