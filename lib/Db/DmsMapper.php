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

/** @template-extends QBMapper<DmsEntity> */
class DmsMapper extends QBMapper
{
	public function __construct(IDBConnection $db)
	{
		parent::__construct($db, 'vc_dms', DmsEntity::class);
	}

	public function findByOwner(string $ownerUid): ?DmsEntity
	{
		$qb = $this->db->getQueryBuilder();
		$qb->select('*')->from($this->getTableName())
			->where($qb->expr()->eq('owner_uid', $qb->createNamedParameter($ownerUid)));
		try {
			return $this->findEntity($qb);
		} catch (DoesNotExistException) {
			return null;
		}
	}


	/** Row-lock the owner's DMS row. Must run inside a transaction (Atlas Lens 1). */
	public function lockByOwner(string $ownerUid): void
	{
		$platform = $this->db->getDatabaseProvider();
		if (!in_array($platform, [IDBConnection::PLATFORM_MYSQL, IDBConnection::PLATFORM_POSTGRES, IDBConnection::PLATFORM_ORACLE], true)) {
			return;
		}
		$qb = $this->db->getQueryBuilder();
		$qb->select('id')->from('*PREFIX*vc_dms')
			->where($qb->expr()->eq('owner_uid', $qb->createNamedParameter($ownerUid)));
		$sql = $qb->getSQL() . ' FOR UPDATE';
		$result = $this->db->executeQuery($sql, $qb->getParameters(), $qb->getParameterTypes());
		$result->fetchAll();
		$result->closeCursor();
	}

	/** @return list<DmsEntity> every configured switch (transition job scan) */
	public function findAll(): array
	{
		$qb = $this->db->getQueryBuilder();
		$qb->select('*')->from($this->getTableName());
		return $this->findEntities($qb);
	}

	public function deleteByOwner(string $ownerUid): void
	{
		$qb = $this->db->getQueryBuilder();
		$qb->delete($this->getTableName())
			->where($qb->expr()->eq('owner_uid', $qb->createNamedParameter($ownerUid)));
		$qb->executeStatement();
	}
}
