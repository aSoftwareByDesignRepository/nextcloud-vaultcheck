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

/** @template-extends QBMapper<VaultEntity> */
class VaultMapper extends QBMapper
{
	public function __construct(IDBConnection $db)
	{
		parent::__construct($db, 'vc_vault', VaultEntity::class);
	}

	public function findByUid(string $uid): ?VaultEntity
	{
		$qb = $this->db->getQueryBuilder();
		$qb->select('*')->from($this->getTableName())
			->where($qb->expr()->eq('uid', $qb->createNamedParameter($uid)));
		try {
			return $this->findEntity($qb);
		} catch (DoesNotExistException) {
			return null;
		}
	}

	public function deleteByUid(string $uid): void
	{
		$qb = $this->db->getQueryBuilder();
		$qb->delete($this->getTableName())
			->where($qb->expr()->eq('uid', $qb->createNamedParameter($uid)));
		$qb->executeStatement();
	}

	/**
	 * Atomic CAS update: conditioned on the expected version so two
	 * concurrent rotations (or rotate vs lockdown) cannot both commit —
	 * the loser affects zero rows and the caller answers 409.
	 */
	public function updateCas(VaultEntity $vault, int $expectedVersion): bool
	{
		$qb = $this->db->getQueryBuilder();
		$qb->update($this->getTableName())
			->set('salt', $qb->createNamedParameter($vault->getSalt()))
			->set('salt2', $qb->createNamedParameter($vault->getSalt2()))
			->set('pubkey', $qb->createNamedParameter($vault->getPubkey()))
			->set('wrapped_vmk_pass', $qb->createNamedParameter($vault->getWrappedVmkPass()))
			->set('wrapped_vmk_recovery', $qb->createNamedParameter($vault->getWrappedVmkRecovery()))
			->set('wrapped_sk', $qb->createNamedParameter($vault->getWrappedSk()))
			->set('kdf_algo', $qb->createNamedParameter($vault->getKdfAlgo()))
			->set('kdf_m', $qb->createNamedParameter((int)$vault->getKdfM(), \OCP\DB\QueryBuilder\IQueryBuilder::PARAM_INT))
			->set('kdf_t', $qb->createNamedParameter((int)$vault->getKdfT(), \OCP\DB\QueryBuilder\IQueryBuilder::PARAM_INT))
			->set('kdf_p', $qb->createNamedParameter((int)$vault->getKdfP(), \OCP\DB\QueryBuilder\IQueryBuilder::PARAM_INT))
			->set('kdf_outlen', $qb->createNamedParameter((int)$vault->getKdfOutlen(), \OCP\DB\QueryBuilder\IQueryBuilder::PARAM_INT))
			->set('version', $qb->createNamedParameter((int)$vault->getVersion(), \OCP\DB\QueryBuilder\IQueryBuilder::PARAM_INT))
			->set('lockdown_at', $qb->createNamedParameter($vault->getLockdownAt()?->format('Y-m-d H:i:s')))
			->set('updated_at', $qb->createNamedParameter($vault->getUpdatedAt()?->format('Y-m-d H:i:s')))
			->where($qb->expr()->eq('id', $qb->createNamedParameter((int)$vault->getId(), \OCP\DB\QueryBuilder\IQueryBuilder::PARAM_INT)))
			->andWhere($qb->expr()->eq('version', $qb->createNamedParameter($expectedVersion, \OCP\DB\QueryBuilder\IQueryBuilder::PARAM_INT)));
		return (int)$qb->executeStatement() === 1;
	}
}
