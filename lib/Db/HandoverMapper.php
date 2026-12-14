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

/** @template-extends QBMapper<HandoverEntity> */
class HandoverMapper extends QBMapper
{
	public function __construct(IDBConnection $db)
	{
		parent::__construct($db, 'vc_handover', HandoverEntity::class);
	}

	public function findByHandoverId(string $handoverId): ?HandoverEntity
	{
		$qb = $this->db->getQueryBuilder();
		$qb->select('*')->from($this->getTableName())
			->where($qb->expr()->eq('handover_id', $qb->createNamedParameter($handoverId)));
		try {
			return $this->findEntity($qb);
		} catch (DoesNotExistException) {
			return null;
		}
	}

	public function findByOwnerTrustee(string $ownerUid, string $trusteeUid): ?HandoverEntity
	{
		$qb = $this->db->getQueryBuilder();
		$qb->select('*')->from($this->getTableName())
			->where($qb->expr()->eq('owner_uid', $qb->createNamedParameter($ownerUid)))
			->andWhere($qb->expr()->eq('trustee_uid', $qb->createNamedParameter($trusteeUid)));
		try {
			return $this->findEntity($qb);
		} catch (DoesNotExistException) {
			return null;
		}
	}

	/** @return list<HandoverEntity> */
	public function findByOwner(string $ownerUid): array
	{
		$qb = $this->db->getQueryBuilder();
		$qb->select('*')->from($this->getTableName())
			->where($qb->expr()->eq('owner_uid', $qb->createNamedParameter($ownerUid)))
			->orderBy('id', 'ASC');
		return $this->findEntities($qb);
	}

	/** @return list<HandoverEntity> packages addressed to the trustee */
	public function findForTrustee(string $trusteeUid): array
	{
		$qb = $this->db->getQueryBuilder();
		$qb->select('*')->from($this->getTableName())
			->where($qb->expr()->eq('trustee_uid', $qb->createNamedParameter($trusteeUid)))
			->orderBy('id', 'ASC');
		return $this->findEntities($qb);
	}

	/**
	 * Non-revoked packages whose advisory scope mentions the collection
	 * (rekey flag on CK rotation, VC-19 AC). scope_json stores bare ints
	 * ({"collections":[1,2]}), so the LIKE is a coarse prefilter on the
	 * digit run; scopeCollections() decides exactly per row.
	 *
	 * @return list<HandoverEntity>
	 */
	public function findScopedToCollection(int $collectionId): array
	{
		$qb = $this->db->getQueryBuilder();
		$qb->select('*')->from($this->getTableName())
			->where($qb->expr()->like('scope_json', $qb->createNamedParameter('%' . $collectionId . '%', \OCP\DB\QueryBuilder\IQueryBuilder::PARAM_STR)))
			->andWhere($qb->expr()->neq('state', $qb->createNamedParameter('revoked')));
		$out = [];
		foreach ($this->findEntities($qb) as $row) {
			if (in_array($collectionId, $row->scopeCollections(), true)) {
				$out[] = $row;
			}
		}
		return $out;
	}


	/** Row-lock one package by handover id. Must run inside a transaction (Atlas Lens 1). */
	public function lockByHandoverId(string $handoverId): void
	{
		$platform = $this->db->getDatabaseProvider();
		if (!in_array($platform, [IDBConnection::PLATFORM_MYSQL, IDBConnection::PLATFORM_POSTGRES, IDBConnection::PLATFORM_ORACLE], true)) {
			return;
		}
		$qb = $this->db->getQueryBuilder();
		$qb->select('id')->from('*PREFIX*vc_handover')
			->where($qb->expr()->eq('handover_id', $qb->createNamedParameter($handoverId)));
		$sql = $qb->getSQL() . ' FOR UPDATE';
		$result = $this->db->executeQuery($sql, $qb->getParameters(), $qb->getParameterTypes());
		$result->fetchAll();
		$result->closeCursor();
	}

	/** released -> claimed CAS (Atlas Lens 1): exactly one claim wins; a racing revoke makes it fail. */
	public function claimCas(string $handoverId, \DateTime $now): bool
	{
		$qb = $this->db->getQueryBuilder();
		$qb->update($this->getTableName())
			->set('state', $qb->createNamedParameter('claimed'))
			->set('claimed_at', $qb->createNamedParameter($now->format('Y-m-d H:i:s')))
			->set('updated_at', $qb->createNamedParameter($now->format('Y-m-d H:i:s')))
			->where($qb->expr()->eq('handover_id', $qb->createNamedParameter($handoverId)))
			->andWhere($qb->expr()->eq('state', $qb->createNamedParameter('released')));
		return (int)$qb->executeStatement() === 1;
	}

	/** -> revoked CAS (Atlas Lens 1): wins unless already revoked; races claim atomically. */
	public function revokeCas(string $handoverId, \DateTime $now): bool
	{
		$qb = $this->db->getQueryBuilder();
		$qb->update($this->getTableName())
			->set('state', $qb->createNamedParameter('revoked'))
			->set('revoked_at', $qb->createNamedParameter($now->format('Y-m-d H:i:s')))
			->set('updated_at', $qb->createNamedParameter($now->format('Y-m-d H:i:s')))
			->where($qb->expr()->eq('handover_id', $qb->createNamedParameter($handoverId)))
			->andWhere($qb->expr()->neq('state', $qb->createNamedParameter('revoked')));
		return (int)$qb->executeStatement() === 1;
	}

	/** sealed -> released CAS (Atlas Lens 1): the release leg flips each package atomically. */
	public function releaseCas(string $handoverId, \DateTime $now): bool
	{
		$qb = $this->db->getQueryBuilder();
		$qb->update($this->getTableName())
			->set('state', $qb->createNamedParameter('released'))
			->set('released_at', $qb->createNamedParameter($now->format('Y-m-d H:i:s')))
			->set('updated_at', $qb->createNamedParameter($now->format('Y-m-d H:i:s')))
			->where($qb->expr()->eq('handover_id', $qb->createNamedParameter($handoverId)))
			->andWhere($qb->expr()->eq('state', $qb->createNamedParameter('sealed')));
		return (int)$qb->executeStatement() === 1;
	}

	/** Flag rekey_required once (Atlas Lens 1): never touches claimed/revoked packages. */
	public function rekeyCas(string $handoverId, \DateTime $now): bool
	{
		$qb = $this->db->getQueryBuilder();
		$qb->update($this->getTableName())
			->set('rekey_required', $qb->createNamedParameter(1, \OCP\DB\QueryBuilder\IQueryBuilder::PARAM_INT))
			->set('updated_at', $qb->createNamedParameter($now->format('Y-m-d H:i:s')))
			->where($qb->expr()->eq('handover_id', $qb->createNamedParameter($handoverId)))
			->andWhere($qb->expr()->eq('rekey_required', $qb->createNamedParameter(0, \OCP\DB\QueryBuilder\IQueryBuilder::PARAM_INT)))
			->andWhere($qb->expr()->neq('state', $qb->createNamedParameter('claimed')))
			->andWhere($qb->expr()->neq('state', $qb->createNamedParameter('revoked')));
		return (int)$qb->executeStatement() === 1;
	}

	public function deleteByOwner(string $ownerUid): void
	{
		$qb = $this->db->getQueryBuilder();
		$qb->delete($this->getTableName())
			->where($qb->expr()->eq('owner_uid', $qb->createNamedParameter($ownerUid)));
		$qb->executeStatement();
	}

	public function deleteByTrustee(string $trusteeUid): void
	{
		$qb = $this->db->getQueryBuilder();
		$qb->delete($this->getTableName())
			->where($qb->expr()->eq('trustee_uid', $qb->createNamedParameter($trusteeUid)));
		$qb->executeStatement();
	}

	/** Retention: revoked/claimed packages purge after 90 days. */
	public function deleteTerminalBefore(\DateTime $before): int
	{
		$qb = $this->db->getQueryBuilder();
		$qb->delete($this->getTableName())
			->where($qb->expr()->orX(
				$qb->expr()->andX(
					$qb->expr()->eq('state', $qb->createNamedParameter('revoked')),
					$qb->expr()->lt('revoked_at', $qb->createNamedParameter($before->format('Y-m-d H:i:s'))),
				),
				$qb->expr()->andX(
					$qb->expr()->eq('state', $qb->createNamedParameter('claimed')),
					$qb->expr()->lt('claimed_at', $qb->createNamedParameter($before->format('Y-m-d H:i:s'))),
				),
			));
		return (int)$qb->executeStatement();
	}
}
