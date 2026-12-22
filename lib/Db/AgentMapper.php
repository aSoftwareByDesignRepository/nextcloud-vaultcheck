<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Alexander Mäule <info@software-by-design.de>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\VaultCheck\Db;

use OCP\AppFramework\Db\DoesNotExistException;
use OCP\AppFramework\Db\QBMapper;
use OCP\DB\QueryBuilder\IQueryBuilder;
use OCP\IDBConnection;

/** @template-extends QBMapper<AgentEntity> */
class AgentMapper extends QBMapper
{
	public function __construct(IDBConnection $db)
	{
		parent::__construct($db, 'vc_agent', AgentEntity::class);
	}

	public function findByAgentId(string $agentId): ?AgentEntity
	{
		$qb = $this->db->getQueryBuilder();
		$qb->select('*')->from($this->getTableName())
			->where($qb->expr()->eq('agent_id', $qb->createNamedParameter($agentId)));
		try {
			return $this->findEntity($qb);
		} catch (DoesNotExistException) {
			return null;
		}
	}

	public function findByTokenHash(string $tokenHash): ?AgentEntity
	{
		$qb = $this->db->getQueryBuilder();
		$qb->select('*')->from($this->getTableName())
			->where($qb->expr()->eq('token_hash', $qb->createNamedParameter($tokenHash)));
		try {
			return $this->findEntity($qb);
		} catch (DoesNotExistException) {
			return null;
		}
	}

	public function findByIdemKey(string $uid, string $idemKey): ?AgentEntity
	{
		$qb = $this->db->getQueryBuilder();
		$qb->select('*')->from($this->getTableName())
			->where($qb->expr()->eq('uid', $qb->createNamedParameter($uid)))
			->andWhere($qb->expr()->eq('idem_key', $qb->createNamedParameter($idemKey)));
		try {
			return $this->findEntity($qb);
		} catch (DoesNotExistException) {
			return null;
		}
	}

	/** Rows created by $uid since $since (creation rate limit, SEC-A04). */
	public function countRecentByUid(string $uid, \DateTime $since): int
	{
		$qb = $this->db->getQueryBuilder();
		$qb->select($qb->func()->count('*', 'cnt'))
			->from($this->getTableName())
			->where($qb->expr()->eq('uid', $qb->createNamedParameter($uid)))
			->andWhere($qb->expr()->gte('created_at', $qb->createNamedParameter($since->format('Y-m-d H:i:s'))));
		$row = $qb->executeQuery()->fetch();
		return $row === false ? 0 : (int)($row['cnt'] ?? 0);
	}

	/** Active = not revoked and not expired (metered resource, VM-03). */
	public function countActiveByUid(string $uid): int
	{
		$qb = $this->db->getQueryBuilder();
		$qb->select($qb->func()->count('*', 'cnt'))
			->from($this->getTableName())
			->where($qb->expr()->eq('uid', $qb->createNamedParameter($uid)))
			->andWhere($qb->expr()->isNull('revoked_at'))
			->andWhere($qb->expr()->gt('expires_at', $qb->createNamedParameter((new \DateTimeImmutable())->format('Y-m-d H:i:s'))));
		$row = $qb->executeQuery()->fetch();
		return $row === false ? 0 : (int)($row['cnt'] ?? 0);
	}

	/** @return list<AgentEntity> caller's grants, newest first */
	public function findForUser(string $uid, int $limit = 100): array
	{
		$qb = $this->db->getQueryBuilder();
		$qb->select('*')->from($this->getTableName())
			->where($qb->expr()->eq('uid', $qb->createNamedParameter($uid)))
			->orderBy('created_at', 'DESC')->addOrderBy('id', 'DESC')
			->setMaxResults($limit);
		return $this->findEntities($qb);
	}

	/**
	 * Live (unrevoked, unexpired) grants scoped to any of $collectionIds,
	 * newest first. Manager-visibility lookup only: the caller's authority
	 * is revalidated per collection in the service, so this is never a gate.
	 *
	 * @param list<int> $collectionIds
	 * @return list<AgentEntity>
	 */
	public function findForCollections(array $collectionIds, int $limit = 200): array
	{
		if ($collectionIds === []) {
			return [];
		}
		$qb = $this->db->getQueryBuilder();
		$qb->select('*')->from($this->getTableName())
			->where($qb->expr()->in('collection_id', $qb->createParameter('vcAgentColls')))
			->andWhere($qb->expr()->isNull('revoked_at'))
			->andWhere($qb->expr()->gt('expires_at', $qb->createNamedParameter((new \DateTimeImmutable())->format('Y-m-d H:i:s'))))
			->orderBy('created_at', 'DESC')->addOrderBy('id', 'DESC')
			->setMaxResults($limit);
		$qb->setParameter('vcAgentColls', $collectionIds, IQueryBuilder::PARAM_INT_ARRAY);
		return $this->findEntities($qb);
	}

	/** @return list<AgentEntity> unclaimed rows matching a bootstrap credential */
	public function findPendingByBootstrap(string $bootstrapHash): array
	{
		$qb = $this->db->getQueryBuilder();
		$qb->select('*')->from($this->getTableName())
			->where($qb->expr()->eq('bootstrap_hash', $qb->createNamedParameter($bootstrapHash)))
			->andWhere($qb->expr()->isNull('claimed_at'))
			->andWhere($qb->expr()->isNull('revoked_at'))
			->orderBy('id', 'ASC');
		return $this->findEntities($qb);
	}

	/**
	 * Atomic one-shot delivery (pairing poll): the UPDATE is conditioned
	 * on claimed_at still NULL so exactly one concurrent poll wins the
	 * package — losers see the row already claimed.
	 */
	public function tryClaimPackage(int $id, \DateTime $now): bool
	{
		$qb = $this->db->getQueryBuilder();
		$qb->update('vc_agent')
			->set('claimed_at', $qb->createNamedParameter($now->format('Y-m-d H:i:s')))
			->set('updated_at', $qb->createNamedParameter($now->format('Y-m-d H:i:s')))
			->where($qb->expr()->eq('id', $qb->createNamedParameter($id, IQueryBuilder::PARAM_INT)))
			->andWhere($qb->expr()->isNull('claimed_at'))
			->andWhere($qb->expr()->isNull('revoked_at'))
			->andWhere($qb->expr()->gt('expires_at', $qb->createNamedParameter($now->format('Y-m-d H:i:s'))));
		return (int)$qb->executeStatement() === 1;
	}

	public function touchLastUsed(int $id, \DateTime $now): void
	{
		$qb = $this->db->getQueryBuilder();
		$qb->update('vc_agent')
			->set('last_used_at', $qb->createNamedParameter($now->format('Y-m-d H:i:s')))
			->where($qb->expr()->eq('id', $qb->createNamedParameter($id, IQueryBuilder::PARAM_INT)));
		$qb->executeStatement();
	}

	/** Re-scope: bump scope_version AND replace the advisory scope_json atomically. */
	public function rescoreScope(int $id, int $scopeVersion, string $scopeJson, ?int $collectionId, \DateTime $now): bool
	{
		$qb = $this->db->getQueryBuilder();
		$qb->update('vc_agent')
			->set('scope_version', $qb->createNamedParameter($scopeVersion, IQueryBuilder::PARAM_INT))
			->set('scope_json', $qb->createNamedParameter($scopeJson))
			->set('collection_id', $qb->createNamedParameter(
				$collectionId,
				$collectionId === null ? IQueryBuilder::PARAM_NULL : IQueryBuilder::PARAM_INT,
			))
			->set('updated_at', $qb->createNamedParameter($now->format('Y-m-d H:i:s')))
			->where($qb->expr()->eq('id', $qb->createNamedParameter($id, IQueryBuilder::PARAM_INT)))
			->andWhere($qb->expr()->isNull('revoked_at'));
		return (int)$qb->executeStatement() === 1;
	}

	public function deleteByUid(string $uid): void
	{
		$qb = $this->db->getQueryBuilder();
		$qb->delete($this->getTableName())
			->where($qb->expr()->eq('uid', $qb->createNamedParameter($uid)));
		$qb->executeStatement();
	}

	/** Purge rows expired before $before (retention sweep). */
	public function deleteExpiredBefore(\DateTime $before): int
	{
		$qb = $this->db->getQueryBuilder();
		$qb->delete($this->getTableName())
			->where($qb->expr()->lt('expires_at', $qb->createNamedParameter($before->format('Y-m-d H:i:s'))));
		return (int)$qb->executeStatement();
	}
}
