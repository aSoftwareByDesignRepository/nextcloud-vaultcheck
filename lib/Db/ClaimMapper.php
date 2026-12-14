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

/** @template-extends QBMapper<ClaimEntity> */
class ClaimMapper extends QBMapper
{
	public function __construct(IDBConnection $db)
	{
		parent::__construct($db, 'vc_claim', ClaimEntity::class);
	}

	public function findByHash(string $claimHash): ?ClaimEntity
	{
		$qb = $this->db->getQueryBuilder();
		$qb->select('*')->from($this->getTableName())
			->where($qb->expr()->eq('claim_hash', $qb->createNamedParameter($claimHash)));
		try {
			return $this->findEntity($qb);
		} catch (DoesNotExistException) {
			return null;
		}
	}

	public function findByRowId(int $id): ?ClaimEntity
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

	public function findByIdemKey(string $uid, string $idemKey): ?ClaimEntity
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

	/** Rows created by $uid since $since (creation rate limit, VC-12). */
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

	/**
	 * Atomic single-use consume (VC-12 AC): the UPDATE is conditioned
	 * on claimed_at/submitted_at still being NULL plus a live expiry,
	 * so exactly one concurrent fetch wins and serves the payload.
	 */
	public function tryConsume(int $id, \DateTime $now): bool
	{
		$qb = $this->db->getQueryBuilder();
		$qb->update($this->getTableName())
			->set('claimed_at', $qb->createNamedParameter($now->format('Y-m-d H:i:s')))
			->set('updated_at', $qb->createNamedParameter($now->format('Y-m-d H:i:s')))
			->where($qb->expr()->eq('id', $qb->createNamedParameter($id, \OCP\DB\QueryBuilder\IQueryBuilder::PARAM_INT)))
			->andWhere($qb->expr()->isNull('claimed_at'))
			->andWhere($qb->expr()->isNull('submitted_at'))
			->andWhere($qb->expr()->gt('expires_at', $qb->createNamedParameter($now->format('Y-m-d H:i:s'))));
		return (int)$qb->executeStatement() === 1;
	}

	/**
	 * Atomic request-mode submit: exactly one submission lands; every
	 * later submit affects zero rows (single-use enforced like fetch).
	 */
	public function trySubmit(int $id, string $sealedPayload, \DateTime $now): bool
	{
		$qb = $this->db->getQueryBuilder();
		$qb->update($this->getTableName())
			->set('submitted_payload', $qb->createNamedParameter($sealedPayload))
			->set('submitted_at', $qb->createNamedParameter($now->format('Y-m-d H:i:s')))
			->set('updated_at', $qb->createNamedParameter($now->format('Y-m-d H:i:s')))
			->where($qb->expr()->eq('id', $qb->createNamedParameter($id, \OCP\DB\QueryBuilder\IQueryBuilder::PARAM_INT)))
			->andWhere($qb->expr()->isNull('claimed_at'))
			->andWhere($qb->expr()->isNull('submitted_at'))
			->andWhere($qb->expr()->gt('expires_at', $qb->createNamedParameter($now->format('Y-m-d H:i:s'))));
		return (int)$qb->executeStatement() === 1;
	}

	/** Increment failed-PoW attempts (difficulty + backoff input). */
	public function bumpAttempts(int $id, \DateTime $now): void
	{
		// Read-modify-write keeps portable SQL (no vendor arithmetic);
		// the lost-update race only ever under-counts by the racing
		// attempt, which the per-claim cap + PoW floor still bound.
		$qb2 = $this->db->getQueryBuilder();
		$qb2->select('submit_attempts')->from($this->getTableName())
			->where($qb2->expr()->eq('id', $qb2->createNamedParameter($id, \OCP\DB\QueryBuilder\IQueryBuilder::PARAM_INT)));
		$row = $qb2->executeQuery()->fetch();
		$next = ($row === false ? 0 : (int)$row['submit_attempts']) + 1;
		$qb = $this->db->getQueryBuilder();
		$qb->update($this->getTableName())
			->set('submit_attempts', $qb->createNamedParameter($next, \OCP\DB\QueryBuilder\IQueryBuilder::PARAM_INT))
			->set('updated_at', $qb->createNamedParameter($now->format('Y-m-d H:i:s')))
			->where($qb->expr()->eq('id', $qb->createNamedParameter($id, \OCP\DB\QueryBuilder\IQueryBuilder::PARAM_INT)));
		$qb->executeStatement();
	}

	/** Burn a pending link (owner revoke): claimed_at set, payload dead. */
	public function tryRevoke(int $id, \DateTime $now): bool
	{
		return $this->tryConsume($id, $now);
	}

	/** @return list<ClaimEntity> caller's links, newest first (metadata list) */
	public function findForUser(string $uid, int $limit = 100): array
	{
		$qb = $this->db->getQueryBuilder();
		$qb->select('*')->from($this->getTableName())
			->where($qb->expr()->eq('uid', $qb->createNamedParameter($uid)))
			->orderBy('created_at', 'DESC')->addOrderBy('id', 'DESC')
			->setMaxResults($limit);
		return $this->findEntities($qb);
	}

	/** @return list<ClaimEntity> submitted request payloads awaiting landing */
	public function findInbox(string $uid): array
	{
		$qb = $this->db->getQueryBuilder();
		$qb->select('*')->from($this->getTableName())
			->where($qb->expr()->eq('uid', $qb->createNamedParameter($uid)))
			->andWhere($qb->expr()->eq('mode', $qb->createNamedParameter('request')))
			->andWhere($qb->expr()->isNotNull('submitted_at'))
			->andWhere($qb->expr()->isNull('landed_at'))
			->orderBy('submitted_at', 'ASC')->addOrderBy('id', 'ASC');
		return $this->findEntities($qb);
	}

	/** Mark a submitted request landed (owner client created the item). */
	public function markLanded(int $id, string $uid, \DateTime $now): bool
	{
		$qb = $this->db->getQueryBuilder();
		$qb->update($this->getTableName())
			->set('landed_at', $qb->createNamedParameter($now->format('Y-m-d H:i:s')))
			->set('updated_at', $qb->createNamedParameter($now->format('Y-m-d H:i:s')))
			->where($qb->expr()->eq('id', $qb->createNamedParameter($id, \OCP\DB\QueryBuilder\IQueryBuilder::PARAM_INT)))
			->andWhere($qb->expr()->eq('uid', $qb->createNamedParameter($uid)))
			->andWhere($qb->expr()->isNotNull('submitted_at'))
			->andWhere($qb->expr()->isNull('landed_at'));
		return (int)$qb->executeStatement() === 1;
	}

	public function deleteByUid(string $uid): void
	{
		$qb = $this->db->getQueryBuilder();
		$qb->delete($this->getTableName())
			->where($qb->expr()->eq('uid', $qb->createNamedParameter($uid)));
		$qb->executeStatement();
	}

	/** Purge rows expired before $before (ttl + 30 d retention, VC-12). */
	public function deleteExpiredBefore(\DateTime $before): int
	{
		$qb = $this->db->getQueryBuilder();
		$qb->delete($this->getTableName())
			->where($qb->expr()->lt('expires_at', $qb->createNamedParameter($before->format('Y-m-d H:i:s'))));
		return (int)$qb->executeStatement();
	}
}
