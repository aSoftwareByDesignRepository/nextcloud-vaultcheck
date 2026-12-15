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

/** @template-extends QBMapper<UnlockEntity> */
class UnlockMapper extends QBMapper
{
	public function __construct(IDBConnection $db)
	{
		parent::__construct($db, 'vc_unlock', UnlockEntity::class);
	}

	public function findByUidSessionNonce(string $uid, string $sessionHash, string $nonceHash): ?UnlockEntity
	{
		$qb = $this->db->getQueryBuilder();
		$qb->select('*')->from($this->getTableName())
			->where($qb->expr()->eq('uid', $qb->createNamedParameter($uid)))
			->andWhere($qb->expr()->eq('session_hash', $qb->createNamedParameter($sessionHash)))
			->andWhere($qb->expr()->eq('nonce_hash', $qb->createNamedParameter($nonceHash)));
		try {
			return $this->findEntity($qb);
		} catch (DoesNotExistException) {
			return null;
		}
	}

	/**
	 * Atomic consume-first: fetch the row, then delete it guarded by its
	 * id + nonce hash + session hash. Returns the entity only when this
	 * caller won the delete — a replay finds nothing (or loses the race).
	 */
	public function consume(string $uid, string $sessionHash, string $nonceHash): ?UnlockEntity
	{
		$entity = $this->findByUidSessionNonce($uid, $sessionHash, $nonceHash);
		if ($entity === null) {
			return null;
		}
		$qb = $this->db->getQueryBuilder();
		$qb->delete($this->getTableName())
			->where($qb->expr()->eq('id', $qb->createNamedParameter((int)$entity->getId(), \OCP\DB\QueryBuilder\IQueryBuilder::PARAM_INT)))
			->andWhere($qb->expr()->eq('nonce_hash', $qb->createNamedParameter($nonceHash)))
			->andWhere($qb->expr()->eq('session_hash', $qb->createNamedParameter($sessionHash)));
		$deleted = (int)$qb->executeStatement();
		return $deleted === 1 ? $entity : null;
	}

	/** Unexpired challenges for one uid+session+op — issuance bound (BL-7). */
	public function countActiveByUidSessionOp(string $uid, string $sessionHash, string $op, \DateTime $now): int
	{
		$qb = $this->db->getQueryBuilder();
		$qb->select($qb->func()->count('id'))
			->from($this->getTableName())
			->where($qb->expr()->eq('uid', $qb->createNamedParameter($uid)))
			->andWhere($qb->expr()->eq('session_hash', $qb->createNamedParameter($sessionHash)))
			->andWhere($qb->expr()->eq('op', $qb->createNamedParameter($op)))
			->andWhere($qb->expr()->gt('expires_at', $qb->createNamedParameter($now->format('Y-m-d H:i:s'))));
		return (int)$qb->executeQuery()->fetchOne();
	}

	/** Opportunistic sweep: this user's expired rows die at next issue. */
	public function deleteExpiredByUid(string $uid, \DateTime $now): void
	{
		$qb = $this->db->getQueryBuilder();
		$qb->delete($this->getTableName())
			->where($qb->expr()->eq('uid', $qb->createNamedParameter($uid)))
			->andWhere($qb->expr()->lte('expires_at', $qb->createNamedParameter($now->format('Y-m-d H:i:s'))));
		$qb->executeStatement();
	}

	public function deleteByUid(string $uid): void
	{
		$qb = $this->db->getQueryBuilder();
		$qb->delete($this->getTableName())
			->where($qb->expr()->eq('uid', $qb->createNamedParameter($uid)));
		$qb->executeStatement();
	}

	/** Retention: expired challenges purge after 1 day. */
	public function deleteExpiredBefore(\DateTime $before): int
	{
		$qb = $this->db->getQueryBuilder();
		$qb->delete($this->getTableName())
			->where($qb->expr()->lt('expires_at', $qb->createNamedParameter($before->format('Y-m-d H:i:s'))));
		return (int)$qb->executeStatement();
	}
}
