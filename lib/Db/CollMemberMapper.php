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

/** @template-extends QBMapper<CollMemberEntity> */
class CollMemberMapper extends QBMapper
{
	public function __construct(IDBConnection $db)
	{
		parent::__construct($db, 'vc_coll_member', CollMemberEntity::class);
	}

	public function findMember(int $collectionId, string $uid): ?CollMemberEntity
	{
		$qb = $this->db->getQueryBuilder();
		$qb->select('*')->from($this->getTableName())
			->where($qb->expr()->eq('collection_id', $qb->createNamedParameter($collectionId, IQueryBuilder::PARAM_INT)))
			->andWhere($qb->expr()->eq('uid', $qb->createNamedParameter($uid)));
		try {
			return $this->findEntity($qb);
		} catch (DoesNotExistException) {
			return null;
		}
	}

	/**
	 * CAS update on the member row version (Atlas Lens 1): writes the
	 * mutable columns only when the row still carries $expectedVersion —
	 * a concurrent mutation (ack vs remove, role change, rotation clearing
	 * a pending wrap) makes exactly one writer win; the loser gets false
	 * and must surface 409 instead of resurrecting its stale entity via a
	 * blind all-columns update().
	 */
	public function updateCas(CollMemberEntity $e, int $expectedVersion): bool
	{
		$qb = $this->db->getQueryBuilder();
		$qb->update($this->getTableName())
			->set('role', $qb->createNamedParameter($e->getRole()))
			->set('wrapped_ck', $qb->createNamedParameter($e->getWrappedCk()))
			->set('status', $qb->createNamedParameter($e->getStatus()))
			->set('source', $qb->createNamedParameter($e->getSource()))
			->set('added_by', $qb->createNamedParameter($e->getAddedBy()))
			->set('expires_at', $qb->createNamedParameter($e->getExpiresAt()?->format('Y-m-d H:i:s')))
			->set('version', $qb->createNamedParameter((int)$e->getVersion(), IQueryBuilder::PARAM_INT))
			->set('acked_at', $qb->createNamedParameter($e->getAckedAt()?->format('Y-m-d H:i:s')))
			->set('updated_at', $qb->createNamedParameter($e->getUpdatedAt()?->format('Y-m-d H:i:s')))
			->where($qb->expr()->eq('id', $qb->createNamedParameter((int)$e->getId(), IQueryBuilder::PARAM_INT)))
			->andWhere($qb->expr()->eq('version', $qb->createNamedParameter($expectedVersion, IQueryBuilder::PARAM_INT)));
		return (int)$qb->executeStatement() === 1;
	}

	/** @return list<CollMemberEntity> pending+active memberships of a user */
	public function findForUser(string $uid): array
	{
		$qb = $this->db->getQueryBuilder();
		$qb->select('*')->from($this->getTableName())
			->where($qb->expr()->eq('uid', $qb->createNamedParameter($uid)))
			->andWhere($qb->expr()->neq('status', $qb->createNamedParameter('removed')));
		return $this->findEntities($qb);
	}

	/** @return list<int> collection ids where uid is an active, unexpired member */
	public function findActiveCollectionIds(string $uid, \DateTime $now): array
	{
		$qb = $this->db->getQueryBuilder();
		$qb->select('collection_id')->from($this->getTableName())
			->where($qb->expr()->eq('uid', $qb->createNamedParameter($uid)))
			->andWhere($qb->expr()->eq('status', $qb->createNamedParameter('active')))
			->andWhere($qb->expr()->orX(
				$qb->expr()->isNull('expires_at'),
				$qb->expr()->gt('expires_at', $qb->createNamedParameter($now->format('Y-m-d H:i:s'))),
			));
		$rows = $qb->executeQuery()->fetchAll();
		return array_map(static fn (array $r): int => (int)$r['collection_id'], $rows);
	}

	/** @return list<CollMemberEntity> all non-removed rows of a collection */
	public function findByCollection(int $collectionId): array
	{
		$qb = $this->db->getQueryBuilder();
		$qb->select('*')->from($this->getTableName())
			->where($qb->expr()->eq('collection_id', $qb->createNamedParameter($collectionId, IQueryBuilder::PARAM_INT)))
			->andWhere($qb->expr()->neq('status', $qb->createNamedParameter('removed')));
		return $this->findEntities($qb);
	}

	/** @return list<CollMemberEntity> source=group rows of a collection */
	public function findGroupRows(int $collectionId): array
	{
		$qb = $this->db->getQueryBuilder();
		$qb->select('*')->from($this->getTableName())
			->where($qb->expr()->eq('collection_id', $qb->createNamedParameter($collectionId, IQueryBuilder::PARAM_INT)))
			->andWhere($qb->expr()->eq('source', $qb->createNamedParameter('group')))
			->andWhere($qb->expr()->neq('status', $qb->createNamedParameter('removed')));
		return $this->findEntities($qb);
	}

	public function countActiveManagers(int $collectionId, string $excludeUid = ''): int
	{
		$qb = $this->db->getQueryBuilder();
		$qb->select($qb->func()->count('*', 'cnt'))->from($this->getTableName())
			->where($qb->expr()->eq('collection_id', $qb->createNamedParameter($collectionId, IQueryBuilder::PARAM_INT)))
			->andWhere($qb->expr()->eq('status', $qb->createNamedParameter('active')))
			->andWhere($qb->expr()->eq('role', $qb->createNamedParameter('manager')));
		if ($excludeUid !== '') {
			$qb->andWhere($qb->expr()->neq('uid', $qb->createNamedParameter($excludeUid)));
		}
		$row = $qb->executeQuery()->fetch();
		return $row === false ? 0 : (int)($row['cnt'] ?? 0);
	}

	public function countActiveMembers(int $collectionId): int
	{
		$qb = $this->db->getQueryBuilder();
		$qb->select($qb->func()->count('*', 'cnt'))->from($this->getTableName())
			->where($qb->expr()->eq('collection_id', $qb->createNamedParameter($collectionId, IQueryBuilder::PARAM_INT)))
			->andWhere($qb->expr()->eq('status', $qb->createNamedParameter('active')));
		$row = $qb->executeQuery()->fetch();
		return $row === false ? 0 : (int)($row['cnt'] ?? 0);
	}

	/**
	 * Flip time-expired memberships to removed (VC-08 expiry job leg).
	 * Returns the collection ids touched (callers set rotation_pending).
	 *
	 * @return list<int>
	 */
	public function expireDue(\DateTime $now): array
	{
		$qb = $this->db->getQueryBuilder();
		$qb->select('collection_id')->from($this->getTableName())
			->where($qb->expr()->isNotNull('expires_at'))
			->andWhere($qb->expr()->lt('expires_at', $qb->createNamedParameter($now->format('Y-m-d H:i:s'))))
			->andWhere($qb->expr()->neq('status', $qb->createNamedParameter('removed')));
		$collIds = array_map(static fn (array $r): int => (int)$r['collection_id'], $qb->executeQuery()->fetchAll());

		$qb2 = $this->db->getQueryBuilder();
		$qb2->update($this->getTableName())
			->set('status', $qb2->createNamedParameter('removed'))
			->set('wrapped_ck', $qb2->createNamedParameter(null))
			->set('updated_at', $qb2->createNamedParameter($now->format('Y-m-d H:i:s')))
			->where($qb2->expr()->isNotNull('expires_at'))
			->andWhere($qb2->expr()->lt('expires_at', $qb2->createNamedParameter($now->format('Y-m-d H:i:s'))))
			->andWhere($qb2->expr()->neq('status', $qb2->createNamedParameter('removed')));
		$qb2->executeStatement();
		return array_values(array_unique($collIds));
	}

	/** Hard-purge removed rows older than $before (90 d retention ceiling). */
	public function deleteRemovedBefore(\DateTime $before): int
	{
		$qb = $this->db->getQueryBuilder();
		$qb->delete($this->getTableName())
			->where($qb->expr()->eq('status', $qb->createNamedParameter('removed')))
			->andWhere($qb->expr()->lt('updated_at', $qb->createNamedParameter($before->format('Y-m-d H:i:s'))));
		return (int)$qb->executeStatement();
	}

	public function deleteByCollection(int $collectionId): void
	{
		$qb = $this->db->getQueryBuilder();
		$qb->delete($this->getTableName())
			->where($qb->expr()->eq('collection_id', $qb->createNamedParameter($collectionId, IQueryBuilder::PARAM_INT)));
		$qb->executeStatement();
	}

	public function deleteByUid(string $uid): void
	{
		$qb = $this->db->getQueryBuilder();
		$qb->delete($this->getTableName())
			->where($qb->expr()->eq('uid', $qb->createNamedParameter($uid)));
		$qb->executeStatement();
	}

	/** @return list<CollMemberEntity> a user's rows (any status) */
	public function findAllByUid(string $uid): array
	{
		$qb = $this->db->getQueryBuilder();
		$qb->select('*')->from($this->getTableName())
			->where($qb->expr()->eq('uid', $qb->createNamedParameter($uid)));
		return $this->findEntities($qb);
	}
}
