<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Alexander Mäule <info@software-by-design.de>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\VaultCheck\Db;

use OCP\AppFramework\Db\QBMapper;
use OCP\DB\QueryBuilder\IQueryBuilder;
use OCP\IDBConnection;

/** @template-extends QBMapper<ItemRevEntity> */
class ItemRevMapper extends QBMapper
{
	/** VC-15 retention: newest N revisions per item. */
	public const KEEP = 10;

	public function __construct(IDBConnection $db)
	{
		parent::__construct($db, 'vc_item_rev', ItemRevEntity::class);
	}

	/**
	 * Insert a revision and prune to the newest KEEP for the item.
	 * Must run inside the parent item's transaction when available.
	 */
	public function saveRevision(ItemRevEntity $rev): ItemRevEntity
	{
		$rev = $this->insert($rev);
		$qb = $this->db->getQueryBuilder();
		$qb->select('id')->from($this->getTableName())
			->where($qb->expr()->eq('item_id', $qb->createNamedParameter($rev->getItemId())));
		if ($rev->getCollectionId() === null) {
			$qb->andWhere($qb->expr()->isNull('collection_id'));
		} else {
			$qb->andWhere($qb->expr()->eq('collection_id', $qb->createNamedParameter((int)$rev->getCollectionId(), IQueryBuilder::PARAM_INT)));
		}
		$qb->orderBy('version', 'DESC')->addOrderBy('id', 'DESC');
		$ids = array_map(static fn (array $r): int => (int)$r['id'], $qb->executeQuery()->fetchAll());
		if (count($ids) > self::KEEP) {
			$drop = array_slice($ids, self::KEEP);
			$qb2 = $this->db->getQueryBuilder();
			$qb2->delete($this->getTableName())
				->where($qb2->expr()->in('id', $qb2->createParameter('dropids')));
			$qb2->setParameter('dropids', $drop, IQueryBuilder::PARAM_INT_ARRAY);
			$qb2->executeStatement();
		}
		return $rev;
	}

	/** @return list<ItemRevEntity> newest first */
	public function findForItem(?int $collectionId, string $itemId): array
	{
		$qb = $this->db->getQueryBuilder();
		$qb->select('*')->from($this->getTableName())
			->where($qb->expr()->eq('item_id', $qb->createNamedParameter($itemId)));
		if ($collectionId === null) {
			$qb->andWhere($qb->expr()->isNull('collection_id'));
		} else {
			$qb->andWhere($qb->expr()->eq('collection_id', $qb->createNamedParameter($collectionId, IQueryBuilder::PARAM_INT)));
		}
		$qb->orderBy('version', 'DESC')->addOrderBy('id', 'DESC');
		return $this->findEntities($qb);
	}

	public function deleteForItem(?int $collectionId, string $itemId): void
	{
		$qb = $this->db->getQueryBuilder();
		$qb->delete($this->getTableName())
			->where($qb->expr()->eq('item_id', $qb->createNamedParameter($itemId)));
		if ($collectionId === null) {
			$qb->andWhere($qb->expr()->isNull('collection_id'));
		} else {
			$qb->andWhere($qb->expr()->eq('collection_id', $qb->createNamedParameter($collectionId, IQueryBuilder::PARAM_INT)));
		}
		$qb->executeStatement();
	}

	public function deleteByCollection(int $collectionId): void
	{
		$qb = $this->db->getQueryBuilder();
		$qb->delete($this->getTableName())
			->where($qb->expr()->eq('collection_id', $qb->createNamedParameter($collectionId, IQueryBuilder::PARAM_INT)));
		$qb->executeStatement();
	}
}
