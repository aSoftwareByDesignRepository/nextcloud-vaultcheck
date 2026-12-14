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

/** @template-extends QBMapper<AgentItemEntity> */
class AgentItemMapper extends QBMapper
{
	public function __construct(IDBConnection $db)
	{
		parent::__construct($db, 'vc_agent_item', AgentItemEntity::class);
	}

	/** @return list<AgentItemEntity> */
	public function findForAgent(int $agentRowId): array
	{
		$qb = $this->db->getQueryBuilder();
		$qb->select('*')->from($this->getTableName())
			->where($qb->expr()->eq('agent_row_id', $qb->createNamedParameter($agentRowId, IQueryBuilder::PARAM_INT)))
			->orderBy('item_id', 'ASC');
		return $this->findEntities($qb);
	}

	/** Re-scope: superseded rows are deleted wholesale (spec: no stale packages). */
	public function replaceForAgent(int $agentRowId, array $rows): void
	{
		$qb = $this->db->getQueryBuilder();
		$qb->delete($this->getTableName())
			->where($qb->expr()->eq('agent_row_id', $qb->createNamedParameter($agentRowId, IQueryBuilder::PARAM_INT)));
		$qb->executeStatement();
		foreach ($rows as $row) {
			$this->insert($row);
		}
	}

	public function deleteForAgent(int $agentRowId): void
	{
		$qb = $this->db->getQueryBuilder();
		$qb->delete($this->getTableName())
			->where($qb->expr()->eq('agent_row_id', $qb->createNamedParameter($agentRowId, IQueryBuilder::PARAM_INT)));
		$qb->executeStatement();
	}
}
