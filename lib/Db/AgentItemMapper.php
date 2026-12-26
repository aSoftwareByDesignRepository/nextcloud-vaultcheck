<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Alexander Mäule <info@software-by-design.de>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\VaultCheck\Db;

use OCA\VaultCheck\Exception\VaultException;
use OCA\VaultCheck\Support\UniqueConflict;
use OCP\AppFramework\Db\DoesNotExistException;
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
			$this->insertConverging($agentRowId, $row);
		}
	}

	private function insertConverging(int $agentRowId, AgentItemEntity $row): void
	{
		try {
			$this->insert($row);
		} catch (\Throwable $e) {
			if (!UniqueConflict::isUniqueConstraintViolation($e)) {
				throw $e;
			}
			$winner = $this->findRow($agentRowId, (string)$row->getItemId());
			if ($winner === null) {
				throw $e;
			}
			$winner->setSealedCek($row->getSealedCek());
			$winner->setViewCiphertext($row->getViewCiphertext());
			$winner->setItemVersion($row->getItemVersion());
			$this->updateConverging($winner);
		}
	}

	private function updateConverging(AgentItemEntity $row): void
	{
		try {
			$this->update($row);
		} catch (\Throwable $e) {
			if (UniqueConflict::isUniqueConstraintViolation($e)) {
				throw new VaultException('agent_conflict', 'Agent grant conflict — refresh and retry', 409, $e);
			}
			throw $e;
		}
	}

	private function findRow(int $agentRowId, string $itemId): ?AgentItemEntity
	{
		$qb = $this->db->getQueryBuilder();
		$qb->select('*')->from($this->getTableName())
			->where($qb->expr()->eq('agent_row_id', $qb->createNamedParameter($agentRowId, IQueryBuilder::PARAM_INT)))
			->andWhere($qb->expr()->eq('item_id', $qb->createNamedParameter($itemId)));
		try {
			return $this->findEntity($qb);
		} catch (DoesNotExistException) {
			return null;
		}
	}

	public function deleteForAgent(int $agentRowId): void
	{
		$qb = $this->db->getQueryBuilder();
		$qb->delete($this->getTableName())
			->where($qb->expr()->eq('agent_row_id', $qb->createNamedParameter($agentRowId, IQueryBuilder::PARAM_INT)));
		$qb->executeStatement();
	}

	/**
	 * Purge vc_agent_item rows whose agent_row_id references a grant that no
	 * longer exists (e.g. expired grants purged by AgentService::purgeExpired).
	 * Orphan view rows accumulate whenever an agent grant is deleted while its
	 * item-scoped rows survive — this keeps the table bounded.
	 */
	public function deleteOrphans(): int
	{
		$qb = $this->db->getQueryBuilder();
		$rows = $qb->select('id')->from('vc_agent')->executeQuery()->fetchAll();
		$liveIds = array_map(fn (array $row): int => (int)$row['id'], $rows);

		$qb2 = $this->db->getQueryBuilder();
		$qb2->delete($this->getTableName());
		if ($liveIds !== []) {
			$qb2->where($qb2->expr()->notIn('agent_row_id', $liveIds));
		}
		return (int)$qb2->executeStatement();
	}
}
