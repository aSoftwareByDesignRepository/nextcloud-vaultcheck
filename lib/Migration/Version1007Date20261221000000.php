<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Alexander Mäule <info@software-by-design.de>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\VaultCheck\Migration;

use Closure;
use OCP\DB\ISchemaWrapper;
use OCP\DB\QueryBuilder\IQueryBuilder;
use OCP\IDBConnection;
use OCP\Migration\IOutput;
use OCP\Migration\SimpleMigrationStep;

/**
 * VC-11 manager visibility (MOMOS 2026-12-21, Q1 follow-up): a
 * collection-scoped agent grant is identified by an indexed column
 * instead of scanning the advisory scope_json text.
 *
 * - vc_agent.collection_id: NULL for item-scoped grants, the scoped
 *   collection id otherwise. Advisory for authorization (the service
 *   still revalidates the issuer's live manager role); it exists so a
 *   manager can list the grants covering their collection with one
 *   indexed query instead of a JSON LIKE scan.
 * - Backfill parses scope_json once. Rows are short-lived (<=7 d TTL,
 *   purged 30 d after expiry), but an active grant must stay visible
 *   across the upgrade, so the backfill is not skipped.
 */
class Version1007Date20261221000000 extends SimpleMigrationStep
{
	public function __construct(
		private readonly IDBConnection $db,
	) {
	}

	public function changeSchema(IOutput $output, Closure $schemaClosure, array $options): ?ISchemaWrapper
	{
		/** @var ISchemaWrapper $schema */
		$schema = $schemaClosure();

		if ($schema->hasTable('vc_agent') && !$schema->getTable('vc_agent')->hasColumn('collection_id')) {
			$t = $schema->getTable('vc_agent');
			$t->addColumn('collection_id', 'bigint', ['notnull' => false, 'length' => 20]);
			$t->addIndex(['collection_id'], 'vc_agent_coll_idx');
		}

		return $schema;
	}

	public function postSchemaChange(IOutput $output, Closure $schemaClosure, array $options): void
	{
		if (!$this->db->tableExists('vc_agent')) {
			return;
		}
		$qb = $this->db->getQueryBuilder();
		$qb->select('id', 'scope_json')
			->from('vc_agent')
			->where($qb->expr()->isNull('collection_id'));
		$rows = $qb->executeQuery()->fetchAll();
		$backfilled = 0;
		foreach ($rows as $row) {
			$scope = json_decode((string)$row['scope_json'], true);
			if (!is_array($scope) || ($scope['scope'] ?? '') !== 'collection') {
				continue;
			}
			$cid = $scope['collection_id'] ?? null;
			if (!is_int($cid) && !(is_string($cid) && ctype_digit($cid))) {
				continue;
			}
			$up = $this->db->getQueryBuilder();
			$up->update('vc_agent')
				->set('collection_id', $up->createNamedParameter((int)$cid, IQueryBuilder::PARAM_INT))
				->where($up->expr()->eq('id', $up->createNamedParameter((int)$row['id'], IQueryBuilder::PARAM_INT)));
			$up->executeStatement();
			$backfilled++;
		}
		$output->info('VaultCheck: backfilled vc_agent.collection_id for ' . $backfilled . ' collection grant(s)');
	}
}
