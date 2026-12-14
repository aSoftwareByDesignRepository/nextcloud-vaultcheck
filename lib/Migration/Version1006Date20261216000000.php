<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Alexander Mäule <info@software-by-design.de>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\VaultCheck\Migration;

use Closure;
use OCP\DB\ISchemaWrapper;
use OCP\Migration\IOutput;
use OCP\Migration\SimpleMigrationStep;

/**
 * Atlas Lens 1 — commit-order sync sequence:
 *
 * - vc_item.sync_seq: monotonic per-row stamp allocated from the
 *   vc_sync_counter singleton INSIDE the writer's transaction, so the
 *   delta stream orders by commit sequence instead of second-precision
 *   updated_at (same-second lower-id commits used to be skipped by the
 *   (ts,id) cursor forever). Pre-existing rows carry 0; a full sync
 *   mints cursor seq = max(seen) and every post-upgrade write lands
 *   >= 1, so nothing already synced is resent or lost. Old (ts,id)
 *   cursors fail seq-payload decode and self-heal via sync_reset.
 * - vc_sync_counter: singleton row (id=1) whose row lock serializes
 *   sequence allocation across concurrent writers.
 */
class Version1006Date20261216000000 extends SimpleMigrationStep
{
	public function changeSchema(IOutput $output, Closure $schemaClosure, array $options): ?ISchemaWrapper
	{
		/** @var ISchemaWrapper $schema */
		$schema = $schemaClosure();

		if ($schema->hasTable('vc_item') && !$schema->getTable('vc_item')->hasColumn('sync_seq')) {
			$t = $schema->getTable('vc_item');
			$t->addColumn('sync_seq', 'bigint', ['notnull' => true, 'default' => 0]);
			$t->addIndex(['sync_seq'], 'vc_item_syncseq_idx');
		}

		if (!$schema->hasTable('vc_sync_counter')) {
			$t = $schema->createTable('vc_sync_counter');
			$t->addColumn('id', 'integer', ['notnull' => true, 'default' => 1]);
			$t->addColumn('seq', 'bigint', ['notnull' => true, 'default' => 0]);
			$t->setPrimaryKey(['id'], 'vc_sync_ctr_pk');
		}

		return $schema;
	}
}
