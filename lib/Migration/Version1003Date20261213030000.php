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
 * Slice 3 first leg (VC-11 agent access profiles):
 *
 * - vc_agent: scoped machine grants. The server stores only
 *   SHA256(token)/SHA256(bootstrap) plus client-sealed packages —
 *   the bearer token itself travels inside a package sealed to the
 *   agent pubkey and never exists server-side in the clear.
 *   scope_json is the advisory/display copy; the enforced copy is
 *   embedded inside the sealed package (scope integrity). Lifecycle:
 *   pending-pairing → claimed (package delivered once) →
 *   active → revoked | expired (both uniform 410 on fetch).
 * - vc_agent_item: item-scoped grants' field-filtered view packages —
 *   a re-encrypted view per item so `deny` fields are physically
 *   absent (SEC-11 cryptographic enforcement, not broker policy).
 *   Rows are replaced wholesale on re-scope; scope_version on the
 *   parent bumps so stale packages are detectable.
 */
class Version1003Date20261213030000 extends SimpleMigrationStep
{
	public function changeSchema(IOutput $output, Closure $schemaClosure, array $options): ?ISchemaWrapper
	{
		/** @var ISchemaWrapper $schema */
		$schema = $schemaClosure();

		if (!$schema->hasTable('vc_agent')) {
			$t = $schema->createTable('vc_agent');
			$t->addColumn('id', 'bigint', ['autoincrement' => true, 'notnull' => true]);
			$t->addColumn('agent_id', 'string', ['notnull' => true, 'length' => 64]);
			$t->addColumn('uid', 'string', ['notnull' => true, 'length' => 64]);
			$t->addColumn('label', 'string', ['notnull' => true, 'length' => 190]);
			$t->addColumn('token_hash', 'string', ['notnull' => true, 'length' => 64]);
			$t->addColumn('pubkey', 'text', ['notnull' => true]);
			$t->addColumn('bootstrap_hash', 'string', ['notnull' => false, 'length' => 64]);
			$t->addColumn('scope_json', 'text', ['notnull' => true]);
			$t->addColumn('sealed_package', 'text', ['notnull' => true]);
			$t->addColumn('scope_version', 'integer', ['notnull' => true, 'default' => 1]);
			$t->addColumn('claimed_at', 'datetime', ['notnull' => false]);
			$t->addColumn('expires_at', 'datetime', ['notnull' => true]);
			$t->addColumn('revoked_at', 'datetime', ['notnull' => false]);
			$t->addColumn('last_used_at', 'datetime', ['notnull' => false]);
			$t->addColumn('idem_key', 'string', ['notnull' => false, 'length' => 64]);
			$t->addColumn('created_at', 'datetime', ['notnull' => true]);
			$t->addColumn('updated_at', 'datetime', ['notnull' => true]);
			$t->setPrimaryKey(['id'], 'vc_agent_pk');
			$t->addUniqueIndex(['agent_id'], 'vc_agent_id_uq');
			$t->addUniqueIndex(['token_hash'], 'vc_agent_tok_uq');
			$t->addUniqueIndex(['uid', 'idem_key'], 'vc_agent_idem_uq');
			$t->addIndex(['uid', 'created_at'], 'vc_agent_uid_idx');
			$t->addIndex(['bootstrap_hash'], 'vc_agent_boot_idx');
			$t->addIndex(['expires_at'], 'vc_agent_exp_idx');
		}

		if (!$schema->hasTable('vc_agent_item')) {
			$t = $schema->createTable('vc_agent_item');
			$t->addColumn('id', 'bigint', ['autoincrement' => true, 'notnull' => true]);
			$t->addColumn('agent_row_id', 'bigint', ['notnull' => true]);
			$t->addColumn('item_id', 'string', ['notnull' => true, 'length' => 64]);
			$t->addColumn('sealed_cek', 'text', ['notnull' => true]);
			$t->addColumn('view_ciphertext', 'text', ['notnull' => true]);
			$t->addColumn('item_version', 'integer', ['notnull' => true, 'default' => 1]);
			$t->addColumn('created_at', 'datetime', ['notnull' => true]);
			$t->setPrimaryKey(['id'], 'vc_agitem_pk');
			$t->addUniqueIndex(['agent_row_id', 'item_id'], 'vc_agitem_uq');
			$t->addIndex(['agent_row_id'], 'vc_agitem_agent_idx');
		}

		return $schema;
	}
}
