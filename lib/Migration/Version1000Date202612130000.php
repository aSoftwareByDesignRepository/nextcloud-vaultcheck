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
 * Initial VaultCheck schema (vc_* logical names, ≤27 chars, portable).
 *
 * - vc_vault:   one row per user; envelopes + pubkey only, never key material
 * - vc_item:    personal-zone ciphertext items (tombstones purge after 90 d)
 * - vc_audit:   peppered audit rows (SEC-B02, 90 d retention)
 * - vc_unlock:  single-use unlock challenges (SEC-A02, hashes only)
 */
class Version1000Date202612130000 extends SimpleMigrationStep
{
	public function changeSchema(IOutput $output, Closure $schemaClosure, array $options): ?ISchemaWrapper
	{
		/** @var ISchemaWrapper $schema */
		$schema = $schemaClosure();

		if (!$schema->hasTable('vc_vault')) {
			$t = $schema->createTable('vc_vault');
			$t->addColumn('id', 'bigint', ['autoincrement' => true, 'notnull' => true]);
			$t->addColumn('uid', 'string', ['notnull' => true, 'length' => 64]);
			$t->addColumn('schema_version', 'integer', ['notnull' => true, 'default' => 1]);
			$t->addColumn('salt', 'string', ['notnull' => true, 'length' => 128]);
			$t->addColumn('salt2', 'string', ['notnull' => true, 'length' => 128]);
			$t->addColumn('pubkey', 'string', ['notnull' => true, 'length' => 128]);
			$t->addColumn('wrapped_vmk_pass', 'text', ['notnull' => true]);
			$t->addColumn('wrapped_vmk_recovery', 'text', ['notnull' => true]);
			$t->addColumn('wrapped_sk', 'text', ['notnull' => true]);
			$t->addColumn('kdf_algo', 'string', ['notnull' => true, 'length' => 32, 'default' => 'argon2id']);
			$t->addColumn('kdf_m', 'integer', ['notnull' => true, 'default' => 65536]);
			$t->addColumn('kdf_t', 'integer', ['notnull' => true, 'default' => 3]);
			$t->addColumn('kdf_p', 'integer', ['notnull' => true, 'default' => 1]);
			$t->addColumn('kdf_outlen', 'integer', ['notnull' => true, 'default' => 32]);
			$t->addColumn('version', 'integer', ['notnull' => true, 'default' => 1]);
			$t->addColumn('lockdown_at', 'datetime', ['notnull' => false]);
			$t->addColumn('created_at', 'datetime', ['notnull' => true]);
			$t->addColumn('updated_at', 'datetime', ['notnull' => true]);
			$t->setPrimaryKey(['id'], 'vc_vault_pk');
			$t->addUniqueIndex(['uid'], 'vc_vault_uid_uq');
		}

		if (!$schema->hasTable('vc_item')) {
			$t = $schema->createTable('vc_item');
			$t->addColumn('id', 'bigint', ['autoincrement' => true, 'notnull' => true]);
			$t->addColumn('item_id', 'string', ['notnull' => true, 'length' => 64]);
			$t->addColumn('uid', 'string', ['notnull' => true, 'length' => 64]);
			$t->addColumn('version', 'integer', ['notnull' => true, 'default' => 1]);
			$t->addColumn('ciphertext', 'text', ['notnull' => true]);
			$t->addColumn('wrapped_cek', 'text', ['notnull' => true]);
			$t->addColumn('tombstone', 'integer', ['notnull' => true, 'default' => 0]);
			$t->addColumn('deleted_at', 'datetime', ['notnull' => false]);
			$t->addColumn('created_at', 'datetime', ['notnull' => true]);
			$t->addColumn('updated_at', 'datetime', ['notnull' => true]);
			$t->setPrimaryKey(['id'], 'vc_item_pk');
			$t->addUniqueIndex(['uid', 'item_id'], 'vc_item_ui_uq');
			$t->addIndex(['uid', 'updated_at', 'id'], 'vc_item_sync_idx');
		}

		if (!$schema->hasTable('vc_audit')) {
			$t = $schema->createTable('vc_audit');
			$t->addColumn('id', 'bigint', ['autoincrement' => true, 'notnull' => true]);
			$t->addColumn('uid', 'string', ['notnull' => true, 'length' => 64]);
			$t->addColumn('action', 'string', ['notnull' => true, 'length' => 32]);
			$t->addColumn('target_id', 'string', ['notnull' => false, 'length' => 64]);
			$t->addColumn('salt', 'string', ['notnull' => true, 'length' => 64]);
			$t->addColumn('ip_hash', 'string', ['notnull' => false, 'length' => 64]);
			$t->addColumn('created_at', 'datetime', ['notnull' => true]);
			$t->setPrimaryKey(['id'], 'vc_audit_pk');
			$t->addIndex(['uid'], 'vc_audit_uid_idx');
			$t->addIndex(['created_at'], 'vc_audit_ts_idx');
		}

		if (!$schema->hasTable('vc_unlock')) {
			$t = $schema->createTable('vc_unlock');
			$t->addColumn('id', 'bigint', ['autoincrement' => true, 'notnull' => true]);
			$t->addColumn('uid', 'string', ['notnull' => true, 'length' => 64]);
			$t->addColumn('session_hash', 'string', ['notnull' => true, 'length' => 64]);
			$t->addColumn('op', 'string', ['notnull' => true, 'length' => 32]);
			$t->addColumn('nonce_hash', 'string', ['notnull' => true, 'length' => 64]);
			$t->addColumn('expires_at', 'datetime', ['notnull' => true]);
			$t->addColumn('created_at', 'datetime', ['notnull' => true]);
			$t->setPrimaryKey(['id'], 'vc_unlock_pk');
			$t->addIndex(['uid', 'session_hash'], 'vc_unlock_uid_idx');
			$t->addIndex(['expires_at'], 'vc_unlock_exp_idx');
		}

		return $schema;
	}
}
