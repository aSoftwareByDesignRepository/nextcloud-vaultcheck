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
 * VC-19 dead man's switch (trusted handover):
 *
 * - vc_dms: per-owner switch config + release state machine
 *   (armed → pending_release → released). last_alive_at is refreshed
 *   ONLY by key-possession proofs (unseal challenges) — ambient
 *   traffic can never touch it.
 * - vc_handover: trustee packages. sealed_blob is a client-produced
 *   crypto_box_seal envelope of {VMK, recovery_key, collection CKs}
 *   to the trustee's X25519 pubkey — ciphertext only server-side.
 *   Lifecycle: sealed → released (owner silent past deadline+veto)
 *   → claimed; owner can revoke while alive. rekey_required flags
 *   packages whose scoped collection CK rotated after sealing
 *   (the owner must re-seal — a stale CK decrypts nothing).
 */
class Version1004Date20261214000000 extends SimpleMigrationStep
{
	public function changeSchema(IOutput $output, Closure $schemaClosure, array $options): ?ISchemaWrapper
	{
		/** @var ISchemaWrapper $schema */
		$schema = $schemaClosure();

		if (!$schema->hasTable('vc_dms')) {
			$t = $schema->createTable('vc_dms');
			$t->addColumn('id', 'bigint', ['autoincrement' => true, 'notnull' => true]);
			$t->addColumn('owner_uid', 'string', ['notnull' => true, 'length' => 64]);
			$t->addColumn('checkin_days', 'integer', ['notnull' => true, 'default' => 30]);
			$t->addColumn('warn_days', 'string', ['notnull' => true, 'length' => 190, 'default' => '[14,7,1]']);
			$t->addColumn('veto_window_days', 'integer', ['notnull' => true, 'default' => 3]);
			$t->addColumn('last_alive_at', 'datetime', ['notnull' => false]);
			$t->addColumn('state', 'string', ['notnull' => true, 'length' => 20, 'default' => 'armed']);
			$t->addColumn('pending_since', 'datetime', ['notnull' => false]);
			$t->addColumn('warn_sent', 'string', ['notnull' => false, 'length' => 190]);
			$t->addColumn('created_at', 'datetime', ['notnull' => true]);
			$t->addColumn('updated_at', 'datetime', ['notnull' => true]);
			$t->setPrimaryKey(['id'], 'vc_dms_pk');
			$t->addUniqueIndex(['owner_uid'], 'vc_dms_owner_uq');
			$t->addIndex(['state'], 'vc_dms_state_idx');
		}

		if (!$schema->hasTable('vc_handover')) {
			$t = $schema->createTable('vc_handover');
			$t->addColumn('id', 'bigint', ['autoincrement' => true, 'notnull' => true]);
			$t->addColumn('handover_id', 'string', ['notnull' => true, 'length' => 64]);
			$t->addColumn('owner_uid', 'string', ['notnull' => true, 'length' => 64]);
			$t->addColumn('trustee_uid', 'string', ['notnull' => true, 'length' => 64]);
			$t->addColumn('scope_json', 'text', ['notnull' => true]);
			$t->addColumn('sealed_blob', 'text', ['notnull' => true]);
			$t->addColumn('state', 'string', ['notnull' => true, 'length' => 16, 'default' => 'sealed']);
			$t->addColumn('rekey_required', 'smallint', ['notnull' => true, 'default' => 0]);
			$t->addColumn('created_at', 'datetime', ['notnull' => true]);
			$t->addColumn('updated_at', 'datetime', ['notnull' => true]);
			$t->addColumn('released_at', 'datetime', ['notnull' => false]);
			$t->addColumn('claimed_at', 'datetime', ['notnull' => false]);
			$t->addColumn('revoked_at', 'datetime', ['notnull' => false]);
			$t->setPrimaryKey(['id'], 'vc_handover_pk');
			$t->addUniqueIndex(['handover_id'], 'vc_handover_id_uq');
			$t->addUniqueIndex(['owner_uid', 'trustee_uid'], 'vc_handover_pair_uq');
			$t->addIndex(['trustee_uid', 'state'], 'vc_handover_trustee_idx');
			$t->addIndex(['owner_uid'], 'vc_handover_owner_idx');
		}

		return $schema;
	}
}
