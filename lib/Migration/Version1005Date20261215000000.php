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
 * VC-06 licensing tables:
 *
 * - vc_license_state: singleton row — the applied VCK2 envelope plus
 *   decoded counters (mobile_seats, agent_tokens). The signed
 *   payloadB64/signatureB64 pair is what the companion bootstrap
 *   re-emits so clients verify the envelope themselves.
 * - vc_mobile_seat: named seat assignments; rank order
 *   (assigned_at, id) decides who survives a downgrade.
 * - vc_comp_token: first-seen tracking of companion app-password
 *   credentials (SHA-256 only, never the secret) — enforces the
 *   90 d SEC-B06 TTL, which Nextcloud's authtoken table cannot
 *   express (no created column).
 */
class Version1005Date20261215000000 extends SimpleMigrationStep
{
	public function changeSchema(IOutput $output, Closure $schemaClosure, array $options): ?ISchemaWrapper
	{
		/** @var ISchemaWrapper $schema */
		$schema = $schemaClosure();

		if (!$schema->hasTable('vc_license_state')) {
			$t = $schema->createTable('vc_license_state');
			$t->addColumn('id', 'bigint', ['autoincrement' => true, 'notnull' => true]);
			$t->addColumn('customer_id', 'string', ['notnull' => true, 'length' => 64]);
			$t->addColumn('issued_at', 'string', ['notnull' => true, 'length' => 10]);
			$t->addColumn('valid_until', 'string', ['notnull' => true, 'length' => 10]);
			$t->addColumn('mobile_seats', 'integer', ['notnull' => true, 'default' => 0]);
			$t->addColumn('agent_tokens', 'integer', ['notnull' => true, 'default' => 0]);
			$t->addColumn('payload_b64', 'text', ['notnull' => true]);
			$t->addColumn('signature_b64', 'string', ['notnull' => true, 'length' => 128]);
			$t->addColumn('applied_at', 'bigint', ['notnull' => true, 'default' => 0]);
			$t->addColumn('applied_by', 'string', ['notnull' => true, 'length' => 64]);
			$t->setPrimaryKey(['id'], 'vc_lic_state_pk');
		}

		if (!$schema->hasTable('vc_mobile_seat')) {
			$t = $schema->createTable('vc_mobile_seat');
			$t->addColumn('id', 'bigint', ['autoincrement' => true, 'notnull' => true]);
			$t->addColumn('uid', 'string', ['notnull' => true, 'length' => 64]);
			$t->addColumn('assigned_at', 'bigint', ['notnull' => true, 'default' => 0]);
			$t->addColumn('assigned_by', 'string', ['notnull' => true, 'length' => 64]);
			$t->setPrimaryKey(['id'], 'vc_mseat_pk');
			$t->addUniqueIndex(['uid'], 'vc_mseat_uid_uq');
		}

		if (!$schema->hasTable('vc_comp_token')) {
			$t = $schema->createTable('vc_comp_token');
			$t->addColumn('id', 'bigint', ['autoincrement' => true, 'notnull' => true]);
			$t->addColumn('token_hash', 'string', ['notnull' => true, 'length' => 64]);
			$t->addColumn('uid', 'string', ['notnull' => true, 'length' => 64]);
			$t->addColumn('first_seen_at', 'bigint', ['notnull' => true, 'default' => 0]);
			$t->setPrimaryKey(['id'], 'vc_ctok_pk');
			$t->addUniqueIndex(['token_hash'], 'vc_ctok_hash_uq');
			$t->addIndex(['uid'], 'vc_ctok_uid');
		}

		return $schema;
	}
}
