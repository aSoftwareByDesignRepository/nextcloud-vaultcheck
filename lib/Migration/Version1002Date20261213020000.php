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
 * Slice 2 remainder schema (VC-12 claim links + VC-17 export support):
 *
 * - vc_claim: one-time burn-after-reading links and request-a-secret
 *   links. The server stores only SHA256(claim_id) plus client-sealed
 *   payloads — the unwrapping secret lives in the URL fragment and
 *   never reaches the server (F13). State machine: pending →
 *   claimed (send mode, atomic) | submitted (request mode, atomic) →
 *   landed (request inbox consumed by owner client); expired rows
 *   purge at expires_at + 30 d.
 * - vc_item.source / vc_item.untrusted: request-sourced items are
 *   flagged until the owner trusts them (SEC-13, F14). Defaults keep
 *   every pre-existing row a plain vault item.
 */
class Version1002Date20261213020000 extends SimpleMigrationStep
{
	public function changeSchema(IOutput $output, Closure $schemaClosure, array $options): ?ISchemaWrapper
	{
		/** @var ISchemaWrapper $schema */
		$schema = $schemaClosure();

		if (!$schema->hasTable('vc_claim')) {
			$t = $schema->createTable('vc_claim');
			$t->addColumn('id', 'bigint', ['autoincrement' => true, 'notnull' => true]);
			$t->addColumn('claim_hash', 'string', ['notnull' => true, 'length' => 64]);
			$t->addColumn('uid', 'string', ['notnull' => true, 'length' => 64]);
			$t->addColumn('mode', 'string', ['notnull' => true, 'length' => 16, 'default' => 'send']);
			$t->addColumn('payload_kind', 'string', ['notnull' => true, 'length' => 16, 'default' => 'item']);
			$t->addColumn('item_id', 'string', ['notnull' => false, 'length' => 64]);
			$t->addColumn('item_version', 'integer', ['notnull' => false]);
			$t->addColumn('collection_id', 'bigint', ['notnull' => false]);
			$t->addColumn('ciphertext', 'text', ['notnull' => false]);
			$t->addColumn('sealed_cek', 'text', ['notnull' => false]);
			$t->addColumn('sealed_to', 'text', ['notnull' => false]);
			$t->addColumn('submitted_payload', 'text', ['notnull' => false]);
			$t->addColumn('claim_pass_hash', 'string', ['notnull' => false, 'length' => 64]);
			$t->addColumn('idem_key', 'string', ['notnull' => false, 'length' => 64]);
			$t->addColumn('submit_attempts', 'integer', ['notnull' => true, 'default' => 0]);
			$t->addColumn('claimed_at', 'datetime', ['notnull' => false]);
			$t->addColumn('submitted_at', 'datetime', ['notnull' => false]);
			$t->addColumn('landed_at', 'datetime', ['notnull' => false]);
			$t->addColumn('expires_at', 'datetime', ['notnull' => true]);
			$t->addColumn('created_at', 'datetime', ['notnull' => true]);
			$t->addColumn('updated_at', 'datetime', ['notnull' => true]);
			$t->setPrimaryKey(['id'], 'vc_claim_pk');
			$t->addUniqueIndex(['claim_hash'], 'vc_claim_hash_uq');
			$t->addUniqueIndex(['uid', 'idem_key'], 'vc_claim_idem_uq');
			$t->addIndex(['uid', 'created_at'], 'vc_claim_uid_idx');
			$t->addIndex(['expires_at'], 'vc_claim_exp_idx');
		}

		if ($schema->hasTable('vc_item')) {
			$item = $schema->getTable('vc_item');
			if (!$item->hasColumn('source')) {
				$item->addColumn('source', 'string', ['notnull' => true, 'length' => 16, 'default' => 'vault']);
			}
			if (!$item->hasColumn('untrusted')) {
				$item->addColumn('untrusted', 'integer', ['notnull' => true, 'default' => 0]);
			}
		}

		return $schema;
	}
}
