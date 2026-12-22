<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Alexander Mäule <info@software-by-design.de>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\VaultCheck\Repair;

use OCP\IConfig;
use OCP\IDBConnection;
use OCP\Migration\IOutput;
use OCP\Migration\IRepairStep;

/**
 * Post-migration invariant: every VaultCheck table must exist. Reports
 * loudly when one is missing — migrations own schema, repair only verifies.
 */
class EnsureVaultCheckSchema implements IRepairStep
{
	private const TABLES = ['vc_vault', 'vc_item', 'vc_audit', 'vc_unlock', 'vc_collection', 'vc_coll_member', 'vc_coll_group', 'vc_item_rev', 'vc_claim', 'vc_agent', 'vc_agent_item', 'vc_dms', 'vc_handover', 'vc_license_state', 'vc_mobile_seat', 'vc_comp_token', 'vc_sync_counter'];

	private const EXPECTED_COLUMNS = [
		'vc_vault' => ['salt2', 'wrapped_sk', 'kdf_outlen', 'lockdown_at'],
		'vc_item' => ['wrapped_cek', 'tombstone', 'deleted_at', 'collection_id', 'sync_seq', 'source', 'untrusted'],
		'vc_audit' => ['salt', 'ip_hash'],
		'vc_unlock' => ['session_hash', 'nonce_hash', 'expires_at'],
		'vc_collection' => ['name_ct', 'key_version', 'rotation_pending', 'idem_key', 'tombstone', 'deleted_at'],
		'vc_coll_member' => ['collection_id', 'uid', 'role', 'wrapped_ck', 'status', 'source', 'expires_at', 'acked_at'],
		'vc_coll_group' => ['collection_id', 'gid', 'role'],
		'vc_item_rev' => ['collection_id', 'item_id', 'version', 'aad', 'ciphertext', 'wrapped_cek', 'saved_at'],
		'vc_claim' => ['claim_hash', 'mode', 'payload_kind', 'sealed_to', 'claim_pass_hash', 'expires_at'],
		'vc_agent' => ['agent_id', 'uid', 'token_hash', 'pubkey', 'scope_json', 'sealed_package', 'scope_version', 'expires_at', 'revoked_at', 'collection_id'],
		'vc_agent_item' => ['agent_row_id', 'item_id', 'sealed_cek', 'view_ciphertext'],
		'vc_dms' => ['owner_uid', 'checkin_days', 'warn_days', 'veto_window_days', 'last_alive_at', 'state', 'pending_since'],
		'vc_handover' => ['handover_id', 'owner_uid', 'trustee_uid', 'scope_json', 'sealed_blob', 'state', 'rekey_required'],
		'vc_license_state' => ['customer_id', 'issued_at', 'valid_until', 'mobile_seats', 'agent_tokens', 'payload_b64', 'signature_b64', 'applied_at', 'applied_by'],
		'vc_mobile_seat' => ['uid', 'assigned_at', 'assigned_by'],
		'vc_comp_token' => ['token_hash', 'uid', 'first_seen_at'],
		'vc_sync_counter' => ['id', 'seq'],
	];

	public function __construct(
		private readonly IDBConnection $db,
		private readonly IConfig $config,
	) {
	}

	public function getName(): string
	{
		return 'Ensure VaultCheck schema is complete';
	}

	public function run(IOutput $output): void
	{
		$missing = [];
		foreach (self::TABLES as $table) {
			if (!$this->db->tableExists($table)) {
				$missing[] = $table;
			}
		}
		if ($missing !== []) {
			$output->warning('VaultCheck: missing tables: ' . implode(', ', $missing));
			return;
		}

		$schema = $this->db->createSchema();
		$prefix = $this->config->getSystemValueString('dbtableprefix', 'oc_');
		$missingCols = [];
		foreach (self::EXPECTED_COLUMNS as $table => $columns) {
			if (!$schema->hasTable($prefix . $table)) {
				continue;
			}
			$t = $schema->getTable($prefix . $table);
			foreach ($columns as $column) {
				if (!$t->hasColumn($column)) {
					$missingCols[] = $table . '.' . $column;
				}
			}
		}
		if ($missingCols !== []) {
			$output->warning('VaultCheck: missing columns: ' . implode(', ', $missingCols));
			return;
		}

		$output->info('VaultCheck: schema complete (' . count(self::TABLES) . ' tables)');
	}
}
