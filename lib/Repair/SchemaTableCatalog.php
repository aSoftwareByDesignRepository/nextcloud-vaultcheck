<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Nextcloud DB-Standards (auto-generated)
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Tables that must exist after vaultcheck's current migrations ran —
 * every table ever created minus those intentionally dropped by later
 * migrations. Schema-repair (Ensure*Schema) and schema-readiness probes
 * use EXPECTED_TABLES; uninstall drop lists use UninstallDropTables::TABLES
 * (which deliberately keeps dropped legacy tables for complete cleanup).
 *
 * Regenerate via:
 *     php scripts/check-nextcloud-db-standards.php sync-uninstall --app=vaultcheck
 */
namespace OCA\VaultCheck\Repair;

final class SchemaTableCatalog
{
	/** @var list<string> */
	public const EXPECTED_TABLES = [
		'vc_agent',
		'vc_agent_item',
		'vc_audit',
		'vc_claim',
		'vc_coll_group',
		'vc_coll_member',
		'vc_collection',
		'vc_comp_token',
		'vc_dms',
		'vc_handover',
		'vc_item',
		'vc_item_rev',
		'vc_license_state',
		'vc_mobile_seat',
		'vc_sync_counter',
		'vc_unlock',
		'vc_vault',
	];

	/** @var list<string> tables dropped intentionally by later migrations */
	public const DROPPED_LEGACY_TABLES = [

	];
}
