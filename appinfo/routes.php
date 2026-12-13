<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Alexander Mäule <info@software-by-design.de>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

return [
	'routes' => [
		['name' => 'page#index', 'url' => '/', 'verb' => 'GET'],

		// ── Vault lifecycle (VC-01, spec routes) ────────────────────────
		['name' => 'vault#init', 'url' => '/api/v1/vault', 'verb' => 'POST'],
		['name' => 'vault#get', 'url' => '/api/v1/vault', 'verb' => 'GET'],
		['name' => 'vault#rotate', 'url' => '/api/v1/vault', 'verb' => 'PUT'],
		['name' => 'vault#pubkey', 'url' => '/api/v1/users/{uid}/pubkey', 'verb' => 'GET'],
		['name' => 'vault#lockdown', 'url' => '/api/v1/vault/lockdown', 'verb' => 'POST'],
		['name' => 'vault#unlockChallenge', 'url' => '/api/v1/vault/unlock-challenge', 'verb' => 'GET'],
		['name' => 'vault#unlock', 'url' => '/api/v1/vault/unlock', 'verb' => 'POST'],

		// ── Personal item store (VC-02) ─────────────────────────────────
		['name' => 'item#index', 'url' => '/api/v1/items', 'verb' => 'GET'],
		['name' => 'item#create', 'url' => '/api/v1/items', 'verb' => 'POST'],
		['name' => 'item#update', 'url' => '/api/v1/items/{id}', 'verb' => 'PUT', 'requirements' => ['id' => '.+']],
		['name' => 'item#delete', 'url' => '/api/v1/items/{id}', 'verb' => 'DELETE', 'requirements' => ['id' => '.+']],
	],
];
