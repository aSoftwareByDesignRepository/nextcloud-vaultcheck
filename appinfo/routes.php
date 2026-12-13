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

		// ── Item store: personal + collection zones (VC-02/VC-08) ───────
		['name' => 'item#index', 'url' => '/api/v1/items', 'verb' => 'GET'],
		['name' => 'item#create', 'url' => '/api/v1/items', 'verb' => 'POST'],
		['name' => 'item#update', 'url' => '/api/v1/items/{id}', 'verb' => 'PUT', 'requirements' => ['id' => '.+']],
		['name' => 'item#delete', 'url' => '/api/v1/items/{id}', 'verb' => 'DELETE', 'requirements' => ['id' => '.+']],
		['name' => 'item#revisions', 'url' => '/api/v1/items/{id}/revisions', 'verb' => 'GET', 'requirements' => ['id' => '.+']],

		// ── Collections + membership + wraps + rotation (VC-08/VC-09) ───
		['name' => 'collection#create', 'url' => '/api/v1/collections', 'verb' => 'POST'],
		['name' => 'collection#index', 'url' => '/api/v1/collections', 'verb' => 'GET'],
		['name' => 'collection#rename', 'url' => '/api/v1/collections/{id}', 'verb' => 'PUT', 'requirements' => ['id' => '\d+']],
		['name' => 'collection#delete', 'url' => '/api/v1/collections/{id}', 'verb' => 'DELETE', 'requirements' => ['id' => '\d+']],
		['name' => 'collection#members', 'url' => '/api/v1/collections/{id}/members', 'verb' => 'GET', 'requirements' => ['id' => '\d+']],
		['name' => 'collection#audit', 'url' => '/api/v1/collections/{id}/audit', 'verb' => 'GET', 'requirements' => ['id' => '\d+']],
		['name' => 'collection#addMember', 'url' => '/api/v1/collections/{id}/members', 'verb' => 'POST', 'requirements' => ['id' => '\d+']],
		['name' => 'collection#updateMember', 'url' => '/api/v1/collections/{id}/members/{uid}', 'verb' => 'PUT', 'requirements' => ['id' => '\d+', 'uid' => '.+']],
		['name' => 'collection#removeMember', 'url' => '/api/v1/collections/{id}/members/{uid}', 'verb' => 'DELETE', 'requirements' => ['id' => '\d+', 'uid' => '.+']],
		['name' => 'collection#submitWrap', 'url' => '/api/v1/collections/{id}/wraps', 'verb' => 'POST', 'requirements' => ['id' => '\d+']],
		['name' => 'collection#ack', 'url' => '/api/v1/collections/{id}/ack', 'verb' => 'POST', 'requirements' => ['id' => '\d+']],
		['name' => 'collection#linkGroup', 'url' => '/api/v1/collections/{id}/groups', 'verb' => 'POST', 'requirements' => ['id' => '\d+']],
		['name' => 'collection#unlinkGroup', 'url' => '/api/v1/collections/{id}/groups/{gid}', 'verb' => 'DELETE', 'requirements' => ['id' => '\d+', 'gid' => '.+']],
		['name' => 'collection#rotate', 'url' => '/api/v1/collections/{id}/rotate', 'verb' => 'POST', 'requirements' => ['id' => '\d+']],

		// ── People/group directory for sharing pickers (VC-10) ──────────
		['name' => 'directory#users', 'url' => '/api/v1/directory/users', 'verb' => 'GET'],
		['name' => 'directory#groups', 'url' => '/api/v1/directory/groups', 'verb' => 'GET'],
		['name' => 'directory#groupMembers', 'url' => '/api/v1/directory/groups/{gid}/members', 'verb' => 'GET', 'requirements' => ['gid' => '.+']],
	],
];
