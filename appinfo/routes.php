<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Alexander Mäule <info@software-by-design.de>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

return [
	'routes' => [
		['name' => 'page#index', 'url' => '/', 'verb' => 'GET'],
		['name' => 'page#license', 'url' => '/license', 'verb' => 'GET'],
		['name' => 'page#supportUs', 'url' => '/support-us', 'verb' => 'GET'],

		// ── Vault lifecycle (VC-01, spec routes) ────────────────────────
		['name' => 'vault#init', 'url' => '/api/v1/vault', 'verb' => 'POST'],
		['name' => 'vault#get', 'url' => '/api/v1/vault', 'verb' => 'GET'],
		['name' => 'vault#rotate', 'url' => '/api/v1/vault', 'verb' => 'PUT'],
		['name' => 'vault#pubkey', 'url' => '/api/v1/users/{uid}/pubkey', 'verb' => 'GET'],
		['name' => 'vault#lockdown', 'url' => '/api/v1/vault/lockdown', 'verb' => 'POST'],
		['name' => 'vault#unlockChallenge', 'url' => '/api/v1/vault/unlock-challenge', 'verb' => 'GET'],
		['name' => 'vault#unlock', 'url' => '/api/v1/vault/unlock', 'verb' => 'POST'],
		['name' => 'dms#aliveChallenge', 'url' => '/api/v1/vault/alive-challenge', 'verb' => 'GET'],
		['name' => 'dms#alive', 'url' => '/api/v1/vault/alive', 'verb' => 'POST'],

		// ── Dead man's switch / trusted handover (VC-19) ──────────────
		['name' => 'dms#state', 'url' => '/api/v1/dms', 'verb' => 'GET'],
		['name' => 'dms#putConfig', 'url' => '/api/v1/dms', 'verb' => 'PUT'],
		['name' => 'dms#veto', 'url' => '/api/v1/dms/veto', 'verb' => 'POST'],
		['name' => 'dms#addTrustee', 'url' => '/api/v1/dms/trustees', 'verb' => 'POST'],
		['name' => 'dms#removeTrustee', 'url' => '/api/v1/dms/trustees/{handoverId}', 'verb' => 'DELETE', 'requirements' => ['handoverId' => '[0-9a-fA-F]{16,64}']],
		['name' => 'dms#incoming', 'url' => '/api/v1/dms/handovers', 'verb' => 'GET'],
		['name' => 'dms#claim', 'url' => '/api/v1/dms/handovers/{handoverId}/claim', 'verb' => 'POST', 'requirements' => ['handoverId' => '[0-9a-fA-F]{16,64}']],
		['name' => 'dms#items', 'url' => '/api/v1/dms/handovers/{handoverId}/items', 'verb' => 'GET', 'requirements' => ['handoverId' => '[0-9a-fA-F]{16,64}']],

		// ── Item store: personal + collection zones (VC-02/VC-08) ───────
		['name' => 'item#index', 'url' => '/api/v1/items', 'verb' => 'GET'],
		['name' => 'item#create', 'url' => '/api/v1/items', 'verb' => 'POST'],
		['name' => 'item#update', 'url' => '/api/v1/items/{id}', 'verb' => 'PUT', 'requirements' => ['id' => '.+']],
		['name' => 'item#delete', 'url' => '/api/v1/items/{id}', 'verb' => 'DELETE', 'requirements' => ['id' => '.+']],
		['name' => 'item#revisions', 'url' => '/api/v1/items/{id}/revisions', 'verb' => 'GET', 'requirements' => ['id' => '.+']],
		['name' => 'item#trust', 'url' => '/api/v1/items/{id}/trust', 'verb' => 'POST', 'requirements' => ['id' => '.+']],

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

		// ── Claim links (VC-12): issuance + public burn-after-reading ──
		['name' => 'claimPage#show', 'url' => '/claim/{claimId}', 'verb' => 'GET', 'requirements' => ['claimId' => '[0-9a-fA-F]{32,128}']],
		['name' => 'claim#create', 'url' => '/api/v1/claims', 'verb' => 'POST'],
		['name' => 'claim#listMine', 'url' => '/api/v1/claims', 'verb' => 'GET'],
		['name' => 'claim#inbox', 'url' => '/api/v1/claims/inbox', 'verb' => 'GET'],
		['name' => 'claim#fetch', 'url' => '/api/v1/claims/{id}', 'verb' => 'GET', 'requirements' => ['id' => '[0-9a-fA-F]{32,128}']],
		['name' => 'claim#revoke', 'url' => '/api/v1/claims/{id}', 'verb' => 'DELETE', 'requirements' => ['id' => '[0-9a-zA-Z]{1,128}']],
		['name' => 'claim#info', 'url' => '/api/v1/claims/{id}/info', 'verb' => 'GET', 'requirements' => ['id' => '[0-9a-fA-F]{32,128}']],
		['name' => 'claim#submit', 'url' => '/api/v1/claims/{id}/submit', 'verb' => 'POST', 'requirements' => ['id' => '[0-9a-fA-F]{32,128}']],
		['name' => 'claim#landed', 'url' => '/api/v1/claims/{id}/landed', 'verb' => 'POST', 'requirements' => ['id' => '\d+']],
		// VC-11: owner grant management (session auth)
		['name' => 'agent#create', 'url' => '/api/v1/agents', 'verb' => 'POST'],
		['name' => 'agent#listMine', 'url' => '/api/v1/agents', 'verb' => 'GET'],
		['name' => 'agent#revoke', 'url' => '/api/v1/agents/{id}', 'verb' => 'DELETE', 'requirements' => ['id' => '[0-9a-zA-Z_-]{8,64}']],
		['name' => 'agent#rescore', 'url' => '/api/v1/agents/{id}', 'verb' => 'PUT', 'requirements' => ['id' => '[0-9a-zA-Z_-]{8,64}']],
		// VC-11: agent bearer surface (Bearer token on /agent/* only)
		['name' => 'agent#pending', 'url' => '/api/v1/agent/grants/pending', 'verb' => 'GET'],
		['name' => 'agent#items', 'url' => '/api/v1/agent/items', 'verb' => 'GET'],
		// VC-11: public agent CLI download — path ends in the filename so
		// `curl -O` writes `vaultcheck-agent` without -J/content-disposition.
		['name' => 'agent#binary', 'url' => '/agent/vaultcheck-agent', 'verb' => 'GET'],

		// ── Encrypted export .vcx + web settings (VC-17) ────────────────
		['name' => 'export#export', 'url' => '/api/v1/export', 'verb' => 'GET'],
		['name' => 'export#backup', 'url' => '/api/v1/export/backup', 'verb' => 'POST'],
		['name' => 'settings#get', 'url' => '/api/v1/settings', 'verb' => 'GET'],
		['name' => 'settings#put', 'url' => '/api/v1/settings', 'verb' => 'PUT'],

		// ── Access door admin API (access door mandate) ─────────────────
		['name' => 'accessSettings#get', 'url' => '/api/v1/access', 'verb' => 'GET'],
		['name' => 'accessSettings#put', 'url' => '/api/v1/access', 'verb' => 'PUT'],

		// ── VC-06: companion bootstrap + license admin ──────────────────
		['name' => 'companion#bootstrap', 'url' => '/api/v1/companion/bootstrap', 'verb' => 'GET'],
		['name' => 'license#show', 'url' => '/api/v1/license', 'verb' => 'GET'],
		['name' => 'license#seatStatus', 'url' => '/api/v1/license/status', 'verb' => 'GET'],
		['name' => 'license#apply', 'url' => '/api/v1/license', 'verb' => 'POST'],
		['name' => 'license#remove', 'url' => '/api/v1/license', 'verb' => 'DELETE'],
		['name' => 'license#seats', 'url' => '/api/v1/license/seats', 'verb' => 'GET'],
		['name' => 'license#assignSeat', 'url' => '/api/v1/license/seats', 'verb' => 'POST'],
		['name' => 'license#removeSeat', 'url' => '/api/v1/license/seats/{uid}', 'verb' => 'DELETE', 'requirements' => ['uid' => '.+']],
		['name' => 'license#removeSeatPost', 'url' => '/api/v1/license/seats/remove', 'verb' => 'POST'],
		['name' => 'license#searchUsers', 'url' => '/api/v1/license/search/users', 'verb' => 'GET'],

		// ── People/group directory for sharing pickers (VC-10) ──────────
		['name' => 'directory#users', 'url' => '/api/v1/directory/users', 'verb' => 'GET'],
		['name' => 'directory#groups', 'url' => '/api/v1/directory/groups', 'verb' => 'GET'],
		['name' => 'directory#groupMembers', 'url' => '/api/v1/directory/groups/{gid}/members', 'verb' => 'GET', 'requirements' => ['gid' => '.+']],
	],
];
