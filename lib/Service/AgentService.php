<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Alexander Mäule <info@software-by-design.de>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\VaultCheck\Service;

use OCA\VaultCheck\Db\AgentEntity;
use OCA\VaultCheck\Db\AgentItemEntity;
use OCA\VaultCheck\Db\AgentItemMapper;
use OCA\VaultCheck\Db\AgentMapper;
use OCA\VaultCheck\Db\ItemEntity;
use OCA\VaultCheck\Db\ItemMapper;
use OCA\VaultCheck\Exception\VaultException;
use OCA\VaultCheck\Support\UniqueConflict;
use OCP\ICache;
use OCP\IUserManager;

/**
 * Agent access profiles (VC-11). Scoped machine grants: the bearer
 * token travels inside a client-sealed package — the server stores
 * only hashes. Item-scoped grants carry per-item re-encrypted
 * filtered views (`deny` fields physically absent, SEC-11);
 * collection-scoped grants seal the CK and field scope is enforced
 * at the broker boundary (advisory map served here).
 *
 * Issuance is role-gated server-side: personal items owner-only,
 * collection scope/items manager-only. Agent fetch is read-only —
 * agent routes simply have no write verbs. Expired/revoked both
 * answer 410; unknown tokens 401. Pairing bootstrap delivery is a
 * one-shot atomic claim (pending-poll) like VC-12 fetch.
 */
class AgentService
{
	public const TTL_DEFAULT = 3600;
	public const TTL_MIN = 60;
	public const TTL_MAX = 604800; // 7 d — server-rejected beyond
	public const CREATE_LIMIT_PER_HOUR = 30;
	public const FETCH_LIMIT_UID_PER_HOUR = 30;
	public const FETCH_LIMIT_COLLECTION_PER_HOUR = 10;
	public const FETCH_LIMIT_ITEM_PER_HOUR = 5;
	public const MAX_INJECT_TARGETS = 20;
	public const FIELD_ACTIONS = ['expose', 'inject-only', 'deny'];

	public function __construct(
		private readonly AgentMapper $agents,
		private readonly AgentItemMapper $agentItems,
		private readonly ItemMapper $items,
		private readonly CollectionService $collections,
		private readonly AuditService $audit,
		private readonly ?VaultKeyService $vaultKeys = null,
		private readonly ICache $cache,
		private readonly ?LicenseService $license = null,
		private readonly ?IUserManager $userManager = null,
	) {
	}

	private static function now(): \DateTime
	{
		return new \DateTime('now', new \DateTimeZone('UTC'));
	}

	public static function hashToken(string $raw): string
	{
		return hash('sha256', $raw);
	}

	// ── issuance ────────────────────────────────────────────────────────────

	/**
	 * @param array<string,mixed> $params {agent_id?, label, pubkey,
	 *   token_hash, bootstrap_hash?, scope, item_ids?|collection_id?,
	 *   fields, inject_targets?, created_channel?, sealed_package,
	 *   views?, ttl?, idempotency_key?}
	 * @return array{agent_id:string,agent:AgentEntity,replayed:bool,expires_at:string,unresolved_hosts:list<string>}
	 */
	public function createAgent(string $uid, array $params, ?string $ip, string $sessionId = ''): array
	{
		$this->assertMutationAllowed($uid, $sessionId);

		[, $idemRaw] = VaultKeyService::pickParam($params, 'idempotency_key', 'idempotencyKey');
		$idemKey = is_string($idemRaw) && $idemRaw !== '' && strlen($idemRaw) <= 64 ? $idemRaw : null;
		if ($idemKey !== null) {
			$existing = $this->agents->findByIdemKey($uid, $idemKey);
			if ($existing !== null && $existing->getRevokedAt() === null) {
				return [
					'agent_id' => $existing->getAgentId(),
					'agent' => $existing,
					'replayed' => true,
					'expires_at' => $existing->getExpiresAt()->format(DATE_ATOM),
					'unresolved_hosts' => [],
				];
			}
		}

		// Fast-path reject before touching item lookups (preserves the
		// original error precedence: 429 before any uniform-404). The
		// authoritative re-check runs inside the create transaction
		// under the per-user vault row lock (ADV-17a pattern) — a
		// count-then-insert without it races concurrent creates and can
		// over-issue paid agent slots.
		if ($this->agents->countRecentByUid($uid, self::now()->modify('-1 hour')) >= self::CREATE_LIMIT_PER_HOUR) {
			throw new VaultException('rate_limited', 'Too many agent grants created. Try again later.', 429);
		}
		if ($this->license !== null && !$this->license->mayCreateAgentToken($uid)) {
			throw new VaultException('agent_token_limit', 'All free agent slots are in use and the license covers no further agent tokens.', 402);
		}

		$agentId = $this->parseAgentId($params);
		$label = $this->parseLabel($params);
		$pubkey = $this->parsePubkey($params);
		$tokenHash = $this->parseHex64($params, 'token_hash', 'tokenHash', true);
		$bootstrapHash = $this->parseHex64($params, 'bootstrap_hash', 'bootstrapHash', false);
		$ttl = $this->parseTtl($params);
		$sealedPackage = $this->parseSealedPackage($params);
		$channel = $this->parseChannel($params);

		[$scope, $itemIds, $collectionId] = $this->parseScope($params);
		$fields = $this->parseFields($params);
		[$injectTargets, $unresolved] = $this->parseInjectTargets($params);

		if ($scope === 'collection') {
			// Collection scope: manager only (a viewer/editor holds CK
			// and could otherwise mint a silent exfil pipe).
			$this->collections->assertActiveRole($uid, (int)$collectionId, 'manager');
			$this->assertCollectionExists($uid, (int)$collectionId);
		} else {
			foreach ($itemIds as $itemId) {
				$this->resolveIssuableItem($uid, $itemId);
			}
		}

		$views = $scope === 'item' ? $this->parseViews($params, $itemIds) : [];
		foreach ($views as $v) {
			if (!in_array($v['item_id'], $itemIds, true)) {
				throw new VaultException('validation_failed', 'views must cover only granted item_ids', 422);
			}
		}
		if ($scope === 'item' && count($views) !== count($itemIds)) {
			throw new VaultException('validation_failed', 'views must cover every granted item', 422);
		}

		$scopeJson = json_encode([
			'scope' => $scope,
			'item_ids' => $itemIds,
			'collection_id' => $collectionId,
			'fields' => $fields,
			'inject_targets' => $injectTargets,
			'created_channel' => $channel,
		], JSON_UNESCAPED_SLASHES);

		$now = self::now();
		$agent = new AgentEntity();
		$agent->setAgentId($agentId);
		$agent->setUid($uid);
		$agent->setLabel($label);
		$agent->setTokenHash($tokenHash);
		$agent->setPubkey($pubkey);
		$agent->setBootstrapHash($bootstrapHash);
		$agent->setScopeJson($scopeJson);
		$agent->setSealedPackage($sealedPackage);
		$agent->setScopeVersion(1);
		$agent->setIdemKey($idemKey);
		// Indexed identity of the scoped collection (manager listing); the
		// authorization copy still lives in the sealed package + live role.
		$agent->setCollectionId($scope === 'collection' ? (int)$collectionId : null);
		$agent->setExpiresAt((clone $now)->modify('+' . $ttl . ' seconds'));
		$agent->setCreatedAt($now);
		$agent->setUpdatedAt($now);

		try {
			$this->items->transaction(function () use ($uid, $agent, $views, $now): void {
				$this->items->lockUserVault($uid);
				if ($this->agents->countRecentByUid($uid, self::now()->modify('-1 hour')) >= self::CREATE_LIMIT_PER_HOUR) {
					throw new VaultException('rate_limited', 'Too many agent grants created. Try again later.', 429);
				}
				// VM-03: first 3 active tokens are free; beyond that the
				// org needs VCK2 agentTokens capacity for the paid slots.
				if ($this->license !== null && !$this->license->mayCreateAgentToken($uid)) {
					throw new VaultException('agent_token_limit', 'All free agent slots are in use and the license covers no further agent tokens.', 402);
				}
				$this->agents->insert($agent);
				$rows = [];
				foreach ($views as $v) {
					$row = new AgentItemEntity();
					$row->setAgentRowId((int)$agent->getId());
					$row->setItemId($v['item_id']);
					$row->setSealedCek($v['sealed_cek']);
					$row->setViewCiphertext($v['view_ciphertext']);
					$row->setItemVersion($v['item_version']);
					$row->setCreatedAt($now);
					$rows[] = $row;
				}
				$this->agentItems->replaceForAgent((int)$agent->getId(), $rows);
			});
		} catch (\Throwable $e) {
			// BL-4: lost a concurrent-create race on the (uid, idem_key)
			// unique index — answer with the winner's row as a replay
			// instead of surfacing a raw 500. Non-unique database failures
			// must never take this replay branch.
			if (UniqueConflict::isUniqueConstraintViolation($e) && $idemKey !== null) {
				$winner = $this->agents->findByIdemKey($uid, $idemKey);
				if ($winner !== null && $winner->getRevokedAt() === null) {
					return [
						'agent_id' => $winner->getAgentId(),
						'agent' => $winner,
						'replayed' => true,
						'expires_at' => $winner->getExpiresAt()->format(DATE_ATOM),
						'unresolved_hosts' => [],
					];
				}
			}
			if (UniqueConflict::isUniqueConstraintViolation($e)) {
				throw new VaultException('agent_conflict', 'Agent grant conflict — use a fresh agent id/token or retry', 409, $e);
			}
			throw $e;
		}

		$this->audit->record($uid, 'agent_grant', $agent->getAgentId(), $ip);
		return [
			'agent_id' => $agent->getAgentId(),
			'agent' => $agent,
			'replayed' => false,
			'expires_at' => $agent->getExpiresAt()->format(DATE_ATOM),
			'unresolved_hosts' => $unresolved,
		];
	}

	/**
	 * Re-scope: replace item views + advisory map, bump scope_version.
	 * Superseded agent_item rows are deleted wholesale — a stale
	 * package fails the agent's embedded-scope check, not silently
	 * re-exposes a narrowed field.
	 *
	 * @param array<string,mixed> $params {item_ids?, collection_id?, fields?, inject_targets?, views?, sealed_package?}
	 * @return array<string,mixed>
	 */
	public function rescoreScope(string $uid, string $agentId, array $params, ?string $ip): array
	{
		$agent = $this->ownedAgent($uid, $agentId);
		if ($agent->getRevokedAt() !== null) {
			throw new VaultException('not_found', 'Agent grant not found', 404);
		}

		$scope = $this->scopeOf($agent);
		[$itemIds, $collectionId] = $this->parseRescoreTargets($params, $scope);
		$fields = $this->parseFields($params, true);
		[$injectTargets, $unresolved] = $this->parseInjectTargets($params, true);

		if ($scope === 'collection') {
			$this->collections->assertActiveRole($uid, (int)$collectionId, 'manager');
		} else {
			foreach ($itemIds as $itemId) {
				$this->resolveIssuableItem($uid, $itemId);
			}
		}
		$views = $scope === 'item' ? $this->parseViews($params, $itemIds) : [];
		if ($scope === 'item' && count($views) !== count($itemIds)) {
			throw new VaultException('validation_failed', 'views must cover every granted item', 422);
		}

		$cur = json_decode($agent->getScopeJson(), true) ?: [];
		$scopeJson = json_encode([
			'scope' => $scope,
			'item_ids' => $itemIds,
			'collection_id' => $collectionId,
			'fields' => $fields ?? ($cur['fields'] ?? []),
			'inject_targets' => $injectTargets ?? ($cur['inject_targets'] ?? []),
			'created_channel' => $cur['created_channel'] ?? 'web',
		], JSON_UNESCAPED_SLASHES);

		[, $pkgRaw] = VaultKeyService::pickParam($params, 'sealed_package', 'sealedPackage');
		$now = self::now();
		$newVersion = (int)$agent->getScopeVersion() + 1;

		$this->items->transaction(function () use ($agent, $newVersion, $scopeJson, $pkgRaw, $views, $now): void {
			$scope = json_decode($scopeJson, true) ?: [];
			$collectionId = ($scope['scope'] ?? '') === 'collection' ? (int)($scope['collection_id'] ?? 0) : null;
			if (!$this->agents->rescoreScope((int)$agent->getId(), $newVersion, $scopeJson, $collectionId, $now)) {
				throw new VaultException('not_found', 'Agent grant not found', 404);
			}
			if (is_string($pkgRaw) && $pkgRaw !== '') {
				VaultKeyService::assertValidSealEnvelope($pkgRaw, 'sealed_package', null);
				$agent->setSealedPackage($pkgRaw);
				$this->updateAgentRow($agent);
			}
			$rows = [];
			foreach ($views as $v) {
				$row = new AgentItemEntity();
				$row->setAgentRowId((int)$agent->getId());
				$row->setItemId($v['item_id']);
				$row->setSealedCek($v['sealed_cek']);
				$row->setViewCiphertext($v['view_ciphertext']);
				$row->setItemVersion($v['item_version']);
				$row->setCreatedAt($now);
				$rows[] = $row;
			}
			$this->agentItems->replaceForAgent((int)$agent->getId(), $rows);
		});

		$this->audit->record($uid, 'agent_rescope', $agent->getAgentId(), $ip);
		return [
			'agent_id' => $agent->getAgentId(),
			'scope_version' => $newVersion,
			'unresolved_hosts' => $unresolved ?? [],
		];
	}

	// ── owner surfaces ──────────────────────────────────────────────────────

	/** @return list<array<string,mixed>> */
	public function listAgents(string $uid): array
	{
		$out = [];
		$seen = [];
		foreach ($this->agents->findForUser($uid) as $r) {
			$seen[$r->getAgentId()] = true;
			$row = $this->serializeAgent($r);
			$row['mine'] = $r->getUid() === $uid;
			$out[] = $row;
		}
		// Manager visibility: collection-scoped grants covering collections
		// the caller actively manages, so a grant left behind by a removed or
		// hostile issuer is revocable without an API call. AuthZ is still
		// revalidated per fetch and per revoke; this list is never a gate.
		$managed = $this->collections->managedCollectionIds($uid);
		if ($managed !== []) {
			foreach ($this->agents->findForCollections($managed) as $r) {
				if (isset($seen[$r->getAgentId()])) {
					continue;
				}
				$seen[$r->getAgentId()] = true;
				$row = $this->serializeAgent($r);
				$row['mine'] = $r->getUid() === $uid;
				$out[] = $row;
			}
		}
		return $out;
	}

	/** Owner revoke: 404 unless owned; revoked reads back dead like expired. */
	public function revoke(string $uid, string $agentId, ?string $ip): array
	{
		$agent = $this->revocableAgent($uid, $agentId);
		if ($agent->getRevokedAt() === null) {
			$agent->setRevokedAt(self::now());
			$agent->setUpdatedAt(self::now());
			$this->updateAgentRow($agent);
			$this->audit->record($uid, 'agent_revoke', $agent->getAgentId(), $ip);
		}
		return $this->serializeAgent($agent);
	}

	/**
	 * Revocation authority: the issuer, or any active manager of the
	 * collection a collection-scoped grant covers. Everyone else gets the
	 * same 404 as an unknown id (no existence oracle).
	 */
	private function revocableAgent(string $uid, string $agentId): AgentEntity
	{
		$agent = $this->agents->findByAgentId($agentId);
		if ($agent === null) {
			throw new VaultException('not_found', 'Agent grant not found', 404);
		}
		if ($agent->getUid() === $uid) {
			return $agent;
		}
		$collId = $this->collectionIdOf($agent);
		if ($collId > 0) {
			try {
				$this->collections->assertActiveRole($uid, $collId, 'manager');
				return $agent;
			} catch (VaultException) {
				// Not a manager (or not a member, or gone) → uniform 404.
			}
		}
		throw new VaultException('not_found', 'Agent grant not found', 404);
	}

	/** Persist mutable agent fields; immutable unique-key collisions are a stable 409. */
	private function updateAgentRow(AgentEntity $agent): AgentEntity
	{
		try {
			return $this->agents->update($agent);
		} catch (\Throwable $e) {
			if (UniqueConflict::isUniqueConstraintViolation($e)) {
				throw new VaultException('agent_conflict', 'Agent grant conflict — refresh and retry', 409, $e);
			}
			throw $e;
		}
	}

	/** Erasure leg: the user's grants and packages die with the user. */
	public function eraseUser(string $uid): void
	{
		foreach ($this->agents->findForUser($uid, 10000) as $a) {
			$this->agentItems->deleteForAgent((int)$a->getId());
		}
		$this->agents->deleteByUid($uid);
	}

	/** Retention sweep: purge grants expired >30 d ago + orphan views. */
	public function purgeExpired(): int
	{
		$deleted = $this->agents->deleteExpiredBefore(self::now()->modify('-30 days'));
		$this->agentItems->deleteOrphans();
		return $deleted;
	}

	// ── agent surface (bearer auth) ─────────────────────────────────────────

	/**
	 * Pairing poll (one-shot bootstrap): the bootstrap secret resolves
	 * unclaimed grants; each package is delivered atomically once —
	 * concurrent/second polls see nothing.
	 *
	 * @return array{grants:list<array<string,mixed>>}
	 */
	public function pendingGrants(string $bootstrapSecret, ?string $ip): array
	{
		if ($bootstrapSecret === '' || strlen($bootstrapSecret) > 128) {
			return ['grants' => []];
		}
		$out = [];
		foreach ($this->agents->findPendingByBootstrap(self::hashToken($bootstrapSecret)) as $agent) {
			// Same live-authority rule as fetch: never hand a collection key
			// package to an agent whose issuer has already lost the collection
			// (MOMOS 2026-12-21). Skipped silently; the package stays claimed=false.
			$scope = json_decode($agent->getScopeJson(), true) ?: [];
			if (($scope['scope'] ?? 'item') === 'collection') {
				try {
					$this->assertCollectionGrantLive($agent, $this->collectionIdOf($agent));
				} catch (VaultException) {
					continue;
				}
			}
			if (!$this->agents->tryClaimPackage((int)$agent->getId(), self::now())) {
				continue;
			}
			$this->audit->record($agent->getUid(), 'agent_claim', $agent->getAgentId(), $ip);
			$out[] = [
				'agent_id' => $agent->getAgentId(),
				'sealed_package' => $agent->getSealedPackage(),
				'scope_version' => (int)$agent->getScopeVersion(),
				'scope' => $this->scopeOf($agent),
				'items' => $this->serializeAgentItems($agent),
			];
		}
		return ['grants' => $out];
	}

	/**
	 * Scoped fetch (read-only agent surface). Token → grant; dead
	 * grants answer a uniform 410 shape (expired/revoked named per
	 * spec); unknown/malformed tokens 401. SEC-A04 counters enforce
	 * per-uid/per-collection/per-item hourly ceilings.
	 *
	 * @return array<string,mixed>
	 */
	public function fetchAgentItems(string $rawToken, ?string $ip): array
	{
		$agent = $this->resolveToken($rawToken);
		$scope = json_decode($agent->getScopeJson(), true) ?: [];
		if (($scope['scope'] ?? 'item') === 'collection') {
			$this->assertCollectionGrantLive($agent, $this->collectionIdOf($agent));
		}
		$this->assertFetchQuota($agent);

		$this->agents->touchLastUsed((int)$agent->getId(), self::now());
		$this->audit->record($agent->getUid(), 'agent_fetch', $agent->getAgentId(), $ip);

		$out = [
			'agent_id' => $agent->getAgentId(),
			'scope' => $scope['scope'] ?? 'item',
			'scope_version' => (int)$agent->getScopeVersion(),
			'fields' => $scope['fields'] ?? [],
			'inject_targets' => $scope['inject_targets'] ?? [],
			'expires_at' => $agent->getExpiresAt()->format(DATE_ATOM),
		];
		if (($scope['scope'] ?? 'item') === 'collection') {
			$collId = $this->collectionIdOf($agent);
			$out['collection_id'] = $collId;
			$out['items'] = array_map(
				fn (ItemEntity $i): array => [
					'item_id' => $i->getItemId(),
					'item_version' => (int)$i->getVersion(),
					'ciphertext' => $i->getCiphertext(),
					// wrapped_cek is ciphertext-only material — the agent
					// unwraps it under the package's collection_key. Without
					// it a collection grant can never decrypt (VC-13).
					'wrapped_cek' => $i->getWrappedCek(),
				],
				array_values(array_filter(
					$this->items->findByCollection($collId),
					fn (ItemEntity $i): bool => (int)$i->getTombstone() !== 1,
				)),
			);
		} else {
			$out['items'] = $this->serializeAgentItems($agent);
		}
		return $out;
	}

	/** @return list<array<string,mixed>> */
	private function serializeAgentItems(AgentEntity $agent): array
	{
		return array_map(
			fn (AgentItemEntity $r): array => [
				'item_id' => $r->getItemId(),
				'sealed_cek' => $r->getSealedCek(),
				'view_ciphertext' => $r->getViewCiphertext(),
				'item_version' => (int)$r->getItemVersion(),
			],
			$this->agentItems->findForAgent((int)$agent->getId()),
		);
	}

	private function resolveToken(string $rawToken): AgentEntity
	{
		if ($rawToken === '' || strlen($rawToken) > 128) {
			throw new VaultException('grant_invalid', 'Invalid agent credential', 401);
		}
		$agent = $this->agents->findByTokenHash(self::hashToken($rawToken));
		if ($agent === null || $agent->getClaimedAt() === null) {
			// Unknown token, or a grant whose package was never claimed
			// (the token can't have left the package — treat as unknown).
			throw new VaultException('grant_invalid', 'Invalid agent credential', 401);
		}
		if ($agent->getRevokedAt() !== null) {
			throw new VaultException('grant_revoked', 'This grant was revoked', 410);
		}
		if ($agent->getExpiresAt() <= self::now()) {
			throw new VaultException('grant_expired', 'This grant has expired', 410);
		}
		return $agent;
	}

	/**
	 * Collection identity of a grant. The indexed column is canonical;
	 * the advisory scope JSON is the fallback for rows written before the
	 * 1007 migration. Both are display/identity copies — the enforced scope
	 * lives in the sealed package and the live role check below.
	 */
	private function collectionIdOf(AgentEntity $agent): int
	{
		$id = (int)($agent->getCollectionId() ?? 0);
		if ($id > 0) {
			return $id;
		}
		$scope = json_decode($agent->getScopeJson(), true) ?: [];
		return ($scope['scope'] ?? '') === 'collection' ? (int)($scope['collection_id'] ?? 0) : 0;
	}

	/**
	 * A collection grant is only as live as the issuer's authority over
	 * that collection: removal, demotion or a tombstoned collection kills
	 * it at the next fetch (Q1, MOMOS 2026-12-21). Answered with the same
	 * uniform dead-grant shape as an explicit revoke so the bearer cannot
	 * distinguish "collection gone" from "issuer demoted".
	 */
	private function assertCollectionGrantLive(AgentEntity $agent, int $collectionId): void
	{
		if ($collectionId < 1) {
			throw new VaultException('grant_revoked', 'This grant was revoked', 410);
		}
		try {
			$this->collections->assertActiveRole($agent->getUid(), $collectionId, 'manager');
		} catch (VaultException) {
			throw new VaultException('grant_revoked', 'This grant was revoked', 410);
		}
	}

	/** SEC-A04: per-uid 30/h, per-collection 10/h, per-item 5/h (cache counters). */
	private function assertFetchQuota(AgentEntity $agent): void
	{
		$this->bumpQuota('vc_ag_uid_' . $agent->getUid(), self::FETCH_LIMIT_UID_PER_HOUR);
		$scope = json_decode($agent->getScopeJson(), true) ?: [];
		if (($scope['scope'] ?? '') === 'collection') {
			$this->bumpQuota('vc_ag_coll_' . (int)($scope['collection_id'] ?? 0), self::FETCH_LIMIT_COLLECTION_PER_HOUR);
		}
		foreach ($scope['item_ids'] ?? [] as $itemId) {
			$this->bumpQuota('vc_ag_item_' . (string)$itemId, self::FETCH_LIMIT_ITEM_PER_HOUR);
		}
	}

	private function bumpQuota(string $key, int $limit): void
	{
		$count = (int)$this->cache->get($key);
		if ($count >= $limit) {
			throw new VaultException('rate_limited', 'Agent fetch quota exceeded', 429);
		}
		$this->cache->set($key, $count + 1, 3600);
	}

	// ── serialization + helpers ─────────────────────────────────────────────

	/** @return array<string,mixed> */
	public function serializeAgent(AgentEntity $r): array
	{
		$fmt = static fn (?\DateTime $dt): ?string => $dt?->format(DATE_ATOM);
		$scope = json_decode($r->getScopeJson(), true) ?: [];
		return [
			'agent_id' => $r->getAgentId(),
			'label' => $r->getLabel(),
			'status' => $this->statusOf($r),
			'scope' => $scope['scope'] ?? null,
			'item_ids' => $scope['item_ids'] ?? [],
			'collection_id' => $r->getCollectionId(),
			'fields' => $scope['fields'] ?? [],
			'inject_targets' => $scope['inject_targets'] ?? [],
			'scope_version' => (int)$r->getScopeVersion(),
			'owner_uid' => $r->getUid(),
			'owner_display_name' => $this->userManager?->get($r->getUid())?->getDisplayName() ?? $r->getUid(),
			'claimed_at' => $fmt($r->getClaimedAt()),
			'expires_at' => $fmt($r->getExpiresAt()),
			'revoked_at' => $fmt($r->getRevokedAt()),
			'last_used_at' => $fmt($r->getLastUsedAt()),
			'created_at' => $fmt($r->getCreatedAt()),
		];
	}

	private function statusOf(AgentEntity $r): string
	{
		if ($r->getRevokedAt() !== null) {
			return 'revoked';
		}
		if ($r->getExpiresAt() <= self::now()) {
			return 'expired';
		}
		return $r->getClaimedAt() === null ? 'pending' : 'active';
	}

	private function ownedAgent(string $uid, string $agentId): AgentEntity
	{
		$agent = $this->agents->findByAgentId($agentId);
		if ($agent === null || $agent->getUid() !== $uid) {
			throw new VaultException('not_found', 'Agent grant not found', 404);
		}
		return $agent;
	}

	private function scopeOf(AgentEntity $r): string
	{
		$scope = json_decode($r->getScopeJson(), true);
		return is_array($scope) ? (string)($scope['scope'] ?? 'item') : 'item';
	}

	/**
	 * Issuance gate (same rule as VC-12): personal items owner-only;
	 * collection items manager-only; non-members uniform 404.
	 */
	private function resolveIssuableItem(string $uid, string $itemId): ItemEntity
	{
		$personal = $this->items->findByUidAndItemId($uid, $itemId);
		if ($personal !== null) {
			if ((int)$personal->getTombstone() === 1) {
				throw new VaultException('not_found', 'Item not found', 404);
			}
			return $personal;
		}
		foreach ($this->collections->activeCollectionIds($uid) as $collId) {
			$item = $this->items->findByCollectionAndItemId($collId, $itemId);
			if ($item !== null) {
				$this->collections->assertActiveRole($uid, $collId, 'manager');
				if ((int)$item->getTombstone() === 1) {
					throw new VaultException('not_found', 'Item not found', 404);
				}
				return $item;
			}
		}
		throw new VaultException('not_found', 'Item not found', 404);
	}

	private function assertCollectionExists(string $uid, int $collectionId): void
	{
		// assertActiveRole already 404s non-members/unknown; nothing extra.
	}

	private function assertMutationAllowed(string $uid, string $sessionId): void
	{
		if ($this->vaultKeys === null) {
			return;
		}
		$vault = $this->vaultKeys->getVault($uid);
		if ($vault !== null && $vault->getLockdownAt() !== null
			&& !$this->vaultKeys->isKeyVerified($uid, $sessionId)) {
			throw new VaultException('lockdown_active', 'Vault is frozen — verify your key to continue', 403);
		}
	}

	// ── parsing ─────────────────────────────────────────────────────────────

	/** @param array<string,mixed> $params */
	private function parseAgentId(array $params): string
	{
		[, $raw] = VaultKeyService::pickParam($params, 'agent_id', 'agentId');
		if ($raw === null || $raw === '') {
			return bin2hex(random_bytes(16));
		}
		if (!is_string($raw) || preg_match('/^[0-9a-zA-Z_-]{8,64}$/', $raw) !== 1) {
			throw new VaultException('validation_failed', 'Invalid agent_id', 422);
		}
		return $raw;
	}

	/** @param array<string,mixed> $params */
	private function parseLabel(array $params): string
	{
		[, $raw] = VaultKeyService::pickParam($params, 'label');
		if (!is_string($raw) || trim($raw) === '' || strlen($raw) > 190) {
			throw new VaultException('validation_failed', 'Invalid label', 422);
		}
		return trim($raw);
	}

	/** @param array<string,mixed> $params */
	private function parsePubkey(array $params): string
	{
		[, $raw] = VaultKeyService::pickParam($params, 'pubkey');
		if (!is_string($raw)) {
			throw new VaultException('validation_failed', 'Invalid pubkey', 422);
		}
		$bin = VaultKeyService::decodeB64($raw);
		if ($bin === null || strlen($bin) !== 32) {
			throw new VaultException('validation_failed', 'Invalid pubkey', 422);
		}
		return $raw;
	}

	/** @param array<string,mixed> $params */
	private function parseHex64(array $params, string $field, string $alias, bool $required): ?string
	{
		[, $raw] = VaultKeyService::pickParam($params, $field, $alias);
		if ($raw === null || $raw === '') {
			if ($required) {
				throw new VaultException('validation_failed', 'Missing or invalid field: ' . $field, 422);
			}
			return null;
		}
		if (!is_string($raw) || preg_match('/^[0-9a-f]{64}$/i', $raw) !== 1) {
			throw new VaultException('validation_failed', 'Invalid ' . $field, 422);
		}
		return strtolower($raw);
	}

	/** @param array<string,mixed> $params */
	private function parseTtl(array $params): int
	{
		[, $raw] = VaultKeyService::pickParam($params, 'ttl', 'ttl_seconds', 'ttlSeconds');
		if ($raw === null || $raw === '') {
			return self::TTL_DEFAULT;
		}
		if (!is_int($raw) || $raw < self::TTL_MIN) {
			throw new VaultException('validation_failed', 'Invalid ttl', 422);
		}
		if ($raw > self::TTL_MAX) {
			throw new VaultException('ttl_exceeds_max', 'Grant TTL may not exceed 7 days', 422);
		}
		return $raw;
	}

	/** @param array<string,mixed> $params */
	private function parseSealedPackage(array $params): string
	{
		[, $raw] = VaultKeyService::pickParam($params, 'sealed_package', 'sealedPackage');
		if (!is_string($raw) || $raw === '') {
			throw new VaultException('validation_failed', 'Missing or invalid field: sealed_package', 422);
		}
		VaultKeyService::assertValidSealEnvelope($raw, 'sealed_package', null);
		return $raw;
	}

	/** @param array<string,mixed> $params */
	private function parseChannel(array $params): string
	{
		[, $raw] = VaultKeyService::pickParam($params, 'created_channel', 'createdChannel');
		$v = is_string($raw) && $raw !== '' ? $raw : 'web';
		return in_array($v, ['web', 'pairing', 'cli'], true) ? $v : 'web';
	}

	/**
	 * @param array<string,mixed> $params
	 * @return array{0:string,1:list<string>,2:?int} [scope, item_ids, collection_id]
	 */
	private function parseScope(array $params): array
	{
		[, $raw] = VaultKeyService::pickParam($params, 'scope');
		$scope = is_string($raw) ? $raw : '';
		if ($scope === 'collection') {
			[, $collRaw] = VaultKeyService::pickParam($params, 'collection_id', 'collectionId');
			if (!is_int($collRaw) && !(is_string($collRaw) && ctype_digit($collRaw))) {
				throw new VaultException('validation_failed', 'Invalid collection_id', 422);
			}
			return ['collection', [], (int)$collRaw];
		}
		if ($scope === 'item') {
			[, $idsRaw] = VaultKeyService::pickParam($params, 'item_ids', 'itemIds');
			if (!is_array($idsRaw) || $idsRaw === [] || count($idsRaw) > 200) {
				throw new VaultException('validation_failed', 'Invalid item_ids', 422);
			}
			$ids = [];
			foreach ($idsRaw as $id) {
				if (!is_string($id) || $id === '' || strlen($id) > 64) {
					throw new VaultException('validation_failed', 'Invalid item_ids', 422);
				}
				$ids[] = $id;
			}
			return ['item', array_values(array_unique($ids)), null];
		}
		throw new VaultException('validation_failed', 'Invalid scope', 422);
	}

	/**
	 * @param array<string,mixed> $params
	 * @return array{0:list<string>,1:?int}
	 */
	private function parseRescoreTargets(array $params, string $scope): array
	{
		if ($scope === 'collection') {
			[, $collRaw] = VaultKeyService::pickParam($params, 'collection_id', 'collectionId');
			$cur = is_int($collRaw) || (is_string($collRaw) && ctype_digit($collRaw)) ? (int)$collRaw : null;
			if ($cur === null) {
				throw new VaultException('validation_failed', 'Invalid collection_id', 422);
			}
			return [[], $cur];
		}
		[, $idsRaw] = VaultKeyService::pickParam($params, 'item_ids', 'itemIds');
		if (!is_array($idsRaw) || $idsRaw === []) {
			throw new VaultException('validation_failed', 'Invalid item_ids', 422);
		}
		$ids = [];
		foreach ($idsRaw as $id) {
			if (is_string($id) && $id !== '' && strlen($id) <= 64) {
				$ids[] = $id;
			}
		}
		return [array_values(array_unique($ids)), null];
	}

	/**
	 * fields map: {item_id|'*': {field: expose|inject-only|deny}}.
	 * @param array<string,mixed> $params
	 * @return array<string,array<string,string>>|null
	 */
	private function parseFields(array $params, bool $optional = false): ?array
	{
		[, $raw] = VaultKeyService::pickParam($params, 'fields');
		if ($raw === null) {
			if ($optional) {
				return null;
			}
			throw new VaultException('validation_failed', 'Missing or invalid field: fields', 422);
		}
		if (!is_array($raw)) {
			throw new VaultException('validation_failed', 'Invalid fields', 422);
		}
		$out = [];
		foreach ($raw as $key => $map) {
			if (!is_string($key) || $key === '' || strlen($key) > 64 || !is_array($map)) {
				throw new VaultException('validation_failed', 'Invalid fields', 422);
			}
			foreach ($map as $field => $action) {
				if (!is_string($field) || preg_match('/^[a-z0-9_]{1,32}$/', $field) !== 1
					|| !is_string($action) || !in_array($action, self::FIELD_ACTIONS, true)) {
					throw new VaultException('validation_failed', 'Invalid fields', 422);
				}
			}
			$out[$key] = $map;
		}
		return $out;
	}

	/**
	 * SEC-B08: inject_targets shape-validated (hostname + optional port,
	 * header_param token) with a DNS-resolution WARNING — unknown hosts
	 * are reported to the caller, not refused.
	 *
	 * @param array<string,mixed> $params
	 * @return array{0:?list<array{host:string,header_param:string}>,1:list<string>}
	 */
	private function parseInjectTargets(array $params, bool $optional = false): array
	{
		[, $raw] = VaultKeyService::pickParam($params, 'inject_targets', 'injectTargets');
		if ($raw === null) {
			if ($optional) {
				return [null, []];
			}
			return [[], []];
		}
		if (!is_array($raw) || count($raw) > self::MAX_INJECT_TARGETS) {
			throw new VaultException('validation_failed', 'Invalid inject_targets', 422);
		}
		$out = [];
		$unresolved = [];
		foreach ($raw as $t) {
			if (!is_array($t)) {
				throw new VaultException('validation_failed', 'Invalid inject_targets', 422);
			}
			$host = $t['host'] ?? null;
			$param = $t['header_param'] ?? null;
			if (!is_string($host) || !is_string($param)
				|| preg_match('/^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?(:[0-9]{1,5})?$/i', $host) !== 1
				|| preg_match('/^[a-z0-9_-]{1,64}$/i', $param) !== 1) {
				throw new VaultException('validation_failed', 'Invalid inject_targets', 422);
			}
			// `:99999` passed the shape regex — range-check the port so a
			// dead target is rejected at issue time, not at bind time.
			if (preg_match('/:([0-9]{1,5})$/', $host, $m) === 1
				&& ((int)$m[1] < 1 || (int)$m[1] > 65535)) {
				throw new VaultException('validation_failed', 'Invalid inject_targets', 422);
			}
			$bare = preg_replace('/:[0-9]{1,5}$/', '', $host);
			if (!checkdnsrr($bare, 'A') && !checkdnsrr($bare, 'AAAA')) {
				$unresolved[] = $host;
			}
			$out[] = ['host' => strtolower($host), 'header_param' => $param];
		}
		return [$out, $unresolved];
	}

	/**
	 * @param array<string,mixed> $params
	 * @param list<string> $itemIds
	 * @return list<array{item_id:string,sealed_cek:string,view_ciphertext:string,item_version:int}>
	 */
	private function parseViews(array $params, array $itemIds): array
	{
		[, $raw] = VaultKeyService::pickParam($params, 'views');
		if (!is_array($raw)) {
			throw new VaultException('validation_failed', 'Missing or invalid field: views', 422);
		}
		$out = [];
		$seen = [];
		foreach ($raw as $v) {
			if (!is_array($v)) {
				throw new VaultException('validation_failed', 'Invalid views', 422);
			}
			$itemId = $v['item_id'] ?? null;
			$sealedCek = $v['sealed_cek'] ?? null;
			$view = $v['view_ciphertext'] ?? null;
			$version = $v['item_version'] ?? null;
			if (!is_string($itemId) || !is_string($sealedCek) || !is_string($view)
				|| isset($seen[$itemId])) {
				throw new VaultException('validation_failed', 'Invalid views', 422);
			}
			VaultKeyService::assertValidSealEnvelope($sealedCek, 'views.sealed_cek', null);
			VaultKeyService::assertValidEnvelope($view, 'views.view_ciphertext');
			$out[] = [
				'item_id' => $itemId,
				'sealed_cek' => $sealedCek,
				'view_ciphertext' => $view,
				'item_version' => is_int($version) && $version > 0 ? $version : 1,
			];
			$seen[$itemId] = true;
		}
		return $out;
	}
}
