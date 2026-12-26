<?php

declare(strict_types=1);

namespace OCA\VaultCheck\Tests\Unit\Service;

use OCA\VaultCheck\Db\AgentEntity;
use OCA\VaultCheck\Db\AgentItemEntity;
use OCA\VaultCheck\Db\AgentItemMapper;
use OCA\VaultCheck\Db\AgentMapper;
use OCA\VaultCheck\Db\ItemEntity;
use OCA\VaultCheck\Db\ItemMapper;
use OCA\VaultCheck\Exception\VaultException;
use OCA\VaultCheck\Service\AgentService;
use OCA\VaultCheck\Service\AuditService;
use OCA\VaultCheck\Service\CollectionService;
use OCA\VaultCheck\Service\VaultKeyService;
use OCP\ICache;
use OCP\IUserManager;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;

final class AgentServiceTest extends TestCase
{
	private const UID = 'alice';
	private const AGENT_ID = 'ag0123456789abcdef0123456789abcd';
	private const TOKEN = 'vcag_testtokenvalue';
	private const ITEM = 'it0123456789abcdef0123456789abcd01';

	private AgentMapper&MockObject $agents;
	private AgentItemMapper&MockObject $agentItems;
	private ItemMapper&MockObject $items;
	private CollectionService&MockObject $collections;
	private AuditService&MockObject $audit;
	private VaultKeyService&MockObject $vaultKeys;
	private ICache&MockObject $cache;
	private AgentService $svc;

	/** @var array<int,AgentEntity> */
	private array $rows = [];
	/** @var array<int,list<AgentItemEntity>> */
	private array $viewRows = [];
	private int $nextId = 500;
	private bool $claimOk = true;

	protected function setUp(): void
	{
		$this->agents = $this->createMock(AgentMapper::class);
		$this->agentItems = $this->createMock(AgentItemMapper::class);
		$this->items = $this->createMock(ItemMapper::class);
		$this->collections = $this->createMock(CollectionService::class);
		$this->audit = $this->createMock(AuditService::class);
		$this->vaultKeys = $this->createMock(VaultKeyService::class);
		$this->cache = $this->createMock(ICache::class);

		$this->agents->method('insert')->willReturnCallback(function (AgentEntity $e): AgentEntity {
			$e->setId(++$this->nextId);
			$this->rows[$e->getId()] = $e;
			return $e;
		});
		$this->agents->method('findByAgentId')->willReturnCallback(
			fn (string $id): ?AgentEntity => $this->rowBy('agentId', $id));
		$this->agents->method('findByTokenHash')->willReturnCallback(
			fn (string $h): ?AgentEntity => $this->rowBy('tokenHash', $h));
		$this->agents->method('findByIdemKey')->willReturnCallback(
			fn (string $uid, string $k): ?AgentEntity => $this->rowBy2($uid, $k));
		$this->agents->method('countRecentByUid')->willReturn(0);
		$this->agents->method('findForUser')->willReturnCallback(
			fn (string $uid): array => array_values(array_filter(
				$this->rows, static fn (AgentEntity $r): bool => $r->getUid() === $uid)));
		$this->agents->method('findPendingByBootstrap')->willReturnCallback(
			fn (string $h): array => array_values(array_filter($this->rows,
				static fn (AgentEntity $r): bool => $r->getBootstrapHash() === $h
					&& $r->getClaimedAt() === null && $r->getRevokedAt() === null)));
		$this->agents->method('tryClaimPackage')->willReturnCallback(
			fn (): bool => $this->claimOk);
		$this->agents->method('update')->willReturnCallback(
			static fn (AgentEntity $e): AgentEntity => $e);
		$this->agents->method('rescoreScope')->willReturn(true);
		$this->agentItems->method('replaceForAgent')->willReturnCallback(
			function (int $agentRowId, array $rows): void {
				$this->viewRows[$agentRowId] = $rows;
			});
		$this->agentItems->method('findForAgent')->willReturnCallback(
			fn (int $id): array => $this->viewRows[$id] ?? []);
		$this->items->method('transaction')->willReturnCallback(
			static fn (callable $fn): mixed => $fn());
		$this->vaultKeys->method('getVault')->willReturn(null);
		$this->cache->method('get')->willReturn(0);

		$this->svc = new AgentService(
			$this->agents, $this->agentItems, $this->items,
			$this->collections, $this->audit, $this->vaultKeys, $this->cache,
			null, $this->createMock(IUserManager::class),
		);
	}

	public function testPurgeExpiredCleansOrphanViewRowsAfterGrantPurge(): void
	{
		// Regression for the 2026-12-26 production failure: retention purge died
		// with "Call to undefined method deleteOrphans()" — AgentService::purgeExpired()
		// must always call AgentItemMapper::deleteOrphans() after purging expired grants.
		$this->agents->method('deleteExpiredBefore')->willReturn(3);
		$this->agentItems->expects(self::once())->method('deleteOrphans')->willReturn(5);

		$deleted = $this->svc->purgeExpired();

		$this->assertSame(3, $deleted, 'purgeExpired returns the count of purged grants');
	}

	// ── helpers ──────────────────────────────────────────────────────────

	private function rowBy(string $field, string $v): ?AgentEntity
	{
		foreach ($this->rows as $r) {
			$get = 'get' . ucfirst($field);
			if ($r->$get() === $v) return $r;
		}
		return null;
	}

	private function rowBy2(string $uid, string $key): ?AgentEntity
	{
		foreach ($this->rows as $r) {
			if ($r->getUid() === $uid && $r->getIdemKey() === $key) return $r;
		}
		return null;
	}

	private static function envelope(): string
	{
		return json_encode([
			'v' => 1,
			'alg' => VaultKeyService::ENVELOPE_ALG,
			'n' => base64_encode(random_bytes(24)),
			'c' => base64_encode(random_bytes(48)),
		]);
	}

	private static function seal(): string
	{
		return json_encode([
			'v' => 1,
			'alg' => VaultKeyService::SEAL_ALG,
			'c' => base64_encode(random_bytes(80)),
		]);
	}

	private static function hex64(string $seed): string
	{
		return hash('sha256', $seed);
	}

	private function makeItem(?int $collId = null): ItemEntity
	{
		$i = new ItemEntity();
		$i->setId(9);
		$i->setItemId(self::ITEM);
		$i->setUid(self::UID);
		$i->setCollectionId($collId);
		$i->setVersion(3);
		$i->setCiphertext(self::envelope());
		$i->setWrappedCek(self::envelope());
		$i->setTombstone(0);
		return $i;
	}

	/** Baseline valid create params for an item-scoped grant. */
	private function createParams(array $overrides = []): array
	{
		return array_merge([
			'agent_id' => self::AGENT_ID,
			'label' => 'Laptop assistant',
			'pubkey' => base64_encode(str_repeat('k', 32)),
			'token_hash' => self::hex64(self::TOKEN),
			'bootstrap_hash' => self::hex64('boot-secret'),
			'scope' => 'item',
			'item_ids' => [self::ITEM],
			'fields' => [self::ITEM => ['title' => 'expose', 'password' => 'deny']],
			'inject_targets' => [],
			'sealed_package' => self::seal(),
			'views' => [[
				'item_id' => self::ITEM,
				'sealed_cek' => self::seal(),
				'view_ciphertext' => self::envelope(),
				'item_version' => 3,
			]],
		], $overrides);
	}

	private function storeAgent(array $overrides = []): AgentEntity
	{
		$row = new AgentEntity();
		$row->setId(++$this->nextId);
		$row->setAgentId($overrides['agent_id'] ?? self::AGENT_ID);
		$row->setUid($overrides['uid'] ?? self::UID);
		$row->setLabel('Laptop assistant');
		$row->setTokenHash($overrides['token_hash'] ?? self::hex64(self::TOKEN));
		$row->setPubkey(base64_encode(str_repeat('k', 32)));
		$row->setBootstrapHash($overrides['bootstrap_hash'] ?? null);
		$row->setScopeJson($overrides['scope_json'] ?? json_encode([
			'scope' => 'item', 'item_ids' => [self::ITEM], 'collection_id' => null,
			'fields' => [], 'inject_targets' => [], 'created_channel' => 'pairing',
		]));
		$row->setSealedPackage(self::seal());
		$row->setScopeVersion($overrides['scope_version'] ?? 1);
		$row->setClaimedAt(array_key_exists('claimed_at', $overrides)
			? $overrides['claimed_at']
			: new \DateTime('-5 minutes', new \DateTimeZone('UTC')));
		$row->setExpiresAt(array_key_exists('expires_at', $overrides)
			? $overrides['expires_at']
			: new \DateTime('+1 hour', new \DateTimeZone('UTC')));
		$row->setRevokedAt(array_key_exists('revoked_at', $overrides)
			? $overrides['revoked_at']
			: null);
		$row->setIdemKey($overrides['idem_key'] ?? null);
		$scopeArr = json_decode($row->getScopeJson(), true) ?: [];
		$row->setCollectionId(
			($scopeArr['scope'] ?? '') === 'collection' ? (int)($scopeArr['collection_id'] ?? 0) : null,
		);
		$row->setCreatedAt(new \DateTime('now', new \DateTimeZone('UTC')));
		$row->setUpdatedAt(new \DateTime('now', new \DateTimeZone('UTC')));
		$this->rows[$row->getId()] = $row;
		return $row;
	}

	private function assertVaultError(string $code, int $status, callable $fn): void
	{
		try {
			$fn();
			$this->fail('expected VaultException ' . $code);
		} catch (VaultException $e) {
			$this->assertSame($code, $e->getErrorCode());
			$this->assertSame($status, $e->getStatus());
		}
	}

	// ── creation ─────────────────────────────────────────────────────────

	public function testCreateItemGrantHappyPath(): void
	{
		$this->items->method('findByUidAndItemId')->willReturn($this->makeItem());
		$r = $this->svc->createAgent(self::UID, $this->createParams(), '1.2.3.4');
		$this->assertSame(self::AGENT_ID, $r['agent_id']);
		$this->assertFalse($r['replayed']);
		$this->assertCount(1, $this->viewRows);
	}

	public function testCreateCollectionGrantRequiresManager(): void
	{
		$this->collections->method('assertActiveRole')->willThrowException(
			new VaultException('insufficient_role', 'nope', 403));
		$this->assertVaultError('insufficient_role', 403, function (): void {
			$this->svc->createAgent(self::UID, $this->createParams([
				'scope' => 'collection', 'item_ids' => null, 'collection_id' => 7, 'views' => null,
			]), '1.2.3.4');
		});
	}

	public function testCreateItemGrantViewerRejected(): void
	{
		// Item lives in a collection where user is only a viewer → 403.
		$this->items->method('findByUidAndItemId')->willReturn(null);
		$this->items->method('findByCollectionAndItemId')->willReturn($this->makeItem(5));
		$this->collections->method('activeCollectionIds')->willReturn([5]);
		$this->collections->method('assertActiveRole')->willThrowException(
			new VaultException('insufficient_role', 'nope', 403));
		$this->assertVaultError('insufficient_role', 403, function (): void {
			$this->svc->createAgent(self::UID, $this->createParams(), '1.2.3.4');
		});
	}

	public function testCreateItemGrantNonMemberUniform404(): void
	{
		$this->items->method('findByUidAndItemId')->willReturn(null);
		$this->collections->method('activeCollectionIds')->willReturn([5]);
		$this->items->method('findByCollectionAndItemId')->willReturn(null);
		$this->assertVaultError('not_found', 404, function (): void {
			$this->svc->createAgent(self::UID, $this->createParams(), '1.2.3.4');
		});
	}

	public function testTtlExceedsMax(): void
	{
		$this->items->method('findByUidAndItemId')->willReturn($this->makeItem());
		$this->assertVaultError('ttl_exceeds_max', 422, function (): void {
			$this->svc->createAgent(self::UID, $this->createParams(['ttl' => 604801]), '1.2.3.4');
		});
	}

	public function testTtlMaxAccepted(): void
	{
		$this->items->method('findByUidAndItemId')->willReturn($this->makeItem());
		$r = $this->svc->createAgent(self::UID, $this->createParams(['ttl' => 604800]), '1.2.3.4');
		$this->assertFalse($r['replayed']);
	}

	public function testIdemReplay(): void
	{
		$this->items->method('findByUidAndItemId')->willReturn($this->makeItem());
		$this->storeAgent(['idem_key' => 'k1']);
		$r = $this->svc->createAgent(self::UID, $this->createParams(['idempotency_key' => 'k1']), '1.2.3.4');
		$this->assertTrue($r['replayed']);
		$this->assertCount(0, $this->viewRows);
	}

	public function testCreateRateLimited(): void
	{
		$agents = $this->createMock(AgentMapper::class);
		$agents->method('countRecentByUid')->willReturn(30);
		$agents->method('findByIdemKey')->willReturn(null);
		$svc = new AgentService($agents, $this->agentItems, $this->items,
			$this->collections, $this->audit, $this->vaultKeys, $this->cache);
		$this->assertVaultError('rate_limited', 429, function () use ($svc): void {
			$svc->createAgent(self::UID, $this->createParams(), '1.2.3.4');
		});
	}

	public function testViewsMustCoverEveryItem(): void
	{
		$this->items->method('findByUidAndItemId')->willReturn($this->makeItem());
		$this->assertVaultError('validation_failed', 422, function (): void {
			$this->svc->createAgent(self::UID, $this->createParams([
				'item_ids' => [self::ITEM, 'it_other_item_id_pad_to_len00000000'],
				// second item resolvable as personal too? make same item lookup work
			]), '1.2.3.4');
		});
	}

	public function testBadFieldsActionRejected(): void
	{
		$this->assertVaultError('validation_failed', 422, function (): void {
			$this->svc->createAgent(self::UID, $this->createParams([
				'fields' => [self::ITEM => ['password' => 'send-everything']],
			]), '1.2.3.4');
		});
	}

	public function testInjectTargetShapeRejected(): void
	{
		$this->assertVaultError('validation_failed', 422, function (): void {
			$this->svc->createAgent(self::UID, $this->createParams([
				'inject_targets' => [['host' => 'bad host!', 'header_param' => 'x']],
			]), '1.2.3.4');
		});
	}

	public function testInjectTargetUnresolvedHostWarns(): void
	{
		$this->items->method('findByUidAndItemId')->willReturn($this->makeItem());
		$r = $this->svc->createAgent(self::UID, $this->createParams([
			'inject_targets' => [
				['host' => 'nonexistent.invalid', 'header_param' => 'x-v'],
			],
		]), '1.2.3.4');
		$this->assertSame(['nonexistent.invalid'], $r['unresolved_hosts']);
	}

	// ── pending poll (one-shot bootstrap) ────────────────────────────────

	public function testPendingGrantsDeliversOnce(): void
	{
		$this->storeAgent([
			'bootstrap_hash' => self::hex64('boot-secret'),
			'claimed_at' => null,
		]);
		$out = $this->svc->pendingGrants('boot-secret', '1.2.3.4');
		$this->assertCount(1, $out['grants']);
		$this->assertSame(self::AGENT_ID, $out['grants'][0]['agent_id']);
	}

	public function testPendingGrantsEmptyForUnknown(): void
	{
		$out = $this->svc->pendingGrants('nope', '1.2.3.4');
		$this->assertSame([], $out['grants']);
	}

	public function testPendingGrantsLosingClaimGetsNothing(): void
	{
		$this->claimOk = false;
		$this->storeAgent([
			'bootstrap_hash' => self::hex64('boot-secret'),
			'claimed_at' => null,
		]);
		$out = $this->svc->pendingGrants('boot-secret', '1.2.3.4');
		$this->assertSame([], $out['grants']);
	}

	/**
	 * A package carrying a collection CK must not be delivered after the
	 * issuer lost authority over that collection (same rule as fetch).
	 */
	public function testPendingGrantsSkipsCollectionGrantAfterIssuerLosesManagerRole(): void
	{
		$this->storeAgent([
			'bootstrap_hash' => self::hex64('boot-secret'),
			'claimed_at' => null,
			'scope_json' => json_encode([
				'scope' => 'collection', 'item_ids' => null, 'collection_id' => 7,
				'fields' => [], 'inject_targets' => [], 'created_channel' => 'pairing',
			]),
		]);
		$this->collections->method('assertActiveRole')->willThrowException(
			new VaultException('not_found', 'Collection not found', 404));
		$this->agents->expects($this->never())->method('tryClaimPackage');
		$out = $this->svc->pendingGrants('boot-secret', '1.2.3.4');
		$this->assertSame([], $out['grants']);
	}

	// ── agent fetch ──────────────────────────────────────────────────────

	public function testFetchHappyPathReturnsViews(): void
	{
		$agent = $this->storeAgent();
		$view = new AgentItemEntity();
		$view->setAgentRowId($agent->getId());
		$view->setItemId(self::ITEM);
		$view->setSealedCek(self::seal());
		$view->setViewCiphertext(self::envelope());
		$view->setItemVersion(3);
		$this->viewRows[$agent->getId()] = [$view];

		$out = $this->svc->fetchAgentItems(self::TOKEN, '1.2.3.4');
		$this->assertSame(self::AGENT_ID, $out['agent_id']);
		$this->assertSame(1, $out['scope_version']);
		$this->assertCount(1, $out['items']);
		$this->assertSame(self::ITEM, $out['items'][0]['item_id']);
	}

	public function testFetchCollectionScopeReturnsWrappedCek(): void
	{
		$this->storeAgent(['scope_json' => json_encode([
			'scope' => 'collection', 'item_ids' => null, 'collection_id' => 7,
			'fields' => [], 'inject_targets' => [], 'created_channel' => 'pairing',
		])]);
		$live = $this->makeItem(7);
		$dead = $this->makeItem(7);
		$dead->setItemId('item-tombstoned');
		$dead->setTombstone(1);
		$this->items->method('findByCollection')->with(7)->willReturn([$live, $dead]);

		$out = $this->svc->fetchAgentItems(self::TOKEN, '1.2.3.4');
		$this->assertSame('collection', $out['scope']);
		$this->assertCount(1, $out['items']);
		$this->assertSame(self::ITEM, $out['items'][0]['item_id']);
		// VC-13: without wrapped_cek the collection grant can never decrypt.
		$this->assertSame($live->getWrappedCek(), $out['items'][0]['wrapped_cek']);
		$this->assertSame($live->getCiphertext(), $out['items'][0]['ciphertext']);
	}

	public function testFetchUnknownTokenIs401(): void
	{
		$this->assertVaultError('grant_invalid', 401, function (): void {
			$this->svc->fetchAgentItems('vcag_nope', '1.2.3.4');
		});
	}

	public function testFetchUnclaimedGrantIs401(): void
	{
		// Token lives inside the sealed package; if never claimed it
		// can't be in the wild — indistinguishable from unknown.
		$this->storeAgent(['claimed_at' => null]);
		$this->assertVaultError('grant_invalid', 401, function (): void {
			$this->svc->fetchAgentItems(self::TOKEN, '1.2.3.4');
		});
	}

	public function testFetchRevokedIs410(): void
	{
		$this->storeAgent(['revoked_at' => new \DateTime('-1 minute', new \DateTimeZone('UTC'))]);
		$this->assertVaultError('grant_revoked', 410, function (): void {
			$this->svc->fetchAgentItems(self::TOKEN, '1.2.3.4');
		});
	}

	public function testFetchExpiredIs410(): void
	{
		$this->storeAgent(['expires_at' => new \DateTime('-1 minute', new \DateTimeZone('UTC'))]);
		$this->assertVaultError('grant_expired', 410, function (): void {
			$this->svc->fetchAgentItems(self::TOKEN, '1.2.3.4');
		});
	}

	public function testFetchQuotaExceeded429(): void
	{
		$cache = $this->createMock(ICache::class);
		$cache->method('get')->willReturn(30);
		$this->storeAgent();
		$svc = new AgentService($this->agents, $this->agentItems, $this->items,
			$this->collections, $this->audit, $this->vaultKeys, $cache);
		$this->assertVaultError('rate_limited', 429, function () use ($svc): void {
			$svc->fetchAgentItems(self::TOKEN, '1.2.3.4');
		});
	}

	/**
	 * Q1 / MOMOS 2026-12-21: a collection grant must not outlive the
	 * issuer's manager authority. Removal/demotion kills it at the next
	 * fetch with the uniform dead-grant shape.
	 */
	public function testFetchCollectionGrantStopsAfterIssuerLosesManagerRole(): void
	{
		$this->storeAgent(['scope_json' => json_encode([
			'scope' => 'collection', 'item_ids' => null, 'collection_id' => 7,
			'fields' => [], 'inject_targets' => [], 'created_channel' => 'web',
		])]);
		$this->collections->expects($this->once())->method('assertActiveRole')
			->with(self::UID, 7, 'manager')
			->willThrowException(new VaultException('insufficient_role', 'demoted', 403));
		$this->assertVaultError('grant_revoked', 410, function (): void {
			$this->svc->fetchAgentItems(self::TOKEN, '1.2.3.4');
		});
	}

	public function testFetchItemGrantDoesNotConsultCollectionRole(): void
	{
		$this->storeAgent(); // item scope
		$this->collections->expects($this->never())->method('assertActiveRole');
		$this->svc->fetchAgentItems(self::TOKEN, '1.2.3.4');
	}

	// ── owner surface ────────────────────────────────────────────────────

	public function testListAgents(): void
	{
		$this->storeAgent();
		$out = $this->svc->listAgents(self::UID);
		$this->assertCount(1, $out);
		$this->assertSame('active', $out[0]['status']);
		$this->assertTrue($out[0]['mine']);
	}

	private static function collectionScope(int $id): string
	{
		return json_encode([
			'scope' => 'collection', 'item_ids' => null, 'collection_id' => $id,
			'fields' => [], 'inject_targets' => [], 'created_channel' => 'web',
		]);
	}

	/**
	 * Manager visibility (MOMOS 2026-12-21 follow-up): a collection manager
	 * sees the grants covering their collection so they can revoke a foreign
	 * one without an API call. Grants on collections they do not manage stay
	 * invisible.
	 */
	public function testListAgentsIncludesManagedCollectionGrants(): void
	{
		$this->storeAgent(['uid' => 'bob', 'scope_json' => self::collectionScope(7)]);
		$this->storeAgent(['uid' => 'carol', 'scope_json' => self::collectionScope(8)]);
		$this->collections->method('managedCollectionIds')->with(self::UID)->willReturn([7]);
		$this->agents->method('findForCollections')->willReturnCallback(
			fn (array $ids): array => array_values(array_filter(
				$this->rows,
				static fn (AgentEntity $r): bool => $r->getCollectionId() !== null
					&& in_array($r->getCollectionId(), $ids, true),
			)));

		$out = $this->svc->listAgents(self::UID);
		$this->assertCount(1, $out);
		$this->assertFalse($out[0]['mine']);
		$this->assertSame('bob', $out[0]['owner_uid']);
		$this->assertSame(7, $out[0]['collection_id']);
	}

	public function testListAgentsDeduplicatesOwnCollectionGrant(): void
	{
		$this->storeAgent(['scope_json' => self::collectionScope(7)]);
		$this->collections->method('managedCollectionIds')->willReturn([7]);
		$this->agents->method('findForCollections')->willReturnCallback(
			fn (): array => array_values($this->rows));

		$out = $this->svc->listAgents(self::UID);
		$this->assertCount(1, $out, 'own grant listed once, not once per query');
		$this->assertTrue($out[0]['mine']);
	}

	public function testListAgentsSkipsForeignGrantsWhenNoManagedCollection(): void
	{
		$this->storeAgent(['uid' => 'bob', 'scope_json' => self::collectionScope(7)]);
		$this->collections->method('managedCollectionIds')->willReturn([]);
		$this->agents->expects($this->never())->method('findForCollections');
		$this->assertSame([], $this->svc->listAgents(self::UID));
	}

	public function testCreateCollectionGrantStoresIndexedCollectionId(): void
	{
		$r = $this->svc->createAgent(self::UID, $this->createParams([
			'scope' => 'collection', 'item_ids' => null, 'collection_id' => 7, 'views' => null,
		]), '1.2.3.4');
		$this->assertSame(7, $r['agent']->getCollectionId());
	}

	public function testItemGrantStoresNoCollectionId(): void
	{
		$this->items->method('findByUidAndItemId')->willReturn($this->makeItem());
		$r = $this->svc->createAgent(self::UID, $this->createParams(), '1.2.3.4');
		$this->assertNull($r['agent']->getCollectionId());
	}

	public function testRevokeOwned(): void
	{
		$this->storeAgent();
		$out = $this->svc->revoke(self::UID, self::AGENT_ID, '1.2.3.4');
		$this->assertSame('revoked', $out['status']);
	}

	public function testRevokeForeignIs404(): void
	{
		$this->storeAgent(['uid' => 'bob']);
		$this->assertVaultError('not_found', 404, function (): void {
			$this->svc->revoke(self::UID, self::AGENT_ID, '1.2.3.4');
		});
	}

	/** Q1: a manager of the scoped collection may revoke someone else's grant. */
	public function testCollectionManagerCanRevokeForeignGrant(): void
	{
		$this->storeAgent([
			'uid' => 'bob',
			'scope_json' => json_encode([
				'scope' => 'collection', 'item_ids' => null, 'collection_id' => 7,
				'fields' => [], 'inject_targets' => [], 'created_channel' => 'web',
			]),
		]);
		$this->collections->expects($this->once())->method('assertActiveRole')
			->with(self::UID, 7, 'manager');
		$out = $this->svc->revoke(self::UID, self::AGENT_ID, '1.2.3.4');
		$this->assertSame('revoked', $out['status']);
	}

	public function testNonManagerCannotRevokeForeignGrant(): void
	{
		$this->storeAgent([
			'uid' => 'bob',
			'scope_json' => json_encode([
				'scope' => 'collection', 'item_ids' => null, 'collection_id' => 7,
				'fields' => [], 'inject_targets' => [], 'created_channel' => 'web',
			]),
		]);
		$this->collections->method('assertActiveRole')->willThrowException(
			new VaultException('not_found', 'Collection not found', 404));
		$this->assertVaultError('not_found', 404, function (): void {
			$this->svc->revoke(self::UID, self::AGENT_ID, '1.2.3.4');
		});
	}

	public function testItemGrantRevocableOnlyByIssuer(): void
	{
		// Item-scoped grants keep capability semantics: no collection to
		// delegate revocation to, so a foreign caller stays at 404.
		$this->storeAgent(['uid' => 'bob']);
		$this->collections->expects($this->never())->method('assertActiveRole');
		$this->assertVaultError('not_found', 404, function (): void {
			$this->svc->revoke(self::UID, self::AGENT_ID, '1.2.3.4');
		});
	}

	public function testRescoreBumpsScopeVersionAndDropsStaleViews(): void
	{
		$agent = $this->storeAgent(['scope_version' => 2]);
		$this->items->method('findByUidAndItemId')->willReturn($this->makeItem());
		$out = $this->svc->rescoreScope(self::UID, self::AGENT_ID, [
			'item_ids' => [self::ITEM],
			'fields' => [self::ITEM => ['title' => 'expose']],
			'views' => [[
				'item_id' => self::ITEM,
				'sealed_cek' => self::seal(),
				'view_ciphertext' => self::envelope(),
				'item_version' => 4,
			]],
		], '1.2.3.4');
		$this->assertSame(3, $out['scope_version']);
		$this->assertCount(1, $this->viewRows[$agent->getId()] ?? []);
	}
}
