<?php

declare(strict_types=1);

namespace OCA\VaultCheck\Tests\Unit\Service;

use OCA\VaultCheck\Db\DmsEntity;
use OCA\VaultCheck\Db\DmsMapper;
use OCA\VaultCheck\Db\HandoverEntity;
use OCA\VaultCheck\Db\HandoverMapper;
use OCA\VaultCheck\Db\ItemMapper;
use OCA\VaultCheck\Db\VaultEntity;
use OCA\VaultCheck\Exception\VaultException;
use OCA\VaultCheck\Service\AuditService;
use OCA\VaultCheck\Service\CollectionService;
use OCA\VaultCheck\Service\DmsNotificationService;
use OCA\VaultCheck\Service\DmsService;
use OCA\VaultCheck\Service\VaultKeyService;
use OCP\ICache;
use OCP\IUser;
use OCP\IUserManager;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use Psr\Log\NullLogger;

/**
 * VC-19 state machine + trustee lifecycle on mocks. Time-travel is
 * driven through runTransitions(?\DateTime) — no DB needed here; the
 * real-DB lifecycle probe lives in tests/Integration/DmsIntegrationTest.
 */
final class DmsServiceTest extends TestCase
{
	private DmsMapper&MockObject $dms;
	private HandoverMapper&MockObject $handovers;
	private ItemMapper&MockObject $items;
	private VaultKeyService&MockObject $vaultKeys;
	private CollectionService&MockObject $collections;
	private AuditService&MockObject $audit;
	private IUserManager&MockObject $users;
	private DmsNotificationService&MockObject $notify;
	private ICache&MockObject $cache;
	private DmsService $svc;
	private bool $keyVerified = true;
	/** Atlas Lens 1: simulate losing the CAS race when true. */
	private bool $claimCasLoses = false;
	private bool $revokeCasLoses = false;
	private bool $rekeyCasLoses = false;
	private bool $revokeCasCalled = false;
	private ?\DateTime $lockdown = null;

	protected function setUp(): void
	{
		$this->dms = $this->createMock(DmsMapper::class);
		$this->handovers = $this->createMock(HandoverMapper::class);
		$this->items = $this->createMock(ItemMapper::class);
		$this->vaultKeys = $this->createMock(VaultKeyService::class);
		$this->collections = $this->createMock(CollectionService::class);
		$this->audit = $this->createMock(AuditService::class);
		$this->users = $this->createMock(IUserManager::class);
		$this->notify = $this->createMock(DmsNotificationService::class);
		$this->cache = $this->createMock(ICache::class);
		$this->cache->method('get')->willReturn(0);
		$this->svc = new DmsService(
			$this->dms,
			$this->handovers,
			$this->items,
			$this->vaultKeys,
			$this->collections,
			$this->audit,
			$this->users,
			new NullLogger(),
			$this->notify,
			$this->cache,
		);
		$this->vaultKeys->method('requireVault')->willReturnCallback(fn (): VaultEntity => $this->vault());
		$this->vaultKeys->method('isKeyVerified')->willReturnCallback(fn (): bool => $this->keyVerified);
		$this->dms->method('insert')->willReturnCallback(static fn ($e) => $e);
		$this->dms->method('update')->willReturnCallback(static fn ($e) => $e);
		$this->handovers->method('insert')->willReturnCallback(static fn ($e) => $e);
		$this->handovers->method('update')->willReturnCallback(static fn ($e) => $e);
		// Atlas Lens 1: production paths run inside ItemMapper::transaction
		// under row locks; the mock executes the closure inline.
		$this->items->method('transaction')->willReturnCallback(
			static function ($fn) { return $fn(); },
		);
		$this->items->method('lockUserVault')->willReturnCallback(static fn (): null => null);
		$this->dms->method('lockByOwner')->willReturnCallback(static fn (): null => null);
		$this->handovers->method('lockByHandoverId')->willReturnCallback(static fn (): null => null);
		$this->handovers->method('claimCas')->willReturnCallback(fn (): bool => !$this->claimCasLoses);
		$this->handovers->method('revokeCas')->willReturnCallback(function (): bool { $this->revokeCasCalled = true; return !$this->revokeCasLoses; });
		$this->handovers->method('releaseCas')->willReturn(true);
		$this->handovers->method('rekeyCas')->willReturnCallback(fn (): bool => !$this->rekeyCasLoses);
	}

	private function vault(): VaultEntity
	{
		$v = new VaultEntity();
		$v->setUid('owner');
		$v->setLockdownAt($this->lockdown);
		$v->setVersion(1);
		return $v;
	}

	private function dmsRow(array $overrides = []): DmsEntity
	{
		$row = new DmsEntity();
		$row->setOwnerUid($overrides['owner'] ?? 'owner');
		$row->setCheckinDays($overrides['checkin'] ?? 30);
		$row->setWarnDays((string)json_encode($overrides['warn'] ?? [14, 7, 1]));
		$row->setVetoWindowDays($overrides['veto'] ?? 3);
		$row->setLastAliveAt($overrides['last_alive'] ?? new \DateTime('-1 day', new \DateTimeZone('UTC')));
		$row->setState($overrides['state'] ?? 'armed');
		$row->setPendingSince($overrides['pending_since'] ?? null);
		$row->setWarnSentList($overrides['warn_sent'] ?? []);
		$row->setCreatedAt(new \DateTime('-10 days', new \DateTimeZone('UTC')));
		$row->setUpdatedAt(new \DateTime('-10 days', new \DateTimeZone('UTC')));
		return $row;
	}

	private function package(string $trustee = 'heir', string $state = 'sealed', array $scope = []): HandoverEntity
	{
		$p = new HandoverEntity();
		$p->setHandoverId(bin2hex(random_bytes(8)));
		$p->setOwnerUid('owner');
		$p->setTrusteeUid($trustee);
		$p->setScopeJson((string)json_encode(['collections' => $scope]));
		$p->setSealedBlob((string)json_encode(['v' => 1, 'alg' => 'x25519-seal', 'c' => base64_encode(random_bytes(80))]));
		$p->setState($state);
		$p->setRekeyRequired(0);
		$now = new \DateTime('now', new \DateTimeZone('UTC'));
		$p->setCreatedAt($now);
		$p->setUpdatedAt($now);
		return $p;
	}

	private function assertVaultError(callable $fn, string $code, int $status): void
	{
		try {
			$fn();
			$this->fail('Expected VaultException ' . $code);
		} catch (VaultException $e) {
			$this->assertSame($code, $e->getErrorCode());
			$this->assertSame($status, $e->getStatus());
		}
	}

	private function user(string $uid): IUser
	{
		$u = $this->createMock(IUser::class);
		$u->method('getUID')->willReturn($uid);
		$u->method('getDisplayName')->willReturn($uid);
		return $u;
	}

	// ── config ──────────────────────────────────────────────────────────

	public function testPutConfigArmsOnFirstSave(): void
	{
		$this->dms->method('findByOwner')->willReturn(null);
		$row = $this->svc->putConfig('owner', ['checkin_days' => 60, 'warn_days' => [10, 2], 'veto_window_days' => 5], 'sess', null);
		$this->assertSame('armed', $row->getState());
		$this->assertSame(60, $row->getCheckinDays());
		$this->assertSame([10, 2], $row->warnDaysList());
		$this->assertSame(5, $row->getVetoWindowDays());
		$this->assertNotNull($row->getLastAliveAt());
	}

	public function testPutConfigBoundsEnforced(): void
	{
		$this->dms->method('findByOwner')->willReturn(null);
		$this->assertVaultError(fn () => $this->svc->putConfig('owner', ['checkin_days' => 6], 'sess', null), 'validation_failed', 422);
		$this->assertVaultError(fn () => $this->svc->putConfig('owner', ['checkin_days' => 366], 'sess', null), 'validation_failed', 422);
		$this->assertVaultError(fn () => $this->svc->putConfig('owner', ['veto_window_days' => -1], 'sess', null), 'validation_failed', 422);
		$this->assertVaultError(fn () => $this->svc->putConfig('owner', ['warn_days' => []], 'sess', null), 'validation_failed', 422);
		$this->assertVaultError(fn () => $this->svc->putConfig('owner', ['warn_days' => [31]], 'sess', null), 'validation_failed', 422); // > default checkin 30
	}

	public function testPutConfigRequiresKeyVerified(): void
	{
		$this->keyVerified = false;
		$this->assertVaultError(fn () => $this->svc->putConfig('owner', [], 'sess', null), 'forbidden', 403);
	}

	public function testPutConfigFrozenDuringLockdown(): void
	{
		$this->lockdown = new \DateTime('now', new \DateTimeZone('UTC'));
		$this->assertVaultError(fn () => $this->svc->putConfig('owner', [], 'sess', null), 'lockdown_active', 403);
	}

	public function testShortenedIntervalNotifiesTrustees(): void
	{
		$row = $this->dmsRow(['checkin' => 60]);
		$this->dms->method('findByOwner')->willReturn($row);
		$pkg = $this->package('heir');
		$this->handovers->method('findByOwner')->willReturn([$pkg]);
		$this->notify->expects($this->once())->method('trusteeConfigChanged')->with('heir', 'owner');
		$this->svc->putConfig('owner', ['checkin_days' => 30], 'sess', null);
	}

	public function testLengthenedIntervalStaysQuiet(): void
	{
		$row = $this->dmsRow(['checkin' => 30]);
		$this->dms->method('findByOwner')->willReturn($row);
		$this->handovers->method('findByOwner')->willReturn([$this->package('heir')]);
		$this->notify->expects($this->never())->method('trusteeConfigChanged');
		$this->svc->putConfig('owner', ['checkin_days' => 60], 'sess', null);
	}

	// ── aliveness ───────────────────────────────────────────────────────

	public function testTouchAliveReArmsPending(): void
	{
		$row = $this->dmsRow([
			'state' => 'pending_release',
			'pending_since' => new \DateTime('-1 day', new \DateTimeZone('UTC')),
			'warn_sent' => [14, 7],
		]);
		$this->dms->method('findByOwner')->willReturn($row);
		$this->svc->touchAlive('owner');
		$this->assertSame('armed', $row->getState());
		$this->assertNull($row->getPendingSince());
		$this->assertSame([], $row->warnSentList());
		$this->assertNotNull($row->getLastAliveAt());
	}

	public function testTouchAliveDoesNotUndoReleased(): void
	{
		$before = new \DateTime('-40 days', new \DateTimeZone('UTC'));
		$row = $this->dmsRow(['state' => 'released', 'last_alive' => $before]);
		$this->dms->method('findByOwner')->willReturn($row);
		$this->svc->touchAlive('owner');
		// Honest bookkeeping: last_alive advances, the release stands —
		// the owner revokes packages instead of un-releasing.
		$this->assertSame('released', $row->getState());
		$this->assertGreaterThan($before, $row->getLastAliveAt());
	}

	public function testTouchAliveNoConfigIsNoOp(): void
	{
		$this->dms->method('findByOwner')->willReturn(null);
		$this->dms->expects($this->never())->method('update');
		$this->svc->touchAlive('nobody');
		$this->assertTrue(true);
	}

	public function testVetoRequiresKeyVerifiedAndPendingOrArmed(): void
	{
		$this->keyVerified = false;
		$this->assertVaultError(fn () => $this->svc->veto('owner', 'sess', null), 'forbidden', 403);
	}

	public function testVetoOnReleasedRejected(): void
	{
		$this->dms->method('findByOwner')->willReturn($this->dmsRow(['state' => 'released']));
		$this->assertVaultError(fn () => $this->svc->veto('owner', 'sess', null), 'dms_release_committed', 409);
	}

	public function testVetoReArms(): void
	{
		$row = $this->dmsRow(['state' => 'pending_release', 'pending_since' => new \DateTime('-1 day')]);
		$this->dms->method('findByOwner')->willReturn($row);
		$this->svc->veto('owner', 'sess', null);
		$this->assertSame('armed', $row->getState());
	}

	public function testVetoUnconfiguredIs404(): void
	{
		$this->dms->method('findByOwner')->willReturn(null);
		$this->assertVaultError(fn () => $this->svc->veto('owner', 'sess', null), 'not_found', 404);
	}

	// ── transitions ─────────────────────────────────────────────────────

	public function testDeadlineOpensPendingAndNotifiesOwner(): void
	{
		$row = $this->dmsRow(['last_alive' => new \DateTime('-31 days', new \DateTimeZone('UTC'))]);
		$this->dms->method('findAll')->willReturn([$row]);
		// transitionOwner re-reads under the row lock in production.
		$this->dms->method('findByOwner')->willReturn($row);
		$this->notify->expects($this->once())->method('pendingOpened')->with('owner', 3);
		$this->svc->runTransitions();
		$this->assertSame('pending_release', $row->getState());
		$this->assertNotNull($row->getPendingSince());
	}

	public function testVetoWindowReleasesAndFlipsPackages(): void
	{
		$row = $this->dmsRow([
			'state' => 'pending_release',
			'pending_since' => new \DateTime('-4 days', new \DateTimeZone('UTC')),
			'last_alive' => new \DateTime('-40 days', new \DateTimeZone('UTC')),
		]);
		$this->dms->method('findAll')->willReturn([$row]);
		// transitionOwner re-reads under the row lock in production.
		$this->dms->method('findByOwner')->willReturn($row);
		$pkg = $this->package('heir', 'sealed');
		$revoked = $this->package('ex', 'revoked');
		$this->handovers->method('findByOwner')->willReturn([$pkg, $revoked]);
		$this->notify->expects($this->once())->method('availableToTrustee')->with('heir', 'owner');
		$this->notify->expects($this->once())->method('releasedToOwner')->with('owner');
		$this->svc->runTransitions();
		$this->assertSame('released', $row->getState());
		$this->assertSame('released', $pkg->getState());
		$this->assertNotNull($pkg->getReleasedAt());
		$this->assertSame('revoked', $revoked->getState()); // untouched
	}

	public function testPendingRaceReArmsWhenProofLanded(): void
	{
		$pending = new \DateTime('-1 day', new \DateTimeZone('UTC'));
		$row = $this->dmsRow([
			'state' => 'pending_release',
			'pending_since' => $pending,
			'last_alive' => new \DateTime('-1 hour', new \DateTimeZone('UTC')),
		]);
		$this->dms->method('findAll')->willReturn([$row]);
		// transitionOwner re-reads under the row lock in production.
		$this->dms->method('findByOwner')->willReturn($row);
		$this->svc->runTransitions();
		$this->assertSame('armed', $row->getState());
	}

	public function testWarnThresholdFiresMostUrgentOnce(): void
	{
		// 30-day checkin, alive 25 days ago → 5 days remain → 14 and 7 crossed.
		$row = $this->dmsRow(['last_alive' => new \DateTime('-25 days', new \DateTimeZone('UTC'))]);
		$this->dms->method('findAll')->willReturn([$row]);
		// transitionOwner re-reads under the row lock in production.
		$this->dms->method('findByOwner')->willReturn($row);
		$this->notify->expects($this->once())->method('warnOwner')->with('owner', 7);
		$this->svc->runTransitions();
		$this->assertSame([14, 7], $row->warnSentList()); // both marked, one sent
		$this->assertSame('armed', $row->getState());
	}

	public function testArmedWithinThresholdSendsNothing(): void
	{
		$row = $this->dmsRow(['last_alive' => new \DateTime('-1 day', new \DateTimeZone('UTC'))]);
		$this->dms->method('findAll')->willReturn([$row]);
		// transitionOwner re-reads under the row lock in production.
		$this->dms->method('findByOwner')->willReturn($row);
		$this->notify->expects($this->never())->method('warnOwner');
		$this->svc->runTransitions();
	}

	// ── trustees ────────────────────────────────────────────────────────

	private function sealBlob(): string
	{
		return (string)json_encode(['v' => 1, 'alg' => 'x25519-seal', 'c' => base64_encode(random_bytes(96))]);
	}

	public function testAddTrusteeValidations(): void
	{
		$this->dms->method('findByOwner')->willReturn($this->dmsRow());
		$this->users->method('userExists')->willReturn(true);
		$this->vaultKeys->method('pubkeyFor')->willReturn(base64_encode(random_bytes(32)));

		$this->assertVaultError(
			fn () => $this->svc->addTrustee('owner', ['trustee_uid' => 'owner', 'sealed_package' => $this->sealBlob()], 'sess', null),
			'validation_failed',
			422,
		); // self
		$this->users = $this->createMock(IUserManager::class);
		$svc2 = new DmsService($this->dms, $this->handovers, $this->items, $this->vaultKeys, $this->collections, $this->audit, $this->users, new NullLogger(), $this->notify, $this->cache);
		$this->users->method('userExists')->willReturn(false);
		$this->assertVaultError(
			fn () => $svc2->addTrustee('owner', ['trustee_uid' => 'ghost', 'sealed_package' => $this->sealBlob()], 'sess', null),
			'validation_failed',
			422,
		); // nonexistent
	}

	public function testAddTrusteeRequiresTrusteePubkey(): void
	{
		$this->dms->method('findByOwner')->willReturn($this->dmsRow());
		$this->users->method('userExists')->willReturn(true);
		$this->vaultKeys->method('pubkeyFor')->willReturn(null);
		$this->assertVaultError(
			fn () => $this->svc->addTrustee('owner', ['trustee_uid' => 'heir', 'sealed_package' => $this->sealBlob()], 'sess', null),
			'pubkey_not_found',
			404,
		);
	}

	public function testAddTrusteeRejectsMultiManagerScope(): void
	{
		$this->dms->method('findByOwner')->willReturn($this->dmsRow());
		$this->users->method('userExists')->willReturn(true);
		$this->vaultKeys->method('pubkeyFor')->willReturn(base64_encode(random_bytes(32)));
		$this->collections->method('assertActiveRole')->willReturn(['collection' => new \OCA\VaultCheck\Db\CollectionEntity(), 'member' => null, 'role' => 'manager']);
		$this->collections->method('listMembers')->willReturn(['members' => [
			['uid' => 'owner', 'role' => 'manager', 'effective_role' => 'manager', 'status' => 'active', 'expires_at' => null],
			['uid' => 'co', 'role' => 'manager', 'effective_role' => 'manager', 'status' => 'active', 'expires_at' => null],
		], 'groups' => []]);
		$this->assertVaultError(
			fn () => $this->svc->addTrustee('owner', ['trustee_uid' => 'heir', 'sealed_package' => $this->sealBlob(), 'collections' => [3]], 'sess', null),
			'validation_failed',
			422,
		);
	}

	public function testAddTrusteeSucceedsForSoleManagerScope(): void
	{
		$this->dms->method('findByOwner')->willReturn($this->dmsRow());
		$this->users->method('userExists')->willReturn(true);
		$this->users->method('get')->willReturnMap([['heir', $this->user('heir')]]);
		$this->vaultKeys->method('pubkeyFor')->willReturn(base64_encode(random_bytes(32)));
		$this->collections->method('assertActiveRole')->willReturn(['collection' => new \OCA\VaultCheck\Db\CollectionEntity(), 'member' => null, 'role' => 'manager']);
		$this->collections->method('listMembers')->willReturn(['members' => [
			['uid' => 'owner', 'role' => 'manager', 'effective_role' => 'manager', 'status' => 'active', 'expires_at' => null],
			['uid' => 'friend', 'role' => 'editor', 'effective_role' => 'editor', 'status' => 'active', 'expires_at' => null],
		], 'groups' => []]);
		$this->handovers->method('findByOwnerTrustee')->willReturn(null);
		$this->handovers->method('findByOwner')->willReturn([]);
		$this->notify->expects($this->once())->method('trusteeAdded')->with('heir', 'owner');
		$pkg = $this->svc->addTrustee('owner', ['trustee_uid' => 'heir', 'sealed_package' => $this->sealBlob(), 'collections' => [3]], 'sess', null);
		$this->assertSame('sealed', $pkg->getState());
		$this->assertSame([3], $pkg->scopeCollections());
	}

	/**
	 * MOMOS 2026-12-15 finding 1: re-sealing an unchanged package must
	 * not re-mail the trustee — the unconditional send was an uncapped
	 * harassment channel.
	 */
	public function testTrusteeResealDoesNotRemail(): void
	{
		$this->dms->method('findByOwner')->willReturn($this->dmsRow());
		$this->users->method('userExists')->willReturn(true);
		$this->users->method('get')->willReturnMap([['heir', $this->user('heir')]]);
		$this->vaultKeys->method('pubkeyFor')->willReturn(base64_encode(random_bytes(32)));
		$this->collections->method('assertActiveRole')->willReturn(['collection' => new \OCA\VaultCheck\Db\CollectionEntity(), 'member' => null, 'role' => 'manager']);
		$this->collections->method('listMembers')->willReturn(['members' => [
			['uid' => 'owner', 'role' => 'manager', 'effective_role' => 'manager', 'status' => 'active', 'expires_at' => null],
		], 'groups' => []]);
		$existing = $this->package('heir', 'sealed', [3]);
		$this->handovers->method('findByOwnerTrustee')->willReturn($existing);
		$this->handovers->method('findByOwner')->willReturn([$existing]);
		$this->notify->expects($this->never())->method('trusteeAdded');
		$this->svc->addTrustee('owner', ['trustee_uid' => 'heir', 'sealed_package' => $this->sealBlob(), 'collections' => [3]], 'sess', null);
	}

	/** Scope change on an existing package still mails — once. */
	public function testTrusteeScopeChangeRemails(): void
	{
		$this->dms->method('findByOwner')->willReturn($this->dmsRow());
		$this->users->method('userExists')->willReturn(true);
		$this->users->method('get')->willReturnMap([['heir', $this->user('heir')]]);
		$this->vaultKeys->method('pubkeyFor')->willReturn(base64_encode(random_bytes(32)));
		$this->collections->method('assertActiveRole')->willReturn(['collection' => new \OCA\VaultCheck\Db\CollectionEntity(), 'member' => null, 'role' => 'manager']);
		$this->collections->method('listMembers')->willReturn(['members' => [
			['uid' => 'owner', 'role' => 'manager', 'effective_role' => 'manager', 'status' => 'active', 'expires_at' => null],
		], 'groups' => []]);
		$existing = $this->package('heir', 'sealed', [3]);
		$this->handovers->method('findByOwnerTrustee')->willReturn($existing);
		$this->handovers->method('findByOwner')->willReturn([$existing]);
		$this->notify->expects($this->once())->method('trusteeAdded')->with('heir', 'owner');
		$this->svc->addTrustee('owner', ['trustee_uid' => 'heir', 'sealed_package' => $this->sealBlob(), 'collections' => [3, 7]], 'sess', null);
	}

	public function testRemoveTrusteeRevokesAndNotifies(): void
	{
		$pkg = $this->package('heir', 'released');
		$this->handovers->method('findByHandoverId')->willReturn($pkg);
		$this->notify->expects($this->once())->method('trusteeRemoved')->with('heir', 'owner');
		$this->svc->removeTrustee('owner', $pkg->getHandoverId(), 'sess', null);
		// Revocation is the atomic CAS write now; the local entity is not
		// mutated (production discards it). The CAS invocation is the proof.
		$this->assertTrue($this->revokeCasCalled);
	}

	public function testRemoveForeignTrusteeIs404(): void
	{
		$pkg = $this->package('heir', 'sealed');
		$this->handovers->method('findByHandoverId')->willReturn($pkg);
		$this->assertVaultError(
			fn () => $this->svc->removeTrustee('mallory', $pkg->getHandoverId(), 'sess', null),
			'not_found',
			404,
		);
	}

	// ── claim ───────────────────────────────────────────────────────────

	public function testClaimSealedPending(): void
	{
		$pkg = $this->package('heir', 'sealed');
		$this->handovers->method('findByHandoverId')->willReturn($pkg);
		$this->assertVaultError(
			fn () => $this->svc->claimPackage('heir', $pkg->getHandoverId(), null),
			'dms_release_pending',
			409,
		);
	}

	public function testClaimRevokedIsUniform404(): void
	{
		$pkg = $this->package('heir', 'revoked');
		$this->handovers->method('findByHandoverId')->willReturn($pkg);
		$this->assertVaultError(
			fn () => $this->svc->claimPackage('heir', $pkg->getHandoverId(), null),
			'not_found',
			404,
		);
	}

	public function testClaimForeignTrusteeIsUniform404(): void
	{
		$pkg = $this->package('heir', 'released');
		$this->handovers->method('findByHandoverId')->willReturn($pkg);
		$this->assertVaultError(
			fn () => $this->svc->claimPackage('mallory', $pkg->getHandoverId(), null),
			'not_found',
			404,
		);
	}

	public function testClaimLosingCasIsUniform404(): void
	{
		// Atlas Lens 1: a claim that loses released->claimed to a racing
		// revoke must surface the uniform 404, never deliver the blob.
		$pkg = $this->package('heir', 'released');
		$revoked = $this->package('heir', 'revoked');
		$revoked->setHandoverId($pkg->getHandoverId());
		// First read (pre-CAS) sees released; the post-loss re-read sees the
		// concurrently-revoked row — exactly what production would fetch.
		$this->handovers->method('findByHandoverId')->willReturnOnConsecutiveCalls($pkg, $revoked);
		$this->claimCasLoses = true;
		$this->assertVaultError(
			fn () => $this->svc->claimPackage('heir', $pkg->getHandoverId(), null),
			'not_found',
			404,
		);
	}

	public function testRevokeLosingCasIsUniform404(): void
	{
		// Atlas Lens 1: revoke losing its CAS (package already revoked by a
		// concurrent call) is the uniform 404, not a silent success.
		$pkg = $this->package('heir', 'sealed');
		$this->handovers->method('findByHandoverId')->willReturn($pkg);
		$this->revokeCasLoses = true;
		$this->assertVaultError(
			fn () => $this->svc->removeTrustee('owner', $pkg->getHandoverId(), 'sess', null),
			'not_found',
			404,
		);
	}

	public function testRekeyLosingCasSkipsAuditAndNotify(): void
	{
		// Atlas Lens 1: a package claimed concurrently is never flagged;
		// losing the rekey CAS means no audit row and no owner notify.
		$pkg = $this->package('heir', 'sealed', [7]);
		// findScopedToCollection is on HandoverMapper; tolerate any signature.
		$this->handovers->method('findScopedToCollection')->willReturn([$pkg]);
		$this->rekeyCasLoses = true;
		$this->notify->expects($this->never())->method('rekeyRequired');
		$this->svc->flagRekeyRequired(7);
		$this->assertSame(0, (int)$pkg->getRekeyRequired());
	}

	public function testClaimReleasedDeliversBlobOnce(): void
	{
		$pkg = $this->package('heir', 'released');
		$this->handovers->method('findByHandoverId')->willReturn($pkg);
		$this->notify->expects($this->once())->method('claimed')->with('owner', 'heir');
		$out = $this->svc->claimPackage('heir', $pkg->getHandoverId(), null);
		$this->assertSame('claimed', $pkg->getState());
		$this->assertSame($pkg->getSealedBlob(), $out['sealed_package']);
		// Idempotent re-download.
		$again = $this->svc->claimPackage('heir', $pkg->getHandoverId(), null);
		$this->assertSame($pkg->getSealedBlob(), $again['sealed_package']);
	}

	public function testClaimFrozenWhileOwnerLockdown(): void
	{
		$this->lockdown = new \DateTime('now', new \DateTimeZone('UTC'));
		$pkg = $this->package('heir', 'released');
		$this->handovers->method('findByHandoverId')->willReturn($pkg);
		$this->assertVaultError(
			fn () => $this->svc->claimPackage('heir', $pkg->getHandoverId(), null),
			'lockdown_active',
			403,
		);
	}

	public function testTwoTrusteeIsolation(): void
	{
		$a = $this->package('alice-heir', 'released');
		$b = $this->package('bob-heir', 'released');
		$this->handovers->method('findByHandoverId')->willReturnCallback(
			static fn (string $id) => $id === $a->getHandoverId() ? $a : ($id === $b->getHandoverId() ? $b : null),
		);
		$this->svc->claimPackage('alice-heir', $a->getHandoverId(), null);
		$this->assertSame('claimed', $a->getState());
		$this->assertSame('released', $b->getState()); // untouched
	}

	public function testHandoverItemsRequireClaimed(): void
	{
		$pkg = $this->package('heir', 'released');
		$this->handovers->method('findByHandoverId')->willReturn($pkg);
		$this->assertVaultError(
			fn () => $this->svc->handoverItems('heir', $pkg->getHandoverId(), null),
			'forbidden',
			403,
		);
	}

	// ── rekey ───────────────────────────────────────────────────────────

	public function testRotationFlagsScopedPackagesOnce(): void
	{
		$a = $this->package('heir1', 'sealed', [7]);
		$b = $this->package('heir2', 'released', [7]);
		$other = $this->package('heir3', 'sealed', [9]);
		$this->handovers->method('findScopedToCollection')->willReturn([$a, $b]);
		$this->notify->expects($this->once())->method('rekeyRequired')->with('owner');
		$this->svc->flagRekeyRequired(7);
		$this->assertSame(1, $a->getRekeyRequired());
		$this->assertSame(1, $b->getRekeyRequired());
		$this->assertSame(0, $other->getRekeyRequired());
	}

	// ── GC ──────────────────────────────────────────────────────────────

	public function testEraseTrusteeDropsPackagesAndNotifiesOwners(): void
	{
		$pkg = $this->package('gone-heir', 'sealed');
		$this->handovers->method('findForTrustee')->willReturn([$pkg]);
		$this->notify->expects($this->once())->method('trusteeRemoved')->with('gone-heir', 'owner');
		$this->handovers->expects($this->once())->method('deleteByTrustee')->with('gone-heir');
		$this->svc->eraseTrustee('gone-heir');
	}
}
