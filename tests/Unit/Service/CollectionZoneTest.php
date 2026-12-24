<?php

declare(strict_types=1);

namespace OCA\VaultCheck\Tests\Unit\Service;

use OCA\VaultCheck\Db\CollectionEntity;
use OCA\VaultCheck\Db\CollectionMapper;
use OCA\VaultCheck\Db\CollGroupEntity;
use OCA\VaultCheck\Db\CollGroupMapper;
use OCA\VaultCheck\Db\CollMemberEntity;
use OCA\VaultCheck\Db\CollMemberMapper;
use OCA\VaultCheck\Db\ItemEntity;
use OCA\VaultCheck\Db\ItemMapper;
use OCA\VaultCheck\Db\ItemRevEntity;
use OCA\VaultCheck\Db\ItemRevMapper;
use OCA\VaultCheck\Exception\VaultException;
use OCA\VaultCheck\Service\AuditService;
use OCA\VaultCheck\Service\CollectionService;
use OCA\VaultCheck\Service\CursorService;
use OCA\VaultCheck\Service\ItemService;
use OCA\VaultCheck\Service\VaultKeyService;
use OCP\IConfig;
use OCP\IGroup;
use OCP\IGroupManager;
use OCP\IUser;
use OCP\IUserManager;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use Psr\Log\NullLogger;

final class CollectionZoneTest extends TestCase
{
	private const ITEM_ID = '22222222-3333-4444-8555-666666666666';

	private CollectionMapper&MockObject $collections;
	private CollMemberMapper&MockObject $members;
	private CollGroupMapper&MockObject $groups;
	private ItemMapper&MockObject $items;
	private VaultKeyService&MockObject $vaultKeys;
	private IUserManager&MockObject $userManager;
	private IGroupManager&MockObject $groupManager;
	private CollectionService $svc;
	private IConfig&MockObject $config;
	/** @var list<IGroup> */
	private array $stubUserGroups = [];
	/** MOMOS F-02: shareapi_restrict_user_enumeration_to_group switch. */
	private bool $restrictToGroup = false;
	/** @var array<string,list<string>> uid → gids for getUserGroupIds */
	private array $groupIdsByUser = [];
	/** Atlas Lens 1: simulate losing every member CAS race when true. */
	private bool $memberCasLoses = false;

	protected function setUp(): void
	{
		$this->collections = $this->createMock(CollectionMapper::class);
		$this->members = $this->createMock(CollMemberMapper::class);
		$this->groups = $this->createMock(CollGroupMapper::class);
		$this->items = $this->createMock(ItemMapper::class);
		$this->vaultKeys = $this->createMock(VaultKeyService::class);
		$this->userManager = $this->createMock(IUserManager::class);
		$this->groupManager = $this->createMock(IGroupManager::class);
		$this->groupManager->method('getUserGroups')->willReturnCallback(
			fn (): array => $this->stubUserGroups,
		);
		$this->groupManager->method('getUserGroupIds')->willReturnCallback(
			fn (IUser $u): array => $this->groupIdsByUser[$u->getUID()] ?? [],
		);
		$this->config = $this->createMock(IConfig::class);
		$this->config->method('getSystemValueBool')->willReturnCallback(
			fn (string $key, bool $default): bool => $key === 'shareapi_restrict_user_enumeration_to_group'
				? $this->restrictToGroup : $default,
		);

		$this->collections->method('insert')->willReturnCallback(
			function (CollectionEntity $e) { $e->setId(7); return $e; },
		);
		$this->members->method('insert')->willReturnCallback(
			function (CollMemberEntity $e) { $e->setId(11); return $e; },
		);
		$this->members->method('update')->willReturnCallback(
			static fn (CollMemberEntity $e): CollMemberEntity => $e,
		);
		$this->members->method('updateCas')->willReturnCallback(
			fn (): bool => !$this->memberCasLoses,
		);
		$this->collections->method('updateNameIfActive')->willReturn(true);
		$this->collections->method('markTombstonedCas')->willReturn(true);
		$this->collections->method('update')->willReturnCallback(
			static fn (CollectionEntity $e): CollectionEntity => $e,
		);
		$this->items->method('transaction')->willReturnCallback(
			static fn (callable $fn): mixed => $fn(),
		);
		$this->items->method('lockUserVault')->willReturnCallback(static fn (): null => null);
		$this->items->method('insert')->willReturnCallback(
			function (ItemEntity $e) { $e->setId(42); return $e; },
		);
		$this->userManager->method('get')->willReturnCallback(
			function (?string $uid): ?IUser {
				if ($uid === null || $uid === '') {
					return null;
				}
				$u = $this->createMock(IUser::class);
				$u->method('getUID')->willReturn($uid);
				$u->method('getDisplayName')->willReturn('User ' . $uid);
				return $u;
			},
		);

		$this->svc = new CollectionService(
			$this->collections,
			$this->members,
			$this->groups,
			$this->items,
			$this->createMock(AuditService::class),
			$this->vaultKeys,
			$this->userManager,
			$this->groupManager,
			$this->config,
			new NullLogger(),
		);
	}

	private static function aeadEnvelope(int $cipherBytes = 20): string
	{
		return (string)json_encode([
			'v' => 1,
			'alg' => VaultKeyService::ENVELOPE_ALG,
			'n' => base64_encode(random_bytes(24)),
			'c' => base64_encode(random_bytes($cipherBytes)),
		]);
	}

	private static function sealEnvelope(): string
	{
		return (string)json_encode([
			'v' => 1,
			'alg' => VaultKeyService::SEAL_ALG,
			'c' => base64_encode(random_bytes(VaultKeyService::SEALED_CK_BYTES)),
		]);
	}

	private static function coll(int $keyVersion = 1, int $tombstone = 0): CollectionEntity
	{
		$c = new CollectionEntity();
		$c->setId(7);
		$c->setNameCt(self::aeadEnvelope());
		$c->setKeyVersion($keyVersion);
		$c->setCreatedBy('alice');
		$c->setRotationPending(0);
		$c->setTombstone($tombstone);
		$c->setCreatedAt(new \DateTime('now', new \DateTimeZone('UTC')));
		$c->setUpdatedAt(new \DateTime('now', new \DateTimeZone('UTC')));
		return $c;
	}

	private static function member(string $uid, string $role = 'viewer', string $status = 'active', ?string $wrapped = null, string $source = 'direct'): CollMemberEntity
	{
		$m = new CollMemberEntity();
		$m->setId(11);
		$m->setCollectionId(7);
		$m->setUid($uid);
		$m->setRole($role);
		$m->setStatus($status);
		$m->setWrappedCk($wrapped);
		$m->setSource($source);
		$m->setAddedBy('alice');
		$m->setExpiresAt(null);
		$m->setVersion(1);
		$m->setCreatedAt(new \DateTime('now', new \DateTimeZone('UTC')));
		$m->setUpdatedAt(new \DateTime('now', new \DateTimeZone('UTC')));
		return $m;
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

	public function testCreateCollectionAndIdempotentReplay(): void
	{
		$this->collections->method('findByIdemKey')->willReturn(null, self::coll());
		$params = [
			'name_ct' => self::aeadEnvelope(),
			'wrapped_ck' => self::sealEnvelope(),
			'idempotency_key' => 'k1',
		];
		$first = $this->svc->createCollection('alice', $params, null);
		$this->assertFalse($first['replayed']);
		$this->assertSame('manager', $first['member']->getRole());
		$this->assertSame('active', $first['member']->getStatus());
		// Second call with same key: member lookup for replayed collection.
		$this->members->method('findMember')->willReturn(self::member('alice', 'manager'));
		$second = $this->svc->createCollection('alice', $params, null);
		$this->assertTrue($second['replayed']);
	}

	public function testCreateCollectionRejectsBadSeal(): void
	{
		$this->assertVaultError(
			fn () => $this->svc->createCollection('alice', [
				'name_ct' => self::aeadEnvelope(),
				'wrapped_ck' => self::aeadEnvelope(48), // AEAD envelope, not a seal
			], null),
			'validation_failed',
			422,
		);
	}

	public function testAddMemberPendingAndPubkeyFlag(): void
	{
		$this->collections->method('findById')->willReturn(self::coll());
		$this->members->method('findMember')->willReturnMap([
			[7, 'alice', self::member('alice', 'manager')],
			[7, 'bob', null],
		]);
		$this->vaultKeys->method('pubkeyFor')->willReturn(null); // bob has no vault yet
		$out = $this->svc->addMember('alice', 7, ['uid' => 'bob'], null);
		$this->assertSame('pending', $out['status']);
		$this->assertSame('viewer', $out['role']); // new-member default Viewer (VC-10)
		$this->assertTrue($out['pubkey_pending']);
		$this->assertFalse($out['has_wrap']);
	}

	public function testAddMemberDuplicate409(): void
	{
		$this->collections->method('findById')->willReturn(self::coll());
		$this->members->method('findMember')->willReturnMap([
			[7, 'alice', self::member('alice', 'manager')],
			[7, 'bob', self::member('bob')],
		]);
		$this->assertVaultError(
			fn () => $this->svc->addMember('alice', 7, ['uid' => 'bob'], null),
			'member_exists',
			409,
		);
	}

	/**
	 * MOMOS 2026-12-24 F-02: under shareapi_restrict_user_enumeration_to_group
	 * a foreign uid must answer exactly like a nonexistent one — otherwise
	 * addMember is a uid-existence oracle bypassing the privacy flag.
	 */
	public function testAddMemberForeignUidIsUniformUnknown(): void
	{
		$this->restrictToGroup = true;
		$this->groupIdsByUser = ['alice' => ['g1'], 'carol' => ['g2']];
		$this->collections->method('findById')->willReturn(self::coll());
		$this->members->method('findMember')->willReturnMap([
			[7, 'alice', self::member('alice', 'manager')],
		]);
		// 'carol' exists but shares no group with 'alice' → identical
		// error_code + status as the nonexistent-uid path (single throw site).
		$this->assertVaultError(
			fn () => $this->svc->addMember('alice', 7, ['uid' => 'carol'], null),
			'validation_failed',
			422,
		);
	}

	/**
	 * F-02 ordering: a non-manager must be denied before the target is
	 * validated, or the 422-vs-403 split re-opens the oracle.
	 */
	public function testAddMemberNonManagerGetsUniformNotFound(): void
	{
		$this->collections->method('findById')->willReturn(self::coll());
		$this->members->method('findMember')->willReturn(null);
		$this->assertVaultError(
			fn () => $this->svc->addMember('mallory', 7, ['uid' => 'bob'], null),
			'not_found',
			404,
		);
	}

	public function testAddMemberSameGroupStillWorksUnderRestriction(): void
	{
		$this->restrictToGroup = true;
		$this->groupIdsByUser = ['alice' => ['g1'], 'bob' => ['g1']];
		$this->collections->method('findById')->willReturn(self::coll());
		$this->members->method('findMember')->willReturnMap([
			[7, 'alice', self::member('alice', 'manager')],
			[7, 'bob', null],
		]);
		$this->vaultKeys->method('pubkeyFor')->willReturn(base64_encode(random_bytes(32)));
		$out = $this->svc->addMember('alice', 7, ['uid' => 'bob'], null);
		$this->assertSame('pending', $out['status']);
	}

	/** MOMOS F-02: the group-link path gets the same uniform answer. */
	public function testLinkGroupForeignGidIsUniformUnknown(): void
	{
		$this->restrictToGroup = true;
		$this->groupIdsByUser = ['alice' => ['g1']];
		$this->collections->method('findById')->willReturn(self::coll());
		$this->members->method('findMember')->willReturnMap([
			[7, 'alice', self::member('alice', 'manager')],
		]);
		$this->groupManager->method('groupExists')->willReturn(true);
		$this->assertVaultError(
			fn () => $this->svc->linkGroup('alice', 7, ['gid' => 'foreign-gid'], null),
			'validation_failed',
			422,
		);
	}

	public function testExpiredMembershipGrantsNoRole(): void
	{
		$m = self::member('bob', 'manager', 'active', self::sealEnvelope());
		$m->setExpiresAt(new \DateTime('-1 hour', new \DateTimeZone('UTC')));
		$this->members->method('findMember')->willReturn($m);
		$this->assertNull($this->svc->effectiveRole(7, 'bob')); // lazy expiry gate (F11)
	}

	public function testExpireDueMembershipsFlagsRotation(): void
	{
		$coll = self::coll();
		$this->members->method('expireDue')->willReturn([7]);
		$this->collections->method('findById')->willReturn($coll);
		$n = $this->svc->expireDueMemberships(); // job flip path (VC-08)
		$this->assertSame(1, $n);
		$this->assertSame(1, $coll->getRotationPending());
	}

	public function testListAuditRequiresManager(): void
	{
		$this->collections->method('findById')->willReturn(self::coll());
		$this->members->method('findMember')->willReturn(self::member('carol', 'editor'));
		$this->assertVaultError(
			fn () => $this->svc->listAudit('carol', 7),
			'insufficient_role',
			403,
		);
	}

	public function testListAuditManagerSeesActivity(): void
	{
		$this->collections->method('findById')->willReturn(self::coll());
		$this->members->method('findMember')->willReturn(self::member('alice', 'manager'));
		$out = $this->svc->listAudit('alice', 7);
		$this->assertSame([], $out['activity']); // mocked audit mapper default
	}

	public function testAddMemberWithFutureExpiry(): void
	{
		$this->collections->method('findById')->willReturn(self::coll());
		$this->members->method('findMember')->willReturnMap([
			[7, 'alice', self::member('alice', 'manager')],
			[7, 'bob', null],
		]);
		$this->vaultKeys->method('pubkeyFor')->willReturn('pubkey-bob');
		$future = (new \DateTime('+14 days', new \DateTimeZone('UTC')))->format('c');
		$out = $this->svc->addMember('alice', 7, ['uid' => 'bob', 'expires_at' => $future], null);
		$this->assertNotNull($out['expires_at']);
	}

	public function testAddMemberRejectsPastExpiry(): void
	{
		$this->collections->method('findById')->willReturn(self::coll());
		$this->members->method('findMember')->willReturn(self::member('alice', 'manager'));
		$past = (new \DateTime('-1 day', new \DateTimeZone('UTC')))->format('c');
		$this->assertVaultError(
			fn () => $this->svc->addMember('alice', 7, ['uid' => 'bob', 'expires_at' => $past], null),
			'validation_failed',
			422,
		);
	}

	public function testAddMemberRequiresManager(): void
	{
		$this->collections->method('findById')->willReturn(self::coll());
		$this->members->method('findMember')->willReturn(self::member('carol', 'editor'));
		$this->assertVaultError(
			fn () => $this->svc->addMember('carol', 7, ['uid' => 'bob'], null),
			'insufficient_role',
			403,
		);
	}

	public function testSubmitWrapStaleKeyVersion409(): void
	{
		$this->collections->method('findById')->willReturn(self::coll(keyVersion: 2));
		$this->members->method('findMember')->willReturnMap([
			[7, 'alice', self::member('alice', 'editor')],
			[7, 'bob', self::member('bob', 'viewer', 'pending')],
		]);
		$this->assertVaultError(
			fn () => $this->svc->submitWrap('alice', 7, [
				'uid' => 'bob',
				'wrapped_ck' => self::sealEnvelope(),
				'key_version' => 1, // sealed against CK1, collection is on CK2
			], null),
			'key_version_conflict',
			409,
		);
	}

	public function testSubmitWrapPubkeyMissing404(): void
	{
		$this->collections->method('findById')->willReturn(self::coll());
		$this->members->method('findMember')->willReturnMap([
			[7, 'alice', self::member('alice', 'manager')],
			[7, 'bob', self::member('bob', 'viewer', 'pending')],
		]);
		$this->vaultKeys->method('pubkeyFor')->willReturn(null);
		$this->assertVaultError(
			fn () => $this->svc->submitWrap('alice', 7, [
				'uid' => 'bob',
				'wrapped_ck' => self::sealEnvelope(),
				'key_version' => 1,
			], null),
			'pubkey_not_found',
			404,
		);
	}

	public function testSubmitWrapThenAckActivates(): void
	{
		$alice = self::member('alice', 'manager');
		$bob = self::member('bob', 'viewer', 'pending');
		$this->collections->method('findById')->willReturn(self::coll());
		$this->members->method('findMember')->willReturnCallback(
			static fn (int $cid, string $uid): ?CollMemberEntity => $uid === 'alice' ? $alice : $bob,
		);
		$this->vaultKeys->method('pubkeyFor')->willReturn(base64_encode(random_bytes(32)));
		// Ack before any wrap → 409 wrap_not_ready (no partial access).
		$this->assertVaultError(fn () => $this->svc->ack('bob', 7, null), 'wrap_not_ready', 409);
		$row = $this->svc->submitWrap('alice', 7, [
			'uid' => 'bob',
			'wrapped_ck' => self::sealEnvelope(),
			'key_version' => 1,
		], null);
		$this->assertSame('pending', $row->getStatus()); // stays pending until ack
		$this->assertNotNull($row->getWrappedCk());
		$acked = $this->svc->ack('bob', 7, null);
		$this->assertSame('active', $acked->getStatus());
	}

	public function testRemoveLastManagerBlocked(): void
	{
		$this->collections->method('findById')->willReturn(self::coll());
		$this->members->method('findMember')->willReturn(self::member('alice', 'manager'));
		$this->members->method('countActiveManagers')->willReturn(0);
		$this->assertVaultError(
			fn () => $this->svc->removeMember('alice', 7, 'alice', null),
			'last_manager',
			409,
		);
	}

	public function testRemoveActiveMemberFlagsRotation(): void
	{
		$coll = self::coll();
		$this->collections->method('findById')->willReturn($coll);
		$this->members->method('findMember')->willReturnMap([
			[7, 'alice', self::member('alice', 'manager')],
			[7, 'bob', self::member('bob', 'viewer', 'active', self::sealEnvelope())],
		]);
		$this->members->method('countActiveManagers')->willReturn(1);
		$this->members->method('countActiveMembers')->willReturn(1); // alice remains
		$this->svc->removeMember('alice', 7, 'bob', null);
		$this->assertSame(1, $coll->getRotationPending());
	}

	public function testEffectiveRoleGroupElevation(): void
	{
		$link = new CollGroupEntity();
		$link->setCollectionId(7);
		$link->setGid('admins');
		$link->setRole('manager');
		$link->setCreatedAt(new \DateTime('now', new \DateTimeZone('UTC')));
		$this->groups->method('findLink')->willReturn($link);
		$group = $this->createMock(IGroup::class);
		$group->method('getGID')->willReturn('admins');
		$this->stubUserGroups = [$group];
		$this->members->method('findMember')->willReturn(self::member('bob', 'viewer'));
		$this->assertSame('manager', $this->svc->effectiveRole(7, 'bob'));
	}

	/** Manager-scoped visibility (agent grant listing) uses the effective role. */
	public function testManagedCollectionIdsFiltersToEffectiveManagers(): void
	{
		$this->members->method('findActiveCollectionIds')->willReturn([7, 8, 9]);
		$this->members->method('findMember')->willReturnCallback(
			static fn (int $cid, string $uid): CollMemberEntity => match ($cid) {
				7 => self::member($uid, 'manager'),
				8 => self::member($uid, 'viewer'),
				9 => self::member($uid, 'editor'),
			});
		$this->assertSame([7], $this->svc->managedCollectionIds('alice'));
	}

	public function testRotateIncompleteWraps422(): void
	{
		$this->collections->method('findById')->willReturn(self::coll());
		$this->members->method('findMember')->willReturn(self::member('alice', 'manager'));
		$this->members->method('findByCollection')->willReturn([
			self::member('alice', 'manager'),
			self::member('bob'),
		]);
		$this->items->method('findActiveItemIdsByCollection')->willReturn([self::ITEM_ID]);
		$this->assertVaultError(
			fn () => $this->svc->rotate('alice', 7, [
				'base_key_version' => 1,
				'wraps' => ['alice' => self::sealEnvelope()], // bob missing
				'item_wraps' => [self::ITEM_ID => self::aeadEnvelope(48)],
			], null),
			'rotation_incomplete',
			422,
		);
	}

	public function testRotateCommitsAtomically(): void
	{
		$coll = self::coll();
		$this->collections->method('findById')->willReturn($coll);
		$this->collections->method('lockCollection')->willReturnCallback(static fn (): null => null);
		$this->collections->method('updateKeyVersionCas')->willReturn(true);
		$this->members->method('findMember')->willReturn(self::member('alice', 'manager'));
		$aliceRow = self::member('alice', 'manager');
		$bobRow = self::member('bob');
		$this->members->method('findByCollection')->willReturn([$aliceRow, $bobRow]);
		$this->items->method('findActiveItemIdsByCollection')->willReturn([self::ITEM_ID]);
		$item = new ItemEntity();
		$item->setId(5);
		$item->setItemId(self::ITEM_ID);
		$item->setUid('alice');
		$item->setCollectionId(7);
		$this->items->method('findByCollectionAndItemId')->willReturn($item);
		$rewrapped = [];
		$this->items->method('updateWrappedCek')->willReturnCallback(
			function (int $id, string $env) use (&$rewrapped): void { $rewrapped[$id] = $env; },
		);
		$out = $this->svc->rotate('alice', 7, [
			'base_key_version' => 1,
			'wraps' => ['alice' => self::sealEnvelope(), 'bob' => self::sealEnvelope()],
			'item_wraps' => [self::ITEM_ID => self::aeadEnvelope(48)],
		], null);
		$this->assertSame(2, $out->getKeyVersion());
		$this->assertSame(0, $out->getRotationPending());
		$this->assertCount(1, $rewrapped);
		$this->assertNotNull($bobRow->getWrappedCk());
	}

	public function testRotateEditorForbidden403(): void
	{
		// Atlas Lens 2: rotation re-seals every member wrap with
		// server-unverifiable blobs — manager-only (PRODUCT-SPEC role
		// table), never editor.
		$this->collections->method('findById')->willReturn(self::coll());
		$this->members->method('findMember')->willReturn(self::member('alice', 'editor'));
		$this->assertVaultError(
			fn () => $this->svc->rotate('alice', 7, [
				'base_key_version' => 1,
				'wraps' => ['alice' => self::sealEnvelope()],
				'item_wraps' => [],
			], null),
			'insufficient_role',
			403,
		);
	}

	public function testRotateClearsPendingWraps(): void
	{
		// Atlas Lens 1: a pending wrap sealed against CK(n) must die with the
		// rotation, so a later ack can never activate an old-key seal.
		$this->collections->method('findById')->willReturn(self::coll());
		$this->collections->method('updateKeyVersionCas')->willReturn(true);
		$this->members->method('findMember')->willReturn(self::member('alice', 'manager'));
		$carolRow = self::member('bob', 'viewer', 'pending', self::sealEnvelope());
		$this->members->method('findByCollection')->willReturn([
			self::member('alice', 'manager'),
			$carolRow,
		]);
		$out = $this->svc->rotate('alice', 7, [
			'base_key_version' => 1,
			'wraps' => ['alice' => self::sealEnvelope()],
			'item_wraps' => [],
		], null);
		$this->assertSame(2, $out->getKeyVersion());
		$this->assertNull($carolRow->getWrappedCk());
		$this->assertSame(2, $carolRow->getVersion());
	}

	public function testSubmitWrapCasLoss409(): void
	{
		// Atlas Lens 1: losing the member CAS (e.g. rotation cleared the
		// pending wrap concurrently) surfaces 409, never a blind overwrite.
		$this->collections->method('findById')->willReturn(self::coll());
		$this->members->method('findMember')->willReturnMap([
			[7, 'alice', self::member('alice', 'editor')],
			[7, 'bob', self::member('bob', 'viewer', 'pending')],
		]);
		$this->vaultKeys->method('pubkeyFor')->willReturn('pk');
		$this->memberCasLoses = true;
		$this->assertVaultError(
			fn () => $this->svc->submitWrap('alice', 7, [
				'uid' => 'bob',
				'key_version' => 1,
				'wrapped_ck' => self::sealEnvelope(),
			], null),
			'key_version_conflict',
			409,
		);
	}

	public function testAckCasLoss409(): void
	{
		// Atlas Lens 1: ack losing the CAS to a concurrent removal must 409
		// member_conflict instead of resurrecting the removed row as active.
		$this->collections->method('findById')->willReturn(self::coll());
		$pendingRow = self::member('bob', 'viewer', 'pending', self::sealEnvelope());
		// Clone per read: the service mutates the entity it CAS-writes, and a
		// fresh DB read must still see the pre-write pending row.
		$this->members->method('findMember')->willReturnCallback(
			static function () use ($pendingRow): CollMemberEntity { return clone $pendingRow; }
		);
		$this->memberCasLoses = true;
		$this->assertVaultError(
			fn () => $this->svc->ack('bob', 7, null),
			'member_conflict',
			409,
		);
	}

	public function testItemCreateInCollectionRequiresEditor(): void
	{
		$collections = $this->createMock(CollectionService::class);
		$collections->method('assertActiveRole')->willThrowException(
			new VaultException('insufficient_role', 'Insufficient role for this collection', 403),
		);
		$svc = new ItemService(
			$this->items,
			$this->createMock(AuditService::class),
			$this->createMock(CursorService::class),
			null,
			$collections,
		);
		$this->assertVaultError(
			fn () => $svc->create('bob', [
				'item_id' => self::ITEM_ID,
				'ciphertext' => self::aeadEnvelope(),
				'wrapped_cek' => self::aeadEnvelope(48),
				'collection_id' => 7,
			], null),
			'insufficient_role',
			403,
		);
	}

	public function testUpdateWritesRevisionBeforeOverwrite(): void
	{
		$revisions = $this->createMock(ItemRevMapper::class);
		$saved = null;
		$revisions->method('saveRevision')->willReturnCallback(
			function (ItemRevEntity $r) use (&$saved): ItemRevEntity { $saved = $r; return $r; },
		);
		$item = new ItemEntity();
		$item->setId(9);
		$item->setItemId(self::ITEM_ID);
		$item->setUid('alice');
		$item->setCollectionId(null);
		$item->setVersion(2);
		$item->setCiphertext(self::aeadEnvelope());
		$item->setWrappedCek(self::aeadEnvelope(48));
		$item->setTombstone(0);
		$item->setCreatedAt(new \DateTime('now', new \DateTimeZone('UTC')));
		$item->setUpdatedAt(new \DateTime('now', new \DateTimeZone('UTC')));
		$oldCipher = $item->getCiphertext();
		$this->items->method('findByUidAndItemId')->willReturn($item);
		$this->items->method('updateCas')->willReturn(true);
		$svc = new ItemService(
			$this->items,
			$this->createMock(AuditService::class),
			$this->createMock(CursorService::class),
			null,
			null,
			$revisions,
		);
		$svc->update('alice', self::ITEM_ID, [
			'base_version' => 2,
			'ciphertext' => self::aeadEnvelope(),
		], null);
		$this->assertInstanceOf(ItemRevEntity::class, $saved);
		$this->assertSame($oldCipher, $saved->getCiphertext());
		$this->assertSame(2, $saved->getVersion());
	}
}
