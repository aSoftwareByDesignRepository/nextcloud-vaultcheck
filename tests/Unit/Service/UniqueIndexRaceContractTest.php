<?php

declare(strict_types=1);

namespace OCA\VaultCheck\Tests\Unit\Service;

use OCA\VaultCheck\Db\ClaimEntity;
use OCA\VaultCheck\Db\ClaimMapper;
use OCA\VaultCheck\Db\CollectionEntity;
use OCA\VaultCheck\Db\CollectionMapper;
use OCA\VaultCheck\Db\CollGroupMapper;
use OCA\VaultCheck\Db\CollMemberEntity;
use OCA\VaultCheck\Db\CollMemberMapper;
use OCA\VaultCheck\Db\ItemEntity;
use OCA\VaultCheck\Db\ItemMapper;
use OCA\VaultCheck\Db\VaultEntity;
use OCA\VaultCheck\Db\VaultMapper;
use OCA\VaultCheck\Exception\VaultException;
use OCA\VaultCheck\Service\AuditService;
use OCA\VaultCheck\Service\ClaimService;
use OCA\VaultCheck\Service\CollectionService;
use OCA\VaultCheck\Service\CursorService;
use OCA\VaultCheck\Service\ItemService;
use OCA\VaultCheck\Service\VaultKeyService;
use OCA\VaultCheck\Support\UniqueConflict;
use OCP\DB\Exception as DbException;
use OCP\DB\IResult;
use OCP\DB\QueryBuilder\IExpressionBuilder;
use OCP\DB\QueryBuilder\IQueryBuilder;
use OCP\IConfig;
use OCP\IDBConnection;
use OCP\ICache;
use OCP\IGroupManager;
use OCP\IUser;
use OCP\IUserManager;
use Psr\Log\NullLogger;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;

/**
 * Focused contracts for the losing side of unique-index write races:
 * natural-key creates adopt/replay the winner, while every non-unique
 * database failure propagates instead of being swallowed as a replay.
 */
final class UniqueIndexRaceContractTest extends TestCase
{
	private function dbException(int $reason): DbException
	{
		return new class($reason) extends DbException {
			public function __construct(private readonly int $reasonValue)
			{
				parent::__construct('database write failed');
			}

			public function getReason(): ?int
			{
				return $this->reasonValue;
			}
		};
	}

	private function uniqueViolation(): DbException
	{
		return $this->dbException(DbException::REASON_UNIQUE_CONSTRAINT_VIOLATION);
	}

	private static function envelope(string $plain = 'ciphertext'): string
	{
		return (string)json_encode([
			'v' => 1,
			'alg' => VaultKeyService::ENVELOPE_ALG,
			'n' => base64_encode(random_bytes(24)),
			'c' => base64_encode(str_pad($plain, 32, "\0") . random_bytes(16)),
		]);
	}

	public function testUniqueConflictDetectorWalksPreviousChain(): void
	{
		$wrapped = new \RuntimeException('wrapper', 0, $this->uniqueViolation());
		self::assertTrue(UniqueConflict::isUniqueConstraintViolation($wrapped));
		self::assertFalse(UniqueConflict::isUniqueConstraintViolation(
			$this->dbException(DbException::REASON_DEADLOCK),
		));
		self::assertFalse(UniqueConflict::isUniqueConstraintViolation(new \RuntimeException('plain')));
	}

	public function testItemCreateUniqueCollisionReplaysWinner(): void
	{
		$itemId = '11111111-2222-4333-8444-555555555555';
		$winner = new ItemEntity();
		$winner->setId(77);
		$winner->setItemId($itemId);
		$winner->setUid('alice');
		$winner->setVersion(4);

		$items = $this->createMock(ItemMapper::class);
		$items->method('transaction')->willReturnCallback(static fn (callable $fn): mixed => $fn());
		$items->method('findByUidAndItemId')->willReturnOnConsecutiveCalls(null, $winner);
		$items->method('countActiveByUid')->willReturn(0);
		$items->method('insert')->willThrowException($this->uniqueViolation());
		$config = $this->createMock(IConfig::class);
		$config->method('getSystemValueString')->willReturn('test-secret');
		$svc = new ItemService($items, $this->createMock(AuditService::class), new CursorService($config));

		$result = $svc->create('alice', [
			'item_id' => $itemId,
			'ciphertext' => self::envelope(),
			'wrapped_cek' => self::envelope('cek'),
		], null);

		self::assertTrue($result['replayed']);
		self::assertSame($winner, $result['item']);
	}

	public function testItemCreateNonUniqueDatabaseFailurePropagates(): void
	{
		$itemId = '11111111-2222-4333-8444-555555555555';
		$failure = new \RuntimeException('disk write failed');
		$items = $this->createMock(ItemMapper::class);
		$items->method('transaction')->willReturnCallback(static fn (callable $fn): mixed => $fn());
		$items->method('findByUidAndItemId')->willReturn(null);
		$items->method('countActiveByUid')->willReturn(0);
		$items->method('insert')->willThrowException($failure);
		$config = $this->createMock(IConfig::class);
		$config->method('getSystemValueString')->willReturn('test-secret');
		$svc = new ItemService($items, $this->createMock(AuditService::class), new CursorService($config));

		$this->expectExceptionObject($failure);
		$svc->create('alice', [
			'item_id' => $itemId,
			'ciphertext' => self::envelope(),
			'wrapped_cek' => self::envelope('cek'),
		], null);
	}

	public function testVaultInitUniqueCollisionBecomesStable409(): void
	{
		$winner = new VaultEntity();
		$winner->setUid('alice');
		$vaults = $this->createMock(VaultMapper::class);
		$vaults->method('findByUid')->willReturnOnConsecutiveCalls(null, $winner);
		$vaults->method('insert')->willThrowException($this->uniqueViolation());
		$svc = new VaultKeyService(
			$vaults,
			$this->createMock(\OCA\VaultCheck\Db\UnlockMapper::class),
			$this->createMock(AuditService::class),
		);

		try {
			$svc->init('alice', $this->vaultInitParams(), null);
			self::fail('expected vault_exists');
		} catch (VaultException $e) {
			self::assertSame('vault_exists', $e->getErrorCode());
			self::assertSame(409, $e->getStatus());
		}
	}

	public function testVaultInitNonUniqueDatabaseFailurePropagates(): void
	{
		$failure = new \RuntimeException('connection dropped');
		$vaults = $this->createMock(VaultMapper::class);
		$vaults->method('findByUid')->willReturn(null);
		$vaults->method('insert')->willThrowException($failure);
		$svc = new VaultKeyService(
			$vaults,
			$this->createMock(\OCA\VaultCheck\Db\UnlockMapper::class),
			$this->createMock(AuditService::class),
		);

		$this->expectExceptionObject($failure);
		$svc->init('alice', $this->vaultInitParams(), null);
	}

	public function testClaimCreateUniqueIdemCollisionReplaysWinner(): void
	{
		$claimId = hash('sha256', 'claim-id-material');
		$winner = new ClaimEntity();
		$winner->setId(91);
		$winner->setUid('alice');
		$winner->setClaimHash(ClaimService::hashClaimId($claimId));
		$winner->setExpiresAt(new \DateTime('+1 hour', new \DateTimeZone('UTC')));

		$claims = $this->createMock(ClaimMapper::class);
		$claims->method('findByIdemKey')->willReturnOnConsecutiveCalls(null, $winner);
		$claims->method('countRecentByUid')->willReturn(0);
		$claims->method('insert')->willThrowException($this->uniqueViolation());
		$items = $this->createMock(ItemMapper::class);
		$items->method('transaction')->willReturnCallback(static fn (callable $fn): mixed => $fn());
		$svc = new ClaimService(
			$claims,
			$items,
			$this->createMock(CollectionService::class),
			$this->createMock(AuditService::class),
			$this->createMock(ICache::class),
			null,
		);

		$result = $svc->createClaim('alice', [
			'payload_kind' => 'text',
			'ciphertext' => self::envelope(),
			'sealed_cek' => self::envelope('cek'),
			'no_passphrase' => true,
			'claim_id' => $claimId,
			'idempotency_key' => 'race-key',
		], null);

		self::assertTrue($result['replayed']);
		self::assertSame($winner, $result['claim']);
		self::assertSame($claimId, $result['claim_id']);
	}

	public function testCollectionMemberInsertCollisionAdoptsEquivalentWinner(): void
	{
		$coll = new CollectionEntity();
		$coll->setId(7);
		$coll->setTombstone(0);
		$manager = $this->memberRow(7, 'alice', 'manager', 'active');
		$winner = $this->memberRow(7, 'bob', 'viewer', 'pending');
		$targetLookups = 0;

		$members = $this->createMock(CollMemberMapper::class);
		$members->method('findMember')->willReturnCallback(
			static function (int $collectionId, string $uid) use ($manager, $winner, &$targetLookups): ?CollMemberEntity {
				if ($uid === 'alice') {
					return $manager;
				}
				if ($uid === 'bob') {
					$targetLookups++;
					return $targetLookups === 1 ? null : $winner;
				}
				return null;
			},
		);
		$members->method('insert')->willThrowException($this->uniqueViolation());
		$collections = $this->createMock(CollectionMapper::class);
		$collections->method('findById')->willReturn($coll);
		$items = $this->createMock(ItemMapper::class);
		$items->method('transaction')->willReturnCallback(static fn (callable $fn): mixed => $fn());
		$userManager = $this->createMock(IUserManager::class);
		$userManager->method('get')->willReturnCallback(
			function (?string $uid): ?IUser {
				if ($uid === null || $uid === '') {
					return null;
				}
				$user = $this->createMock(IUser::class);
				$user->method('getUID')->willReturn($uid);
				$user->method('getDisplayName')->willReturn($uid);
				return $user;
			},
		);
		$groupManager = $this->createMock(IGroupManager::class);
		$groupManager->method('getUserGroups')->willReturn([]);
		$vaultKeys = $this->createMock(VaultKeyService::class);
		$vaultKeys->method('pubkeyFor')->willReturn(base64_encode(random_bytes(32)));

		$svc = new CollectionService(
			$collections,
			$members,
			$this->createMock(CollGroupMapper::class),
			$items,
			$this->createMock(AuditService::class),
			$vaultKeys,
			$userManager,
			$groupManager,
			$this->createMock(IConfig::class),
			new NullLogger(),
		);
		$out = $svc->addMember('alice', 7, ['uid' => 'bob', 'role' => 'viewer'], null);
		self::assertSame('bob', $out['uid']);
		self::assertSame('pending', $out['status']);
	}

	public function testNextSyncSeqUniqueFirstAllocationConvergesToWinner(): void
	{
		[$mapper, $statementCalls] = $this->mapperWithSyncCounterRace($this->uniqueViolation());
		self::assertSame(1, $mapper->nextSyncSeq());
		self::assertSame(2, $statementCalls[0], 'first insert collides, then winner row is incremented');
	}

	public function testNextSyncSeqNonUniqueInsertFailurePropagates(): void
	{
		$failure = new \RuntimeException('counter table missing');
		[$mapper] = $this->mapperWithSyncCounterRace($failure);
		$this->expectExceptionObject($failure);
		$mapper->nextSyncSeq();
	}

	/** @return array{0:ItemMapper,1:array<int>} */
	private function mapperWithSyncCounterRace(\Throwable $insertFailure): array
	{
		$db = $this->createMock(IDBConnection::class);
		$qb = $this->createMock(IQueryBuilder::class);
		$expr = $this->createMock(IExpressionBuilder::class);
		$expr->method('eq')->willReturn('eq-expression');
		$qb->method('expr')->willReturn($expr);
		foreach (['select', 'from', 'where', 'insert', 'values', 'update', 'set'] as $method) {
			$qb->method($method)->willReturnSelf();
		}
		$qb->method('createNamedParameter')->willReturn('named-parameter');

		$empty = $this->createMock(IResult::class);
		$empty->method('fetch')->willReturn(false);
		$winner = $this->createMock(IResult::class);
		$winner->method('fetch')->willReturn(['seq' => 0]);
		$qb->method('executeQuery')->willReturnOnConsecutiveCalls($empty, $winner);

		$calls = 0;
		$qb->method('executeStatement')->willReturnCallback(
			function () use (&$calls, $insertFailure): int {
				$calls++;
				if ($calls === 1) {
					throw $insertFailure;
				}
				return 1;
			},
		);
		$db->method('getQueryBuilder')->willReturn($qb);
		$db->method('getDatabaseProvider')->willReturn(IDBConnection::PLATFORM_SQLITE);
		return [new ItemMapper($db), [&$calls]];
	}

	private function memberRow(int $collectionId, string $uid, string $role, string $status): CollMemberEntity
	{
		$row = new CollMemberEntity();
		$row->setCollectionId($collectionId);
		$row->setUid($uid);
		$row->setRole($role);
		$row->setStatus($status);
		$row->setSource('direct');
		$row->setAddedBy('alice');
		$row->setWrappedCk(null);
		$row->setExpiresAt(null);
		$row->setVersion(1);
		$row->setCreatedAt(new \DateTime('now', new \DateTimeZone('UTC')));
		$row->setUpdatedAt(new \DateTime('now', new \DateTimeZone('UTC')));
		return $row;
	}

	/** @return array<string,mixed> */
	private function vaultInitParams(): array
	{
		return [
			'salt' => base64_encode(random_bytes(32)),
			'salt2' => base64_encode(random_bytes(32)),
			'pubkey' => base64_encode(random_bytes(32)),
			'wrapped_vmk_pass' => self::envelope('vmk'),
			'wrapped_vmk_recovery' => self::envelope('vmk'),
			'wrapped_sk' => self::envelope('sk'),
			'kdf' => ['algo' => 'argon2id', 'm' => 65536, 't' => 3, 'p' => 1, 'outLen' => 32],
		];
	}
}
