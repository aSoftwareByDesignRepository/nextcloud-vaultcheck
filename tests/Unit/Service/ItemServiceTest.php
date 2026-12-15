<?php

declare(strict_types=1);

namespace OCA\VaultCheck\Tests\Unit\Service;

use OCA\VaultCheck\Db\ItemEntity;
use OCA\VaultCheck\Db\ItemMapper;
use OCA\VaultCheck\Db\VaultEntity;
use OCA\VaultCheck\Exception\MobileGateException;
use OCA\VaultCheck\Exception\VaultException;
use OCA\VaultCheck\Service\AuditService;
use OCA\VaultCheck\Service\CollectionSeatGate;
use OCA\VaultCheck\Service\CollectionService;
use OCA\VaultCheck\Service\CursorService;
use OCA\VaultCheck\Service\ItemService;
use OCA\VaultCheck\Service\LicenseService;
use OCA\VaultCheck\Service\VaultKeyService;
use OCP\AppFramework\Utility\ITimeFactory;
use OCP\IConfig;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;

final class ItemServiceTest extends TestCase
{
	/** Canonical UUIDv4 (ADV-04 intake) used by every item test. */
	private const ITEM_ID = '11111111-2222-4333-8444-555555555555';

	private ItemMapper&MockObject $items;
	private ItemService $svc;
	private bool $casOk = true;
	/** @var list<bool> queued updateCas results, consumed before $casOk */
	private array $casQueue = [];

	protected function setUp(): void
	{
		$this->items = $this->createMock(ItemMapper::class);
		$config = $this->createMock(IConfig::class);
		$config->method('getSystemValueString')->willReturnCallback(
			static fn (string $key, string $default = ''): string => $key === 'secret' ? 'test-secret' : $default,
		);
		$this->items->method('insert')->willReturnCallback(
			function (ItemEntity $e) {
				$e->setId(42);
				return $e;
			},
		);
		// CAS persistence is the only write path (no unguarded ->update()).
		$this->items->method('updateCas')->willReturnCallback(
			fn (): bool => $this->casQueue !== [] ? array_shift($this->casQueue) : $this->casOk,
		);
		// ADV-17a: the transaction wrapper just executes the closure.
		$this->items->method('transaction')->willReturnCallback(
			static fn (callable $fn): mixed => $fn(),
		);
		$this->items->method('lockUserVault')->willReturnCallback(static fn (): null => null);
		$this->svc = new ItemService(
			$this->items,
			$this->createMock(AuditService::class),
			new CursorService($config),
		);
	}

	private function envelope(string $plain = 'ciphertext'): string
	{
		// Pad to a 32-byte plaintext so the decoded ciphertext is exactly
		// 48 B (32 B key + 16 B tag) — ADV-07 exact-length for wrapped_cek.
		return (string)json_encode([
			'v' => 1,
			'alg' => 'xchacha20poly1305-ietf',
			'n' => base64_encode(random_bytes(24)),
			'c' => base64_encode(str_pad($plain, 32, "\0") . random_bytes(16)),
		]);
	}

	/** @return array<string,mixed> */
	private function createParams(array $overrides = []): array
	{
		return array_merge([
			'item_id' => self::ITEM_ID,
			'ciphertext' => $this->envelope(),
			'wrapped_cek' => $this->envelope('cek'),
		], $overrides);
	}

	private function itemEntity(string $itemId = self::ITEM_ID, int $version = 1, int $tombstone = 0): ItemEntity
	{
		$e = new ItemEntity();
		$e->setId(7);
		$e->setItemId($itemId);
		$e->setUid('alice');
		$e->setVersion($version);
		$e->setCiphertext($this->envelope());
		$e->setWrappedCek($this->envelope('cek'));
		$e->setTombstone($tombstone);
		$e->setCreatedAt(new \DateTime('now', new \DateTimeZone('UTC')));
		$e->setUpdatedAt(new \DateTime('now', new \DateTimeZone('UTC')));
		return $e;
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

	public function testCreateSuccess(): void
	{
		$this->items->method('findByUidAndItemId')->willReturn(null);
		$this->items->method('countActiveByUid')->willReturn(3);
		$result = $this->svc->create('alice', $this->createParams(), null);
		$this->assertFalse($result['replayed']);
		$this->assertSame(1, $result['item']->getVersion());
		$this->assertSame(self::ITEM_ID, $result['item']->getItemId());
	}

	public function testCreateReplayIsIdempotent(): void
	{
		$existing = $this->itemEntity(version: 5);
		$this->items->method('findByUidAndItemId')->willReturn($existing);
		$this->items->expects($this->never())->method('insert');
		$result = $this->svc->create('alice', $this->createParams(), null);
		$this->assertTrue($result['replayed']);
		$this->assertSame(5, $result['item']->getVersion());
	}

	public function testCreateQuotaExceeded(): void
	{
		$this->items->method('findByUidAndItemId')->willReturn(null);
		$this->items->method('countActiveByUid')->willReturn(ItemService::QUOTA_ITEMS);
		$this->items->expects($this->never())->method('insert');
		$this->assertVaultError(
			fn () => $this->svc->create('alice', $this->createParams(), null),
			'quota_exceeded',
			429,
		);
	}

	public function testCreateItemTooLarge(): void
	{
		$big = $this->envelope(str_repeat('A', 70000));
		$this->assertVaultError(
			fn () => $this->svc->create('alice', $this->createParams(['ciphertext' => $big]), null),
			'item_too_large',
			413,
		);
	}

	public function testCreateInvalidEnvelopeRejected(): void
	{
		$this->assertVaultError(
			fn () => $this->svc->create('alice', $this->createParams(['ciphertext' => '{}']), null),
			'validation_failed',
			422,
		);
	}

	public function testUpdateCasConflict409(): void
	{
		$this->items->method('findByUidAndItemId')->willReturn($this->itemEntity(version: 2));
		$this->assertVaultError(
			fn () => $this->svc->update('alice', self::ITEM_ID, [
				'base_version' => 1,
				'ciphertext' => $this->envelope(),
			], null),
			'version_conflict',
			409,
		);
	}

	public function testUpdateSuccessBumpsVersion(): void
	{
		// Persistence is CAS-only — the unguarded QBMapper::update() path
		// (which let the loser silently overwrite) must never be used.
		$this->items->expects($this->never())->method('update');
		$this->items->method('findByUidAndItemId')->willReturn($this->itemEntity(version: 2));
		$item = $this->svc->update('alice', self::ITEM_ID, [
			'base_version' => 2,
			'ciphertext' => $this->envelope('new'),
		], null);
		$this->assertSame(3, $item->getVersion());
	}

	public function testForeignIdUniform404(): void
	{
		$this->items->method('findByUidAndItemId')->willReturn(null);
		$this->assertVaultError(
			fn () => $this->svc->update('bob', self::ITEM_ID, ['base_version' => 1], null),
			'not_found',
			404,
		);
		$this->assertVaultError(
			fn () => $this->svc->delete('bob', self::ITEM_ID, null),
			'not_found',
			404,
		);
	}

	public function testDeleteWritesTombstone(): void
	{
		$this->items->method('findByUidAndItemId')->willReturn($this->itemEntity(version: 2));
		$item = $this->svc->delete('alice', self::ITEM_ID, null);
		$this->assertSame(1, $item->getTombstone());
		$this->assertNotNull($item->getDeletedAt());
		$this->assertSame(3, $item->getVersion());
	}

	public function testDeleteAlreadyTombstonedIsIdempotent(): void
	{
		$this->items->method('findByUidAndItemId')->willReturn($this->itemEntity(version: 3, tombstone: 1));
		$this->items->expects($this->never())->method('updateCas');
		$item = $this->svc->delete('alice', self::ITEM_ID, null);
		$this->assertSame(3, $item->getVersion());
	}

	public function testListForgedCursorSyncReset(): void
	{
		$this->items->method('findAllVisible')->willReturn([$this->itemEntity()]);
		$result = $this->svc->list('alice', 'forged.token');
		$this->assertTrue($result['sync_reset']);
		$this->assertCount(1, $result['items']);
		$this->assertNotNull($result['next_cursor']);
	}

	public function testListValidCursorDelta(): void
	{
		$config = $this->createMock(IConfig::class);
		$config->method('getSystemValueString')->willReturnCallback(
			static fn (string $key, string $default = ''): string => $key === 'secret' ? 'test-secret' : $default,
		);
		$cursor = (new CursorService($config))->encode('alice', 7);
		$this->items->method('findVisibleSince')->willReturn([]);
		$result = $this->svc->list('alice', $cursor);
		$this->assertFalse($result['sync_reset']);
		$this->assertSame([], $result['items']);
		$this->assertSame($cursor, $result['next_cursor']);
	}

	public function testUpdateCasLoser409(): void
	{
		// Atomic CAS: zero affected rows (concurrent writer won) → 409.
		$this->casOk = false;
		$this->items->method('findByUidAndItemId')->willReturn($this->itemEntity(version: 2));
		$this->assertVaultError(
			fn () => $this->svc->update('alice', self::ITEM_ID, [
				'base_version' => 2,
				'ciphertext' => $this->envelope('new'),
			], null),
			'version_conflict',
			409,
		);
	}

	public function testUpdateOnTombstonedItem404(): void
	{
		// ADV-17b: a PUT against a tombstone is indistinguishable from a
		// missing/foreign id.
		$this->items->method('findByUidAndItemId')->willReturn($this->itemEntity(version: 3, tombstone: 1));
		$this->assertVaultError(
			fn () => $this->svc->update('alice', self::ITEM_ID, [
				'base_version' => 3,
				'ciphertext' => $this->envelope('new'),
			], null),
			'not_found',
			404,
		);
	}

	public function testCreateReplayOnTombstonedIdReturnsRowUnchanged(): void
	{
		// ADV-17b: idempotent replay on a tombstoned id returns the
		// tombstoned row as-is — no resurrection, no version bump.
		$tombstone = $this->itemEntity(version: 3, tombstone: 1);
		$this->items->method('findByUidAndItemId')->willReturn($tombstone);
		$this->items->expects($this->never())->method('insert');
		$this->items->expects($this->never())->method('updateCas');
		$result = $this->svc->create('alice', $this->createParams(), null);
		$this->assertTrue($result['replayed']);
		$this->assertSame(3, $result['item']->getVersion());
		$this->assertSame(1, $result['item']->getTombstone());
	}

	public function testNonUuidItemIdRejected(): void
	{
		// ADV-04: only canonical UUIDv4 is accepted at intake.
		$badIds = [
			'item-1',
			'1234/5678',
			"abc\u{00e9}def",
			'11111111-2222-5333-8444-555555555555', // version nibble 5, not 4
			'11111111-2222-4333-1444-555555555555', // variant nibble 1, not [89ab]
			'',
		];
		foreach ($badIds as $badId) {
			$this->assertVaultError(
				fn () => $this->svc->create('alice', $this->createParams(['item_id' => $badId]), null),
				'validation_failed',
				422,
			);
		}
	}

	public function testCreateWrappedCekWrongLengthRejected(): void
	{
		// ADV-07: wrapped_cek is exactly 48 decoded bytes (32 B CEK + tag).
		$short = (string)json_encode([
			'v' => 1,
			'alg' => 'xchacha20poly1305-ietf',
			'n' => base64_encode(random_bytes(24)),
			'c' => base64_encode(random_bytes(47)),
		]);
		$this->assertVaultError(
			fn () => $this->svc->create('alice', $this->createParams(['wrapped_cek' => $short]), null),
			'validation_failed',
			422,
		);
	}

	public function testDeleteCasRetryOnceSucceeds(): void
	{
		// First CAS loses to a concurrent PUT (version bumped); the reload
		// + single CAS retry against the fresh version wins.
		$this->casQueue = [false, true];
		$first = $this->itemEntity(version: 2);
		$fresh = $this->itemEntity(version: 3);
		$calls = 0;
		$this->items->method('findByUidAndItemId')->willReturnCallback(
			function () use (&$calls, $first, $fresh) {
				$calls++;
				return $calls === 1 ? $first : $fresh;
			},
		);
		$item = $this->svc->delete('alice', self::ITEM_ID, null);
		$this->assertSame(1, $item->getTombstone());
		$this->assertSame(4, $item->getVersion());
		$this->assertSame(2, $calls);
	}

	public function testDeleteCasSecondFailure409(): void
	{
		// Both the initial CAS and the single retry lose → 409.
		$this->casQueue = [false, false];
		$first = $this->itemEntity(version: 2);
		$fresh = $this->itemEntity(version: 3);
		$calls = 0;
		$this->items->method('findByUidAndItemId')->willReturnCallback(
			function () use (&$calls, $first, $fresh) {
				$calls++;
				return $calls === 1 ? $first : $fresh;
			},
		);
		$this->assertVaultError(
			fn () => $this->svc->delete('alice', self::ITEM_ID, null),
			'version_conflict',
			409,
		);
	}

	/** @return array{0:ItemService,1:VaultKeyService&MockObject} */
	private function lockedService(bool $keyVerified): array
	{
		$vaultKeys = $this->createMock(VaultKeyService::class);
		$locked = new VaultEntity();
		$locked->setLockdownAt(new \DateTime('now', new \DateTimeZone('UTC')));
		$vaultKeys->method('getVault')->willReturn($locked);
		$vaultKeys->method('isKeyVerified')->willReturn($keyVerified);
		$config = $this->createMock(IConfig::class);
		$svc = new ItemService($this->items, $this->createMock(AuditService::class), new CursorService($config), $vaultKeys);
		return [$svc, $vaultKeys];
	}

	public function testLockdownBlocksMutationWithoutKeyProof(): void
	{
		[$svc] = $this->lockedService(false);
		$this->items->expects($this->never())->method('insert');
		$this->assertVaultError(
			fn () => $svc->create('alice', $this->createParams(), null, 'sess-1'),
			'lockdown_active',
			403,
		);
		// Reads keep serving ciphertext during lockdown.
		$this->items->method('findAllVisible')->willReturn([$this->itemEntity()]);
		$result = $svc->list('alice', null);
		$this->assertCount(1, $result['items']);
	}

	public function testLockdownAllowsMutationWhenKeyVerified(): void
	{
		[$svc] = $this->lockedService(true);
		$this->items->method('findByUidAndItemId')->willReturn(null);
		$this->items->method('countActiveByUid')->willReturn(0);
		$result = $svc->create('alice', $this->createParams(), null, 'sess-1');
		$this->assertFalse($result['replayed']);
	}

	// ── VC-20.1 collection seat gate ────────────────────────────────────

	/**
	 * Real gate over mocked license/config/time so these tests exercise
	 * the actual wire contract, not a stubbed twin of it.
	 *
	 * @param array<string,string> $initialUserValues
	 */
	private function seatGate(bool $seated, int $graceUntil = 0, array $initialUserValues = []): CollectionSeatGate
	{
		$license = $this->createMock(LicenseService::class);
		if (!$seated) {
			$license->method('assertMobileAccess')->willThrowException(
				new MobileGateException('seat_required'),
			);
		}
		$config = $this->createMock(IConfig::class);
		$config->method('getAppValue')->willReturnCallback(
			static fn (string $app, string $key, string $default = ''): string => $key === 'coll_gate_grace_until' ? (string)$graceUntil : $default,
		);
		$config->method('getUserValue')->willReturnCallback(
			static fn (string $uid, string $app, string $key, string $default = ''): string => $initialUserValues[$key] ?? $default,
		);
		$time = $this->createMock(ITimeFactory::class);
		$time->method('getTime')->willReturn(1_800_000_000);
		return new CollectionSeatGate($license, $config, $time);
	}

	private function memberCollections(): CollectionService&MockObject
	{
		$collections = $this->createMock(CollectionService::class);
		$collections->method('activeCollectionIds')->willReturn([5]);
		return $collections;
	}

	private function cursorService(): CursorService
	{
		$config = $this->createMock(IConfig::class);
		$config->method('getSystemValueString')->willReturnCallback(
			static fn (string $key, string $default = ''): string => $key === 'secret' ? 'test-secret' : $default,
		);
		return new CursorService($config);
	}

	public function testListWithholdsCollectionRowsForUnseatedMember(): void
	{
		$personal = $this->itemEntity();
		$personal->setSyncSeq(3);
		$shared = $this->itemEntity('aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa');
		$shared->setCollectionId(5);
		$shared->setSyncSeq(9);
		$this->items->method('findAllVisible')->willReturn([$personal, $shared]);
		$svc = new ItemService(
			$this->items,
			$this->createMock(AuditService::class),
			$this->cursorService(),
			null,
			$this->memberCollections(),
			null,
			$this->seatGate(false),
		);
		$result = $svc->list('alice', null);
		$this->assertCount(1, $result['items']);
		$this->assertSame(self::ITEM_ID, $result['items'][0]->getItemId());
		$this->assertSame(1, $result['seat']['withheld']);
		$this->assertFalse($result['seat']['has_seat']);
		$this->assertTrue($result['seat']['requires_seat']);
		// The watermark anchors past the withheld row (seq 9 > 3): withheld
		// rows are consumed by the cursor, not re-fetched every delta.
		$decoded = $this->cursorService()->decode($result['next_cursor'], 'alice');
		$this->assertSame(9, $decoded['seq']);
	}

	public function testListServesCollectionRowsWhenSeated(): void
	{
		$shared = $this->itemEntity('aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa');
		$shared->setCollectionId(5);
		$shared->setSyncSeq(9);
		$this->items->method('findAllVisible')->willReturn([$this->itemEntity(), $shared]);
		$svc = new ItemService(
			$this->items,
			$this->createMock(AuditService::class),
			$this->cursorService(),
			null,
			$this->memberCollections(),
			null,
			$this->seatGate(true),
		);
		$result = $svc->list('alice', null);
		$this->assertCount(2, $result['items']);
		$this->assertSame(0, $result['seat']['withheld']);
		$this->assertTrue($result['seat']['has_seat']);
	}

	public function testListSeatGrantForcesSyncReset(): void
	{
		// Previously observed gated ('0'), now seated → one forced reset so
		// clients repull the rows the watermark silently consumed before.
		$this->items->method('findAllVisible')->willReturn([]);
		$svc = new ItemService(
			$this->items,
			$this->createMock(AuditService::class),
			$this->cursorService(),
			null,
			$this->memberCollections(),
			null,
			$this->seatGate(true, 0, ['coll_gate_allowed' => '0']),
		);
		$result = $svc->list('alice', null);
		$this->assertTrue($result['sync_reset']);
	}

	public function testCreateIntoCollectionWithoutSeatRejected(): void
	{
		$collections = $this->memberCollections();
		$collections->method('assertActiveRole')->willReturn(['collection' => null, 'member' => null, 'role' => 'editor']);
		$svc = new ItemService(
			$this->items,
			$this->createMock(AuditService::class),
			$this->cursorService(),
			null,
			$collections,
			null,
			$this->seatGate(false),
		);
		$this->assertVaultError(
			fn () => $svc->create('bob', [
				'item_id' => self::ITEM_ID,
				'ciphertext' => $this->envelope(),
				'wrapped_cek' => $this->envelope('cek'),
				'collection_id' => 7,
			], null),
			'seat_required',
			403,
		);
	}

	public function testMoveIntoCollectionWithoutSeatRejected(): void
	{
		$this->items->method('findByUidAndItemId')->willReturn($this->itemEntity(version: 2));
		$collections = $this->memberCollections();
		$collections->method('assertActiveRole')->willReturn(['collection' => null, 'member' => null, 'role' => 'editor']);
		$svc = new ItemService(
			$this->items,
			$this->createMock(AuditService::class),
			$this->cursorService(),
			null,
			$collections,
			null,
			$this->seatGate(false),
		);
		$this->assertVaultError(
			fn () => $svc->update('alice', self::ITEM_ID, [
				'base_version' => 2,
				'collection_id' => 7,
				'wrapped_cek' => $this->envelope('cek'),
			], null),
			'seat_required',
			403,
		);
	}

	public function testCollectionItemResolveUnseatedIsUniform404(): void
	{
		// An unseated member touching a shared row (update, delete,
		// revisions) gets the same not_found as a non-member — the gate
		// must not become an existence oracle.
		$shared = $this->itemEntity(version: 2);
		$shared->setCollectionId(5);
		$this->items->method('findByUidAndItemId')->willReturn(null);
		$this->items->method('findByCollectionAndItemId')->willReturn($shared);
		$collections = $this->memberCollections();
		$collections->method('effectiveRole')->willReturn('editor');
		$svc = new ItemService(
			$this->items,
			$this->createMock(AuditService::class),
			$this->cursorService(),
			null,
			$collections,
			null,
			$this->seatGate(false),
		);
		$this->assertVaultError(
			fn () => $svc->update('alice', self::ITEM_ID, [
				'base_version' => 2,
				'ciphertext' => $this->envelope('new'),
			], null),
			'not_found',
			404,
		);
	}
}
