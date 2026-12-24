<?php

declare(strict_types=1);

namespace OCA\VaultCheck\Tests\Unit\Service;

use OCA\VaultCheck\Db\ClaimEntity;
use OCA\VaultCheck\Db\ClaimMapper;
use OCA\VaultCheck\Db\ItemEntity;
use OCA\VaultCheck\Db\ItemMapper;
use OCA\VaultCheck\Db\VaultEntity;
use OCA\VaultCheck\Exception\VaultException;
use OCA\VaultCheck\Service\AuditService;
use OCA\VaultCheck\Service\ClaimService;
use OCA\VaultCheck\Service\CollectionService;
use OCA\VaultCheck\Service\ItemService;
use OCA\VaultCheck\Service\VaultKeyService;
use OCP\ICache;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;

final class ClaimServiceTest extends TestCase
{
	private const CLAIM_ID = '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';
	private const UID = 'alice';

	private ClaimMapper&MockObject $claims;
	private ItemMapper&MockObject $items;
	private CollectionService&MockObject $collections;
	private AuditService&MockObject $audit;
	private VaultKeyService&MockObject $vaultKeys;
	private ICache&MockObject $cache;
	private ClaimService $svc;

	private bool $consumeOk = true;
	private bool $submitOk = true;
	private bool $revokeOk = true;
	private bool $landedOk = true;
	/** @var array<int,ClaimEntity> rows by claim hash */
	private array $rows = [];
	/** @var array<string,mixed> distributed-cache stand-in */
	private array $cacheStore = [];

	protected function setUp(): void
	{
		$this->claims = $this->createMock(ClaimMapper::class);
		$this->items = $this->createMock(ItemMapper::class);
		$this->collections = $this->createMock(CollectionService::class);
		$this->audit = $this->createMock(AuditService::class);
		$this->vaultKeys = $this->createMock(VaultKeyService::class);
		$this->cache = $this->createMock(ICache::class);

		$this->claims->method('insert')->willReturnCallback(
			static function (ClaimEntity $e): ClaimEntity {
				$e->setId(101);
				return $e;
			});
		$this->claims->method('findByHash')->willReturnCallback(
			fn (string $hash): ?ClaimEntity => $this->rows[$hash] ?? null);
		$this->claims->method('tryConsume')->willReturnCallback(
			fn (): bool => $this->consumeOk);
		$this->claims->method('trySubmit')->willReturnCallback(
			fn (): bool => $this->submitOk);
		$this->claims->method('tryRevoke')->willReturnCallback(
			fn (): bool => $this->revokeOk);
		$this->claims->method('markLanded')->willReturnCallback(
			function (int $id, string $uid): bool {
				if ($this->landedOk) {
					foreach ($this->rows as $r) {
						if ((int)$r->getId() === $id && $r->getUid() === $uid) {
							$r->setLandedAt(new \DateTime('now', new \DateTimeZone('UTC')));
						}
					}
				}
				return $this->landedOk;
			});
		$this->claims->method('findByIdemKey')->willReturn(null);
		$this->claims->method('countRecentByUid')->willReturn(0);
		$this->claims->method('findForUser')->willReturnCallback(
			fn (string $uid): array => array_values(array_filter(
				$this->rows, static fn (ClaimEntity $r): bool => $r->getUid() === $uid)));
		$this->items->method('transaction')->willReturnCallback(
			static fn (callable $fn): mixed => $fn());
		$this->items->method('countActiveByUid')->willReturn(0);
		$this->vaultKeys->method('getVault')->willReturn(null);
		$this->claims->method('bumpAttempts')->willReturnCallback(
			function (int $id): int {
				foreach ($this->rows as $r) {
					if ((int)$r->getId() === $id) {
						$r->setSubmitAttempts((int)$r->getSubmitAttempts() + 1);
					}
				}
				return 1;
			});
		$this->cache->method('get')->willReturnCallback(
			fn (string $key): mixed => $this->cacheStore[$key] ?? null);
		$this->cache->method('set')->willReturnCallback(
			function (string $key, mixed $value, int $ttl = 0): bool {
				$this->cacheStore[$key] = $value;
				return true;
			});

		$this->svc = new ClaimService(
			$this->claims, $this->items, $this->collections,
			$this->audit, $this->cache, $this->vaultKeys,
		);
	}

	// ── helpers ──────────────────────────────────────────────────────────

	private static function envelope(int $cipherBytes = 48): string
	{
		return json_encode([
			'v' => 1,
			'alg' => VaultKeyService::ENVELOPE_ALG,
			'n' => base64_encode(random_bytes(24)),
			'c' => base64_encode(random_bytes($cipherBytes)),
		]);
	}

	private static function sealEnvelope(): string
	{
		return json_encode([
			'v' => 1,
			'alg' => VaultKeyService::SEAL_ALG,
			'c' => base64_encode(random_bytes(80)),
		]);
	}

	private function storeClaim(array $overrides = []): ClaimEntity
	{
		$row = new ClaimEntity();
		$row->setId(77);
		$row->setClaimHash(ClaimService::hashClaimId(self::CLAIM_ID));
		$row->setUid(self::UID);
		$row->setMode($overrides['mode'] ?? 'send');
		$row->setPayloadKind($overrides['payload_kind'] ?? 'text');
		$row->setCiphertext($overrides['ciphertext'] ?? self::envelope(64));
		$row->setSealedCek($overrides['sealed_cek'] ?? self::envelope(48));
		$row->setSealedTo($overrides['sealed_to'] ?? null);
		$row->setClaimPassHash($overrides['claim_pass_hash'] ?? null);
		$row->setSubmitAttempts($overrides['submit_attempts'] ?? 0);
		$row->setClaimedAt($overrides['claimed_at'] ?? null);
		$row->setSubmittedAt($overrides['submitted_at'] ?? null);
		$row->setLandedAt($overrides['landed_at'] ?? null);
		$row->setExpiresAt($overrides['expires_at'] ?? new \DateTime('+1 hour', new \DateTimeZone('UTC')));
		$row->setCreatedAt(new \DateTime('now', new \DateTimeZone('UTC')));
		$row->setUpdatedAt(new \DateTime('now', new \DateTimeZone('UTC')));
		if (isset($overrides['item_id'])) $row->setItemId($overrides['item_id']);
		if (isset($overrides['item_version'])) $row->setItemVersion($overrides['item_version']);
		$this->rows[$row->getClaimHash()] = $row;
		return $row;
	}

	private function assertVaultError(string $code, int $status, callable $fn): void
	{
		try {
			$fn();
		} catch (VaultException $e) {
			$this->assertSame($code, $e->getErrorCode(), 'error_code');
			$this->assertSame($status, $e->getStatus(), 'status');
			return;
		}
		$this->fail('Expected VaultException ' . $code);
	}

	private function personalItem(string $itemId = 'it-1'): ItemEntity
	{
		$item = new ItemEntity();
		$item->setId(9);
		$item->setUid(self::UID);
		$item->setItemId($itemId);
		$item->setVersion(3);
		$item->setCiphertext(self::envelope(100));
		$item->setTombstone(0);
		return $item;
	}

	// ── create ───────────────────────────────────────────────────────────

	public function testCreateSendTextStoresEnvelopeAndClaimsId(): void
	{
		$res = $this->svc->createClaim(self::UID, [
			'no_passphrase' => true,
			'claim_id' => self::CLAIM_ID,
			'payload_kind' => 'text',
			'ciphertext' => self::envelope(64),
			'sealed_cek' => self::envelope(48),
			'ttl' => 600,
		], '10.0.0.1');
		$this->assertSame(self::CLAIM_ID, $res['claim_id']);
		$this->assertFalse($res['replayed']);
		$claim = $res['claim'];
		$this->assertSame('send', $claim->getMode());
		$this->assertSame('text', $claim->getPayloadKind());
		// server stores only the hash — never the raw claim_id
		$this->assertSame(ClaimService::hashClaimId(self::CLAIM_ID), $claim->getClaimHash());
		$this->assertStringNotContainsString(self::CLAIM_ID, $claim->getClaimHash());
	}

	public function testCreateItemPinsVersionSnapshot(): void
	{
		$item = $this->personalItem();
		$this->items->method('findByUidAndItemId')->willReturn($item);
		$res = $this->svc->createClaim(self::UID, [
			'no_passphrase' => true,
			'payload_kind' => 'item',
			'item_id' => 'it-1',
			'sealed_cek' => self::envelope(48),
		], null);
		$this->assertSame('it-1', $res['claim']->getItemId());
		$this->assertSame(3, $res['claim']->getItemVersion());
		$this->assertSame($item->getCiphertext(), $res['claim']->getCiphertext());
	}

	public function testCreateIdempotentReplay(): void
	{
		$existing = $this->storeClaim();
		$this->claims = $this->createMock(ClaimMapper::class);
		$this->claims->method('findByIdemKey')->willReturn($existing);
		$this->claims->method('countRecentByUid')->willReturn(0);
		$svc = new ClaimService($this->claims, $this->items, $this->collections,
			$this->audit, $this->cache, $this->vaultKeys);
		$res = $svc->createClaim(self::UID, [
			'no_passphrase' => true,
			'idempotency_key' => 'idem-1',
			'claim_id' => self::CLAIM_ID,
			'payload_kind' => 'text',
			'ciphertext' => self::envelope(64),
			'sealed_cek' => self::envelope(48),
		], null);
		$this->assertTrue($res['replayed']);
		$this->assertSame($existing, $res['claim']);
	}

	public function testCreateRateLimitedPerUid(): void
	{
		$claims = $this->createMock(ClaimMapper::class);
		$claims->method('countRecentByUid')->willReturn(ClaimService::CREATE_LIMIT_PER_HOUR);
		$svc = new ClaimService($claims, $this->items, $this->collections,
			$this->audit, $this->cache, $this->vaultKeys);
		$this->assertVaultError('rate_limited', 429, fn () => $svc->createClaim(self::UID, [
			'no_passphrase' => true,
			'payload_kind' => 'text', 'ciphertext' => self::envelope(64),
			'sealed_cek' => self::envelope(48),
		], null));
	}

	public function testCreateRequiresPassphraseOrExplicitWaive(): void
	{
		$base = [
			'payload_kind' => 'text', 'ciphertext' => self::envelope(64),
			'sealed_cek' => self::envelope(48),
		];
		// omission is a distinct 422 — the passphrase gate is default-on (SEC-C08)
		$this->assertVaultError('claim_pass_required', 422, fn () => $this->svc->createClaim(self::UID, $base, null));
		// a form-encoded string "false"/"0" does NOT waive the gate
		$this->assertVaultError('claim_pass_required', 422, fn () => $this->svc->createClaim(self::UID,
			$base + ['no_passphrase' => 'false'], null));
		$this->assertVaultError('claim_pass_required', 422, fn () => $this->svc->createClaim(self::UID,
			$base + ['no_passphrase' => 0], null));
		// explicit waive creates a gate-less claim
		$res = $this->svc->createClaim(self::UID, $base + ['no_passphrase' => true], null);
		$this->assertNull($res['claim']->getClaimPassHash());
		// truthy string forms waive too (form-encoded "1"/"true")
		$res = $this->svc->createClaim(self::UID, $base + ['no_passphrase' => 'true'], null);
		$this->assertNull($res['claim']->getClaimPassHash());
		// providing the hash satisfies the gate
		$res = $this->svc->createClaim(self::UID, $base + ['claim_pass_hash' => hash('sha256', 'pw')], null);
		$this->assertSame(hash('sha256', 'pw'), $res['claim']->getClaimPassHash());
	}

	public function testCreateRejectsBadTtlAndMaxClaims(): void
	{
		$this->assertVaultError('validation_failed', 422, fn () => $this->svc->createClaim(self::UID, [
			'no_passphrase' => true,
			'payload_kind' => 'text', 'ciphertext' => self::envelope(64),
			'sealed_cek' => self::envelope(48), 'ttl' => 10,
		], null));
		$this->assertVaultError('validation_failed', 422, fn () => $this->svc->createClaim(self::UID, [
			'no_passphrase' => true,
			'payload_kind' => 'text', 'ciphertext' => self::envelope(64),
			'sealed_cek' => self::envelope(48), 'max_claims' => 5,
		], null));
	}

	public function testCreateLockdownBlocked(): void
	{
		$vault = new VaultEntity();
		$vault->setLockdownAt(new \DateTime('-1 hour'));
		$keys = $this->createMock(VaultKeyService::class);
		$keys->method('getVault')->willReturn($vault);
		$keys->method('isKeyVerified')->willReturn(false);
		$svc = new ClaimService($this->claims, $this->items, $this->collections,
			$this->audit, $this->cache, $keys);
		$this->assertVaultError('lockdown_active', 403, fn () => $svc->createClaim(self::UID, [
			'no_passphrase' => true,
			'payload_kind' => 'text', 'ciphertext' => self::envelope(64),
			'sealed_cek' => self::envelope(48),
		], null, 'sess-1'));
	}

	public function testCreateRequestRequiresValidPubkey(): void
	{
		$this->assertVaultError('validation_failed', 422, fn () => $this->svc->createClaim(self::UID, [
			'no_passphrase' => true,
			'mode' => 'request', 'sealed_to' => 'not-a-key',
		], null));
		$res = $this->svc->createClaim(self::UID, [
			'no_passphrase' => true,
			'mode' => 'request', 'sealed_to' => base64_encode(random_bytes(32)),
			'claim_id' => self::CLAIM_ID,
		], null);
		$this->assertSame('request', $res['claim']->getMode());
		$this->assertSame('request', $res['claim']->getPayloadKind());
	}

	// ── info (non-consuming probe) ───────────────────────────────────────

	public function testInfoIsNonConsuming(): void
	{
		$this->storeClaim();
		$this->claims->expects($this->never())->method('tryConsume');
		$info = $this->svc->claimInfo(self::CLAIM_ID, null);
		$this->assertSame('send', $info['mode']);
		$this->assertSame('pending', $info['status']);
		$this->assertFalse($info['pass_required']);
	}

	public function testInfoPassGated(): void
	{
		$this->storeClaim(['claim_pass_hash' => hash('sha256', 'pw')]);
		$this->assertVaultError('claim_pass_required', 401,
			fn () => $this->svc->claimInfo(self::CLAIM_ID, null));
		$info = $this->svc->claimInfo(self::CLAIM_ID, hash('sha256', 'pw'));
		$this->assertTrue($info['pass_required']);
	}

	public function testInfoRequestServesPubkeyAndPowAfterPass(): void
	{
		$pubkey = base64_encode(random_bytes(32));
		$this->storeClaim(['mode' => 'request', 'payload_kind' => 'request', 'sealed_to' => $pubkey]);
		$info = $this->svc->claimInfo(self::CLAIM_ID, null);
		$this->assertSame('request', $info['mode']);
		$this->assertSame($pubkey, $info['sealed_to']);
		$this->assertSame(ClaimService::POW_BASE_BITS, $info['pow_difficulty']);
	}

	public function testInfoConsumedReportedAsConsumed(): void
	{
		$this->storeClaim(['claimed_at' => new \DateTime('now')]);
		$info = $this->svc->claimInfo(self::CLAIM_ID, null);
		$this->assertSame('claimed', $info['status']);
	}

	// ── fetch (consuming, send mode) ─────────────────────────────────────

	public function testFetchServesAndConsumes(): void
	{
		$row = $this->storeClaim(['payload_kind' => 'item', 'item_id' => 'it-1', 'item_version' => 7]);
		$this->claims->expects($this->once())->method('tryConsume')
			->with(77, $this->isInstanceOf(\DateTime::class));
		$out = $this->svc->fetchClaim(self::CLAIM_ID, null, '10.0.0.1');
		$this->assertSame('send', $out['mode']);
		$this->assertSame('item', $out['payload_kind']);
		$this->assertSame('it-1', $out['item_id']);
		$this->assertSame(7, $out['item_version']);
		$this->assertSame($row->getCiphertext(), $out['ciphertext']);
		$this->assertSame($row->getSealedCek(), $out['sealed_cek']);
	}

	public function testFetchSecondCallIs410Consumed(): void
	{
		$this->storeClaim();
		$this->consumeOk = false; // atomic UPDATE lost the race / already claimed
		$this->assertVaultError('claim_consumed', 410,
			fn () => $this->svc->fetchClaim(self::CLAIM_ID, null, null));
	}

	public function testFetchConsumedRowIs410(): void
	{
		$this->storeClaim(['claimed_at' => new \DateTime('-1 minute')]);
		$this->claims->expects($this->never())->method('tryConsume');
		$this->assertVaultError('claim_consumed', 410,
			fn () => $this->svc->fetchClaim(self::CLAIM_ID, null, null));
	}

	public function testFetchExpiredIs410Expired(): void
	{
		$this->storeClaim(['expires_at' => new \DateTime('-5 minutes', new \DateTimeZone('UTC'))]);
		$this->assertVaultError('claim_expired', 410,
			fn () => $this->svc->fetchClaim(self::CLAIM_ID, null, null));
	}

	public function testFetchRequestModeIs404(): void
	{
		// Request links must never be served by fetch — no existence oracle
		// between modes (a request claim_id probed on fetch reads 404).
		$this->storeClaim(['mode' => 'request', 'payload_kind' => 'request']);
		$this->assertVaultError('not_found', 404,
			fn () => $this->svc->fetchClaim(self::CLAIM_ID, null, null));
	}

	public function testFetchPassGate(): void
	{
		$this->storeClaim(['claim_pass_hash' => hash('sha256', 'pw')]);
		$this->assertVaultError('claim_pass_required', 401,
			fn () => $this->svc->fetchClaim(self::CLAIM_ID, null, null));
		$this->assertVaultError('claim_pass_required', 401,
			fn () => $this->svc->fetchClaim(self::CLAIM_ID, hash('sha256', 'wrong'), null));
		$out = $this->svc->fetchClaim(self::CLAIM_ID, hash('sha256', 'pw'), null);
		$this->assertSame('send', $out['mode']);
	}

	/**
	 * MOMOS 2026-12-21: the pass gate's only bound was the per-IP anon rate
	 * limit; rotating source addresses reset it. Failures must arm a lock on
	 * the CLAIM itself, so a fresh IP cannot buy another guess.
	 */
	public function testPassGateBackoffBindsPerClaimNotPerIp(): void
	{
		$this->storeClaim(['claim_pass_hash' => hash('sha256', 'right')]);
		for ($i = 1; $i <= ClaimService::PASS_FREE_ATTEMPTS + 1; $i++) {
			$this->assertVaultError('claim_pass_required', 401,
				fn () => $this->svc->fetchClaim(self::CLAIM_ID, hash('sha256', 'wrong'), '10.0.0.' . $i));
		}
		// The correct passphrase from a brand-new address is refused while the
		// per-claim lock is armed: guessing cost is bound to the claim, not IP.
		$this->assertVaultError('rate_limited', 429,
			fn () => $this->svc->fetchClaim(self::CLAIM_ID, hash('sha256', 'right'), '10.0.0.99'));
	}

	public function testFetchUnknownIdIs404(): void
	{
		$this->assertVaultError('not_found', 404,
			fn () => $this->svc->fetchClaim(self::CLAIM_ID, null, null));
	}

	public function testFetchMalformedIdIs404Not422(): void
	{
		// uniform-404: malformed claim ids must not become a validation oracle
		$this->assertVaultError('not_found', 404,
			fn () => $this->svc->fetchClaim('!!not-hex!!', null, null));
	}

	public function testFetchIpQuota(): void
	{
		$cache = $this->createMock(ICache::class);
		$cache->method('get')->willReturn(30);
		$svc = new ClaimService($this->claims, $this->items, $this->collections,
			$this->audit, $cache, $this->vaultKeys);
		$this->storeClaim();
		$this->assertVaultError('rate_limited', 429,
			fn () => $svc->fetchClaim(self::CLAIM_ID, null, '10.0.0.1'));
	}

	// ── submit (request mode) ────────────────────────────────────────────

	private function validNonce(string $claimId, int $difficulty): int
	{
		for ($n = 0; $n < 500000; $n++) {
			if (ClaimService::powValid($claimId, $n, $difficulty)) {
				return $n;
			}
		}
		$this->fail('no nonce found');
	}

	public function testSubmitHappyPath(): void
	{
		$this->storeClaim(['mode' => 'request', 'payload_kind' => 'request',
			'sealed_to' => base64_encode(random_bytes(32))]);
		$nonce = $this->validNonce(self::CLAIM_ID, ClaimService::POW_BASE_BITS);
		$this->claims->expects($this->once())->method('trySubmit')
			->with(77, $this->callback(
				fn (string $p): bool => str_contains($p, VaultKeyService::SEAL_ALG)));
		$out = $this->svc->submitClaim(self::CLAIM_ID, [
			'pow_nonce' => $nonce, 'sealed_payload' => self::sealEnvelope(),
		], '10.0.0.1');
		$this->assertTrue($out['ok']);
	}

	/**
	 * MOMOS 2026-12-24 F-01: a deliberately invalid nonce is free to
	 * fabricate, so counting failures turned the anti-spam budget into a
	 * kill switch — N junk POSTs permanently 429'd a live request link.
	 * Failed PoW must mutate no durable state.
	 */
	public function testSubmitBadPowDoesNotBurnAttempts(): void
	{
		$this->storeClaim(['mode' => 'request', 'payload_kind' => 'request']);
		$this->claims->expects($this->never())->method('bumpAttempts');
		$this->assertVaultError('pow_required', 428, fn () => $this->svc->submitClaim(
			self::CLAIM_ID, ['pow_nonce' => -1, 'sealed_payload' => self::sealEnvelope()], null));
		$this->assertSame(0, (int)$this->rows[ClaimService::hashClaimId(self::CLAIM_ID)]->getSubmitAttempts());
	}

	/**
	 * MOMOS 2026-12-24 F-01: junk submits cannot kill the link — after far
	 * more than the old SUBMIT_MAX_ATTEMPTS of bad nonces, a valid PoW +
	 * payload still lands.
	 */
	public function testSubmitInvalidPowCannotKillLink(): void
	{
		$this->storeClaim(['mode' => 'request', 'payload_kind' => 'request',
			'sealed_to' => base64_encode(random_bytes(32))]);
		for ($i = 0; $i < 15; $i++) {
			$this->assertVaultError('pow_required', 428, fn () => $this->svc->submitClaim(
				self::CLAIM_ID, ['pow_nonce' => 'junk', 'sealed_payload' => self::sealEnvelope()], '10.9.9.9'));
		}
		$nonce = $this->validNonce(self::CLAIM_ID, ClaimService::POW_BASE_BITS);
		$out = $this->svc->submitClaim(self::CLAIM_ID, [
			'pow_nonce' => $nonce, 'sealed_payload' => self::sealEnvelope()], '10.9.9.9');
		$this->assertTrue($out['ok']);
	}

	/**
	 * MOMOS 2026-12-24 F-01: pass guesses on a gated request link arm the
	 * cache backoff but never the durable PoW budget — the legitimate
	 * submitter's difficulty and liveness are unaffected.
	 */
	public function testSubmitPassFailuresDoNotConsumePowBudget(): void
	{
		$this->storeClaim(['mode' => 'request', 'payload_kind' => 'request',
			'sealed_to' => base64_encode(random_bytes(32)),
			'claim_pass_hash' => hash('sha256', 'right')]);
		$row = $this->rows[ClaimService::hashClaimId(self::CLAIM_ID)];
		for ($i = 0; $i < 12; $i++) {
			$nonce = $this->validNonce(self::CLAIM_ID,
				ClaimService::powDifficulty((int)$row->getSubmitAttempts()));
			try {
				$this->svc->submitClaim(self::CLAIM_ID, [
					'pow_nonce' => $nonce, 'claim_pass_hash' => hash('sha256', 'wrong-' . $i),
					'sealed_payload' => self::sealEnvelope()], '10.8.8.8');
				$this->fail('submit with a wrong pass hash must never succeed');
			} catch (VaultException $e) {
				// 401 while free attempts remain, 429 once the cache
				// backoff is armed — both prove the gate still works.
				$this->assertContains($e->getErrorCode(), ['claim_pass_required', 'rate_limited']);
			}
		}
		$this->assertSame(0, (int)$row->getSubmitAttempts(), 'pass failures must not touch submit_attempts');
		// The cache lock IS armed — clear it to simulate the backoff expiry,
		// then the honest submit lands.
		unset($this->cacheStore['vc_claim_pass_' . ClaimService::hashClaimId(self::CLAIM_ID)]);
		$nonce = $this->validNonce(self::CLAIM_ID, ClaimService::POW_BASE_BITS);
		$out = $this->svc->submitClaim(self::CLAIM_ID, [
			'pow_nonce' => $nonce, 'claim_pass_hash' => hash('sha256', 'right'),
			'sealed_payload' => self::sealEnvelope()], '10.8.8.8');
		$this->assertTrue($out['ok']);
	}

	/** PoW is checked before the pass gate: pass-guessing must cost work. */
	public function testSubmitPowCheckedBeforePass(): void
	{
		$this->storeClaim(['mode' => 'request', 'payload_kind' => 'request',
			'claim_pass_hash' => hash('sha256', 'right')]);
		$this->assertVaultError('pow_required', 428, fn () => $this->svc->submitClaim(
			self::CLAIM_ID, ['pow_nonce' => 'junk', 'claim_pass_hash' => hash('sha256', 'wrong'),
				'sealed_payload' => self::sealEnvelope()], null));
	}

	/**
	 * MOMOS 2026-12-24 F-01: the claim page probes /info before the user
	 * ever types a passphrase — an absent hash is a probe, not a guess,
	 * and must not record a failure (every page view used to burn one).
	 */
	public function testInfoProbeWithoutPassDoesNotRecordFailure(): void
	{
		$this->storeClaim(['mode' => 'request', 'payload_kind' => 'request',
			'sealed_to' => base64_encode(random_bytes(32)),
			'claim_pass_hash' => hash('sha256', 'right')]);
		for ($i = 0; $i < 12; $i++) {
			$this->assertVaultError('claim_pass_required', 401,
				fn () => $this->svc->claimInfo(self::CLAIM_ID, null));
		}
		$row = $this->rows[ClaimService::hashClaimId(self::CLAIM_ID)];
		$this->assertSame(0, (int)$row->getSubmitAttempts());
		$this->assertArrayNotHasKey(
			'vc_claim_pass_' . ClaimService::hashClaimId(self::CLAIM_ID) . '_n',
			$this->cacheStore, 'a passless probe must not count as a guess');
	}

	public function testSubmitQuotaGate(): void
	{
		$this->storeClaim(['mode' => 'request', 'payload_kind' => 'request']);
		$items = $this->createMock(ItemMapper::class);
		$items->method('countActiveByUid')->willReturn(ItemService::QUOTA_ITEMS);
		$svc = new ClaimService($this->claims, $items, $this->collections,
			$this->audit, $this->cache, $this->vaultKeys);
		$nonce = $this->validNonce(self::CLAIM_ID, ClaimService::POW_BASE_BITS);
		$this->assertVaultError('quota_exceeded', 429, fn () => $svc->submitClaim(
			self::CLAIM_ID, ['pow_nonce' => $nonce, 'sealed_payload' => self::sealEnvelope()], null));
	}

	public function testSubmitSendModeIs404(): void
	{
		$this->storeClaim(['mode' => 'send']);
		$this->assertVaultError('not_found', 404, fn () => $this->svc->submitClaim(
			self::CLAIM_ID, ['pow_nonce' => 0, 'sealed_payload' => self::sealEnvelope()], null));
	}

	public function testPowDifficultyBackoff(): void
	{
		$this->assertSame(ClaimService::POW_BASE_BITS, ClaimService::powDifficulty(0));
		$this->assertSame(ClaimService::POW_BASE_BITS + 6, ClaimService::powDifficulty(3));
		$this->assertSame(ClaimService::POW_MAX_BITS, ClaimService::powDifficulty(100));
	}

	// ── SEC-13: landed marks request-sourced items ───────────────────────

	public function testMarkLandedStampsRequestFlags(): void
	{
		$this->storeClaim(['mode' => 'request', 'payload_kind' => 'request',
			'submitted_at' => new \DateTime('now')]);
		$item = $this->personalItem('new-item');
		$this->items->method('findByUidAndItemId')->willReturn($item);
		$this->items->expects($this->once())->method('markRequestSourced')->with(9, self::UID);
		$out = $this->svc->markLanded(self::UID, 77, 'new-item');
		$this->assertSame('landed', $out['status']);
	}

	public function testMarkLandedAtomicRollsBackOnMissingClaim(): void
	{
		$this->landedOk = false;
		$this->items->expects($this->never())->method('markRequestSourced');
		$this->assertVaultError('not_found', 404,
			fn () => $this->svc->markLanded(self::UID, 77, 'new-item'));
	}

	// ── revoke ───────────────────────────────────────────────────────────

	public function testRevokeByClaimIdBurns(): void
	{
		$row = $this->storeClaim();
		$this->claims->expects($this->once())->method('tryRevoke')->with(77);
		$out = $this->svc->revoke(self::UID, self::CLAIM_ID, '10.0.0.1');
		$this->assertSame($row->getId(), $out['id']);
	}

	public function testRevokeByRowId(): void
	{
		$row = $this->storeClaim();
		$this->claims->method('findByRowId')->willReturn($row);
		$out = $this->svc->revoke(self::UID, '77', null);
		$this->assertSame(77, $out['id']);
	}

	public function testRevokeOtherUserIs404(): void
	{
		$this->storeClaim();
		$this->assertVaultError('not_found', 404,
			fn () => $this->svc->revoke('bob', self::CLAIM_ID, null));
	}

	// ── fragment discipline / ciphertext-only ────────────────────────────

	public function testSerializeNeverLeaksClaimIdOrPayload(): void
	{
		$row = $this->storeClaim(['payload_kind' => 'item', 'item_id' => 'it-1']);
		$out = $this->svc->serializeClaim($row);
		$json = json_encode($out);
		$this->assertStringNotContainsString(self::CLAIM_ID, $json);
		$this->assertStringNotContainsString('ciphertext', $json);
		$this->assertArrayNotHasKey('claim_hash', $out);
		$this->assertArrayNotHasKey('ciphertext', $out);
		$this->assertArrayNotHasKey('sealed_cek', $out);
	}

	public function testFetchReturnsOnlyOpaqueEnvelopes(): void
	{
		// "server sees ciphertext only": the fetch payload hands back the
		// two sealed envelopes + addressing; no plaintext path exists.
		$this->storeClaim(['payload_kind' => 'text',
			'ciphertext' => self::envelope(64), 'sealed_cek' => self::envelope(48)]);
		$out = $this->svc->fetchClaim(self::CLAIM_ID, null, null);
		foreach (['ciphertext', 'sealed_cek'] as $k) {
			$env = json_decode($out[$k], true);
			$this->assertSame(VaultKeyService::ENVELOPE_ALG, $env['alg']);
			$this->assertArrayNotHasKey('plaintext', $env);
		}
	}

	// ── purge / erase ────────────────────────────────────────────────────

	public function testPurgeExpiredDelegates(): void
	{
		$this->claims->expects($this->once())->method('deleteExpiredBefore')
			->with($this->isInstanceOf(\DateTime::class))
			->willReturn(3);
		$this->assertSame(3, $this->svc->purgeExpired());
	}

	public function testEraseUserDeletesByUid(): void
	{
		$this->claims->expects($this->once())->method('deleteByUid')->with(self::UID);
		$this->svc->eraseUser(self::UID);
	}
}
