<?php

declare(strict_types=1);

namespace OCA\VaultCheck\Tests\Unit\Service;

use OCA\VaultCheck\Db\UnlockEntity;
use OCA\VaultCheck\Db\UnlockMapper;
use OCA\VaultCheck\Db\VaultEntity;
use OCA\VaultCheck\Db\VaultMapper;
use OCA\VaultCheck\Exception\VaultException;
use OCA\VaultCheck\Service\AuditService;
use OCA\VaultCheck\Service\VaultKeyService;
use OCP\ISession;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;

final class VaultKeyServiceTest extends TestCase
{
	private VaultMapper&MockObject $vaults;
	private UnlockMapper&MockObject $unlocks;
	private AuditService&MockObject $audit;
	private ISession&MockObject $session;
	private VaultKeyService $svc;
	private bool $casOk = true;

	protected function setUp(): void
	{
		$this->vaults = $this->createMock(VaultMapper::class);
		$this->unlocks = $this->createMock(UnlockMapper::class);
		$this->audit = $this->createMock(AuditService::class);
		$this->session = $this->createMock(ISession::class);
		$this->session->method('get')->willReturn(null);
		$this->svc = new VaultKeyService($this->vaults, $this->unlocks, $this->audit, $this->session);
		$this->vaults->method('insert')->willReturnCallback(static fn ($e) => $e);
		// CAS persistence is the only vault write path (persistCas).
		$this->vaults->method('updateCas')->willReturnCallback(fn (): bool => $this->casOk);
	}

	private function validEnvelope(string $plain = 'key-material'): string
	{
		// Pad to a 32-byte plaintext so the decoded ciphertext is exactly
		// 48 B (32 B key + 16 B tag) — ADV-07 exact-length for wrapped_*.
		return (string)json_encode([
			'v' => 1,
			'alg' => 'xchacha20poly1305-ietf',
			'n' => base64_encode(random_bytes(24)),
			'c' => base64_encode(str_pad($plain, 32, "\0") . random_bytes(16)),
		]);
	}

	/** @param array<string,mixed> $overrides envelope field overrides */
	private function rawEnvelope(array $overrides = []): string
	{
		return (string)json_encode(array_merge([
			'v' => 1,
			'alg' => 'xchacha20poly1305-ietf',
			'n' => base64_encode(random_bytes(24)),
			'c' => base64_encode(random_bytes(48)),
		], $overrides));
	}

	/** @return array<string,mixed> */
	private function initParams(array $overrides = []): array
	{
		return array_merge([
			'salt' => base64_encode(random_bytes(32)),
			'salt2' => base64_encode(random_bytes(32)),
			'pubkey' => base64_encode(random_bytes(32)),
			'wrapped_vmk_pass' => $this->validEnvelope(),
			'wrapped_vmk_recovery' => $this->validEnvelope(),
			'wrapped_sk' => $this->validEnvelope(),
			'kdf' => ['algo' => 'argon2id', 'm' => 65536, 't' => 3, 'p' => 1, 'outLen' => 32],
		], $overrides);
	}

	private function vaultEntity(string $uid = 'alice', int $version = 1, ?\DateTime $lockdown = null): VaultEntity
	{
		$v = new VaultEntity();
		$v->setUid($uid);
		$v->setSchemaVersion(1);
		$v->setSalt(base64_encode(random_bytes(32)));
		$v->setSalt2(base64_encode(random_bytes(32)));
		$v->setPubkey(base64_encode(random_bytes(32)));
		$v->setWrappedVmkPass($this->validEnvelope());
		$v->setWrappedVmkRecovery($this->validEnvelope());
		$v->setWrappedSk($this->validEnvelope());
		$v->setKdfAlgo('argon2id');
		$v->setKdfM(65536);
		$v->setKdfT(3);
		$v->setKdfP(1);
		$v->setKdfOutlen(32);
		$v->setVersion($version);
		$v->setLockdownAt($lockdown);
		$v->setCreatedAt(new \DateTime('now', new \DateTimeZone('UTC')));
		$v->setUpdatedAt(new \DateTime('now', new \DateTimeZone('UTC')));
		return $v;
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

	// ── KDF floor (hard-fail) ─────────────────────────────────────────────

	public function testKdfFloorRefusal(): void
	{
		$badKdfs = [
			['algo' => 'argon2id', 'm' => 1024, 't' => 3, 'p' => 1, 'outLen' => 32],
			['algo' => 'argon2id', 'm' => 65536, 't' => 1, 'p' => 1, 'outLen' => 32],
			['algo' => 'argon2id', 'm' => 65536, 't' => 3, 'p' => 0, 'outLen' => 32],
			['algo' => 'argon2id', 'm' => 65536, 't' => 3, 'p' => 1, 'outLen' => 16],
			['algo' => 'scrypt', 'm' => 65536, 't' => 3, 'p' => 1, 'outLen' => 32],
		];
		foreach ($badKdfs as $kdf) {
			$this->assertVaultError(
				fn () => $this->svc->init('alice', $this->initParams(['kdf' => $kdf]), '127.0.0.1'),
				'kdf_params_unsupported',
				422,
			);
		}
		// Missing KDF block entirely is also a floor failure.
		$params = $this->initParams();
		unset($params['kdf']);
		$this->assertVaultError(
			fn () => $this->svc->init('alice', $params, '127.0.0.1'),
			'kdf_params_unsupported',
			422,
		);
	}

	public function testKdfAtFloorIsAccepted(): void
	{
		$this->vaults->method('findByUid')->willReturn(null);
		$vault = $this->svc->init('alice', $this->initParams([
			'kdf' => ['algo' => 'argon2id', 'm' => 19456, 't' => 2, 'p' => 1, 'out_len' => 32],
		]), '127.0.0.1');
		$this->assertSame(1, $vault->getVersion());
		$this->assertSame(19456, $vault->getKdfM());
	}

	// ── salt independence (SEC-A01) ───────────────────────────────────────

	public function testSaltEqualityRejected(): void
	{
		$salt = base64_encode(random_bytes(32));
		$this->assertVaultError(
			fn () => $this->svc->init('alice', $this->initParams(['salt' => $salt, 'salt2' => $salt]), null),
			'validation_failed',
			422,
		);
	}

	public function testShortSaltRejected(): void
	{
		$this->assertVaultError(
			fn () => $this->svc->init('alice', $this->initParams(['salt' => base64_encode(random_bytes(16))]), null),
			'validation_failed',
			422,
		);
	}

	// ── envelope shape (F3) ───────────────────────────────────────────────

	public function testEnvelopeShapeValidation(): void
	{
		$this->assertVaultError(
			fn () => $this->svc->init('alice', $this->initParams(['wrapped_vmk_pass' => 'not-json']), null),
			'validation_failed',
			422,
		);
		$badNonce = (string)json_encode([
			'v' => 1, 'alg' => 'xchacha20poly1305-ietf',
			'n' => base64_encode(random_bytes(12)), 'c' => base64_encode(random_bytes(48)),
		]);
		$this->assertVaultError(
			fn () => $this->svc->init('alice', $this->initParams(['wrapped_sk' => $badNonce]), null),
			'validation_failed',
			422,
		);
		$badAlg = (string)json_encode([
			'v' => 1, 'alg' => 'aes-gcm',
			'n' => base64_encode(random_bytes(24)), 'c' => base64_encode(random_bytes(48)),
		]);
		$this->assertVaultError(
			fn () => $this->svc->init('alice', $this->initParams(['wrapped_vmk_recovery' => $badAlg]), null),
			'validation_failed',
			422,
		);
	}

	public function testEnvelopeStrictValidationNegatives(): void
	{
		// ADV-07: every malformed variant is 422 validation_failed.
		$cases = [
			// unknown alg (alg-confusion attempt)
			['wrapped_vmk_pass' => $this->rawEnvelope(['alg' => 'aes-256-gcm'])],
			// v must be int 1
			['wrapped_vmk_pass' => $this->rawEnvelope(['v' => 2])],
			['wrapped_vmk_pass' => $this->rawEnvelope(['v' => '1'])],
			// extra key
			['wrapped_vmk_pass' => $this->rawEnvelope(['x' => 1])],
			// missing key
			['wrapped_vmk_pass' => (string)json_encode([
				'v' => 1, 'alg' => 'xchacha20poly1305-ietf',
				'n' => base64_encode(random_bytes(24)),
			])],
			// short nonce (12 B instead of 24 B)
			['wrapped_vmk_pass' => $this->rawEnvelope(['n' => base64_encode(random_bytes(12))])],
			// wrapped key material with a 47-byte ciphertext (exact 48 required)
			['wrapped_vmk_pass' => $this->rawEnvelope(['c' => base64_encode(random_bytes(47))])],
			['wrapped_vmk_recovery' => $this->rawEnvelope(['c' => base64_encode(random_bytes(49))])],
			['wrapped_sk' => $this->rawEnvelope(['c' => base64_encode(random_bytes(47))])],
			// non-canonical base64: illegal alphabet characters
			['wrapped_vmk_pass' => $this->rawEnvelope(['n' => '****'])],
			// non-canonical base64: URL-safe alphabet is not standard base64
			['wrapped_vmk_pass' => $this->rawEnvelope(['c' => 'AB-_AB-_AB-_AB-_AB-_AB-_AB-_AB-_AB-_AB-_AB-_'])],
			// non-canonical base64: length not a multiple of 4 (stripped padding)
			['wrapped_vmk_pass' => $this->rawEnvelope(['c' => 'QUJDRA'])],
		];
		foreach ($cases as $override) {
			$this->assertVaultError(
				fn () => $this->svc->init('alice', $this->initParams($override), null),
				'validation_failed',
				422,
			);
		}
		// Oversize ciphertext for the variable-length path (>65552 decoded).
		$this->assertVaultError(
			fn () => VaultKeyService::assertValidEnvelope(
				$this->rawEnvelope(['c' => base64_encode(random_bytes(65553))]),
				'ciphertext',
			),
			'validation_failed',
			422,
		);
		// Undersize ciphertext (<16 decoded).
		$this->assertVaultError(
			fn () => VaultKeyService::assertValidEnvelope(
				$this->rawEnvelope(['c' => base64_encode(random_bytes(15))]),
				'ciphertext',
			),
			'validation_failed',
			422,
		);
		// Total JSON over the 128 KiB envelope cap.
		$this->assertVaultError(
			fn () => VaultKeyService::assertValidEnvelope(
				str_pad($this->rawEnvelope(), VaultKeyService::MAX_ENVELOPE_BYTES + 1, ' '),
				'ciphertext',
			),
			'validation_failed',
			422,
		);
		// Boundary sanity: a well-formed variable-length envelope passes.
		VaultKeyService::assertValidEnvelope(
			$this->rawEnvelope(['c' => base64_encode(random_bytes(16))]),
			'ciphertext',
		);
		$this->addToAssertionCount(1);
	}

	// ── init ──────────────────────────────────────────────────────────────

	public function testInitSuccessAudits(): void
	{
		$this->vaults->method('findByUid')->willReturn(null);
		$this->audit->expects($this->once())->method('record')
			->with('alice', 'vault_init', null, '127.0.0.1');
		$vault = $this->svc->init('alice', $this->initParams(), '127.0.0.1');
		$this->assertSame('alice', $vault->getUid());
		$this->assertNotSame($vault->getSalt(), $vault->getSalt2());
	}

	public function testInitWhenVaultExists409(): void
	{
		$this->vaults->method('findByUid')->willReturn($this->vaultEntity());
		$this->vaults->expects($this->never())->method('insert');
		$this->assertVaultError(
			fn () => $this->svc->init('alice', $this->initParams(), null),
			'vault_exists',
			409,
		);
	}

	// ── pubkey mutation gate ──────────────────────────────────────────────

	public function testPubkeyWithoutKeyVerified403(): void
	{
		$this->vaults->method('findByUid')->willReturn($this->vaultEntity());
		$this->vaults->expects($this->never())->method('updateCas');
		$this->assertVaultError(
			fn () => $this->svc->updatePubkey('alice', ['pubkey' => base64_encode(random_bytes(32))], 'sess-1', null),
			'pubkey_mutation_forbidden',
			403,
		);
	}

	public function testPubkeyWithKeyVerifiedSessionSucceeds(): void
	{
		$this->vaults->method('findByUid')->willReturn($this->vaultEntity(version: 2));
		$this->svc->markKeyVerified('alice', 'sess-1', hash('sha256', 'nonce'));
		$newPubkey = base64_encode(random_bytes(32));
		$vault = $this->svc->updatePubkey('alice', ['pubkey' => $newPubkey], 'sess-1', null);
		$this->assertSame($newPubkey, $vault->getPubkey());
		$this->assertSame(3, $vault->getVersion());
	}

	// ── rotation: CAS + proof_of_current (SEC-B01) ────────────────────────

	public function testRotateWithoutProofRejected(): void
	{
		$this->vaults->method('findByUid')->willReturn($this->vaultEntity(version: 1));
		$this->assertVaultError(
			fn () => $this->svc->rotate('alice', ['base_version' => 1], 'sess-1', null),
			'forbidden',
			403,
		);
	}

	public function testRotateCasConflict409(): void
	{
		$this->vaults->method('findByUid')->willReturn($this->vaultEntity(version: 3));
		$nonceRaw = random_bytes(32);
		$this->svc->markKeyVerified('alice', 'sess-1', hash('sha256', $nonceRaw));
		$this->assertVaultError(
			fn () => $this->svc->rotate('alice', [
				'base_version' => 1,
				'proof_of_current' => base64_encode($nonceRaw),
			], 'sess-1', null),
			'version_conflict',
			409,
		);
	}

	public function testRotateWithValidProofBumpsVersion(): void
	{
		$this->vaults->method('findByUid')->willReturn($this->vaultEntity(version: 3));
		$nonceRaw = random_bytes(32);
		$this->svc->markKeyVerified('alice', 'sess-1', hash('sha256', $nonceRaw));
		$vault = $this->svc->rotate('alice', [
			'base_version' => 3,
			'proof_of_current' => base64_encode($nonceRaw),
			'wrapped_vmk_pass' => $this->validEnvelope(),
		], 'sess-1', null);
		$this->assertSame(4, $vault->getVersion());
	}

	public function testRotateDuringLockdownForbidden(): void
	{
		$locked = $this->vaultEntity(version: 1, lockdown: new \DateTime('now', new \DateTimeZone('UTC')));
		$this->vaults->method('findByUid')->willReturn($locked);
		$this->assertVaultError(
			fn () => $this->svc->rotate('alice', ['base_version' => 1, 'proof_of_current' => 'x'], 's', null),
			'forbidden',
			403,
		);
	}

	// ── lockdown + unlock challenge (SEC-A02) ─────────────────────────────

	public function testChallengeIssuableWithoutLockdown(): void
	{
		// Outside lockdown the challenge is the normal key-verification
		// path for rotation/pubkey mutation — issuing is harmless because
		// only the key holder can unseal.
		$this->vaults->method('findByUid')->willReturn($this->vaultEntity());
		$challenge = $this->svc->issueUnlockChallenge('alice', 'sess-1');
		$this->assertSame('unlock', $challenge['op']);
		$this->assertNotSame('', $challenge['sealed']);
	}

	public function testIssueChallengeCap429AndSweepsExpired(): void
	{
		// BL-7: issuance is bounded — this user's expired rows are swept
		// first, then CHALLENGE_ISSUE_CAP open challenges per
		// uid+session+op rejects with 429 before any insert.
		$this->vaults->method('findByUid')->willReturn($this->vaultEntity());
		$this->unlocks->expects($this->once())->method('deleteExpiredByUid');
		$this->unlocks->method('countActiveByUidSessionOp')
			->willReturn(VaultKeyService::CHALLENGE_ISSUE_CAP);
		$this->unlocks->expects($this->never())->method('insert');
		$this->assertVaultError(
			fn () => $this->svc->issueUnlockChallenge('alice', 'sess-1'),
			'rate_limited',
			429,
		);
	}

	public function testRotateCasLoser409(): void
	{
		// Atomic CAS: the conditional update affected zero rows (a
		// concurrent mutation committed first) → 409, never overwrite.
		$this->casOk = false;
		$this->vaults->method('findByUid')->willReturn($this->vaultEntity(version: 3));
		$nonceRaw = random_bytes(32);
		$this->svc->markKeyVerified('alice', 'sess-1', hash('sha256', $nonceRaw));
		$this->assertVaultError(
			fn () => $this->svc->rotate('alice', [
				'base_version' => 3,
				'proof_of_current' => base64_encode($nonceRaw),
				'wrapped_vmk_pass' => $this->validEnvelope(),
			], 'sess-1', null),
			'version_conflict',
			409,
		);
	}

	public function testPubkeyForFoundAndMissing(): void
	{
		$vault = $this->vaultEntity();
		$found = $this->createMock(VaultMapper::class);
		$found->method('findByUid')->willReturn($vault);
		$svc = new VaultKeyService($found, $this->unlocks, $this->audit, $this->session);
		$this->assertSame($vault->getPubkey(), $svc->pubkeyFor('alice'));

		$missing = $this->createMock(VaultMapper::class);
		$missing->method('findByUid')->willReturn(null);
		$svc2 = new VaultKeyService($missing, $this->unlocks, $this->audit, $this->session);
		$this->assertNull($svc2->pubkeyFor('nobody'));
	}

	public function testIssueChallengeSealsUnlockPayloadToStoredPubkey(): void
	{
		$kp = sodium_crypto_box_keypair();
		$pubkey = base64_encode(sodium_crypto_box_publickey($kp));
		$secret = sodium_crypto_box_secretkey($kp);
		$vault = $this->vaultEntity(lockdown: new \DateTime('now', new \DateTimeZone('UTC')));
		$vault->setPubkey($pubkey);
		$this->vaults->method('findByUid')->willReturn($vault);

		$captured = null;
		$this->unlocks->method('insert')->willReturnCallback(
			function ($e) use (&$captured) {
				$captured = $e;
				return $e;
			},
		);

		$challenge = $this->svc->issueUnlockChallenge('alice', 'sess-1');
		$this->assertSame('unlock', $challenge['op']);
		$env = json_decode($challenge['sealed'], true);
		$this->assertSame('x25519-seal', $env['alg']);
		$plain = sodium_crypto_box_seal_open(base64_decode($env['c']), $kp);
		$this->assertNotFalse($plain);
		$payload = json_decode((string)$plain, true);
		$this->assertSame('unlock', $payload['op']);
		$this->assertInstanceOf(UnlockEntity::class, $captured);
		$this->assertTrue(hash_equals(
			$captured->getNonceHash(),
			hash('sha256', (string)base64_decode($payload['nonce'])),
		));
		$this->assertTrue(hash_equals($captured->getSessionHash(), hash('sha256', 'sess-1')));
	}

	private function unlockEntity(string $sessionId, string $nonceHash, string $op = 'unlock', int $ttl = 300): UnlockEntity
	{
		$e = new UnlockEntity();
		$e->setUid('alice');
		$e->setSessionHash(hash('sha256', $sessionId));
		$e->setOp($op);
		$e->setNonceHash($nonceHash);
		$e->setExpiresAt((new \DateTime('now', new \DateTimeZone('UTC')))->modify(sprintf('%+d seconds', $ttl)));
		$e->setCreatedAt(new \DateTime('now', new \DateTimeZone('UTC')));
		return $e;
	}

	public function testUnlockConsumeFirstSingleUse(): void
	{
		$nonceRaw = random_bytes(32);
		$nonceHash = hash('sha256', $nonceRaw);
		$entity = $this->unlockEntity('sess-1', $nonceHash);
		$calls = 0;
		$this->unlocks->method('consume')->willReturnCallback(
			function () use (&$calls, $entity) {
				$calls++;
				return $calls === 1 ? $entity : null; // second attempt: row gone
			},
		);
		$this->vaults->method('findByUid')->willReturn(
			$this->vaultEntity(lockdown: new \DateTime('now', new \DateTimeZone('UTC'))),
		);

		$result = $this->svc->verifyUnlock('alice', 'sess-1', 'unlock', base64_encode($nonceRaw), null);
		$this->assertTrue($result['ok']);
		$this->assertFalse($result['locked_down']);
		$this->assertTrue($this->svc->isKeyVerified('alice', 'sess-1'));

		$this->assertVaultError(
			fn () => $this->svc->verifyUnlock('alice', 'sess-1', 'unlock', base64_encode($nonceRaw), null),
			'unlock_challenge_invalid',
			403,
		);
		$this->assertSame(2, $calls);
	}

	public function testUnlockWrongOpRejectedAndConsumed(): void
	{
		$nonceRaw = random_bytes(32);
		$entity = $this->unlockEntity('sess-1', hash('sha256', $nonceRaw));
		$this->unlocks->expects($this->once())->method('consume')->willReturn($entity);
		$this->vaults->method('findByUid')->willReturn(
			$this->vaultEntity(lockdown: new \DateTime('now', new \DateTimeZone('UTC'))),
		);
		// A replayed unlock response presented as another op must fail —
		// and the challenge is still consumed (consume-first).
		$this->assertVaultError(
			fn () => $this->svc->verifyUnlock('alice', 'sess-1', 'alive', base64_encode($nonceRaw), null),
			'unlock_challenge_invalid',
			403,
		);
	}

	public function testUnlockForeignSessionRejected(): void
	{
		$nonceRaw = random_bytes(32);
		$this->unlocks->method('consume')->willReturn(null); // session-hash mismatch in store
		$this->vaults->method('findByUid')->willReturn(
			$this->vaultEntity(lockdown: new \DateTime('now', new \DateTimeZone('UTC'))),
		);
		$this->assertVaultError(
			fn () => $this->svc->verifyUnlock('alice', 'other-session', 'unlock', base64_encode($nonceRaw), null),
			'unlock_challenge_invalid',
			403,
		);
		$this->assertFalse($this->svc->isKeyVerified('alice', 'other-session'));
	}

	public function testUnlockExpiredChallengeRejected(): void
	{
		$nonceRaw = random_bytes(32);
		$entity = $this->unlockEntity('sess-1', hash('sha256', $nonceRaw), ttl: -60);
		$this->unlocks->method('consume')->willReturn($entity);
		$this->vaults->method('findByUid')->willReturn(
			$this->vaultEntity(lockdown: new \DateTime('now', new \DateTimeZone('UTC'))),
		);
		$this->assertVaultError(
			fn () => $this->svc->verifyUnlock('alice', 'sess-1', 'unlock', base64_encode($nonceRaw), null),
			'unlock_challenge_invalid',
			403,
		);
	}

	// ── VC-19 alive check-in (SEC-A02 op-label both directions) ────────

	public function testAliveChallengeCarriesAliveOp(): void
	{
		$kp = sodium_crypto_box_keypair();
		$vault = $this->vaultEntity();
		$vault->setPubkey(base64_encode(sodium_crypto_box_publickey($kp)));
		$this->vaults->method('findByUid')->willReturn($vault);
		$captured = null;
		$this->unlocks->method('insert')->willReturnCallback(function ($e) use (&$captured) {
			$captured = $e;
			return $e;
		});
		$challenge = $this->svc->issueAliveChallenge('alice', 'sess-1');
		$this->assertSame('alive', $challenge['op']);
		$env = json_decode($challenge['sealed'], true);
		$plain = sodium_crypto_box_seal_open(base64_decode($env['c']), $kp);
		$payload = json_decode((string)$plain, true);
		$this->assertSame('alive', $payload['op']);
		$this->assertSame('alive', $captured->getOp());
	}

	public function testVerifyAliveRefreshesWithoutMarkingVerified(): void
	{
		$aliveCalls = [];
		$svc = new VaultKeyService(
			$this->vaults,
			$this->unlocks,
			$this->audit,
			$this->session,
			static function (string $uid) use (&$aliveCalls): void {
				$aliveCalls[] = $uid;
			},
		);
		$nonceRaw = random_bytes(32);
		$entity = $this->unlockEntity('sess-1', hash('sha256', $nonceRaw), 'alive');
		$this->unlocks->method('consume')->willReturn($entity);
		// Owner vault stays in lockdown — an alive proof must NOT unfreeze.
		$this->vaults->method('findByUid')->willReturn(
			$this->vaultEntity(lockdown: new \DateTime('now', new \DateTimeZone('UTC'))),
		);
		$this->vaults->expects($this->never())->method('updateCas');

		$result = $svc->verifyAlive('alice', 'sess-1', 'alive', base64_encode($nonceRaw), null);
		$this->assertTrue($result['ok']);
		$this->assertSame(['alice'], $aliveCalls);
		// Alive is NOT an unlock: no key-verified session, no lockdown clear.
		$this->assertFalse($svc->isKeyVerified('alice', 'sess-1'));
	}

	public function testAliveResponseRejectedAtUnlock(): void
	{
		$nonceRaw = random_bytes(32);
		$entity = $this->unlockEntity('sess-1', hash('sha256', $nonceRaw), 'alive');
		$this->unlocks->method('consume')->willReturn($entity);
		$this->vaults->method('findByUid')->willReturn($this->vaultEntity());
		$this->assertVaultError(
			fn () => $this->svc->verifyUnlock('alice', 'sess-1', 'alive', base64_encode($nonceRaw), null),
			'unlock_challenge_invalid',
			403,
		);
	}

	public function testUnlockResponseRejectedAtAlive(): void
	{
		$nonceRaw = random_bytes(32);
		$entity = $this->unlockEntity('sess-1', hash('sha256', $nonceRaw), 'unlock');
		$this->unlocks->method('consume')->willReturn($entity);
		$this->vaults->method('findByUid')->willReturn($this->vaultEntity());
		$this->assertVaultError(
			fn () => $this->svc->verifyAlive('alice', 'sess-1', 'unlock', base64_encode($nonceRaw), null),
			'unlock_challenge_invalid',
			403,
		);
	}

	public function testUnlockProofFeedsAliveHook(): void
	{
		$aliveCalls = [];
		$svc = new VaultKeyService(
			$this->vaults,
			$this->unlocks,
			$this->audit,
			$this->session,
			static function (string $uid) use (&$aliveCalls): void {
				$aliveCalls[] = $uid;
			},
		);
		$nonceRaw = random_bytes(32);
		$entity = $this->unlockEntity('sess-1', hash('sha256', $nonceRaw), 'unlock');
		$this->unlocks->method('consume')->willReturn($entity);
		$this->vaults->method('findByUid')->willReturn($this->vaultEntity());
		$svc->verifyUnlock('alice', 'sess-1', 'unlock', base64_encode($nonceRaw), null);
		$this->assertSame(['alice'], $aliveCalls);
	}
}
