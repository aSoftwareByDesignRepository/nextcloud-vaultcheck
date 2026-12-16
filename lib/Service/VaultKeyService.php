<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Alexander Mäule <info@software-by-design.de>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\VaultCheck\Service;

use OCA\VaultCheck\Db\UnlockEntity;
use OCA\VaultCheck\Db\UnlockMapper;
use OCA\VaultCheck\Db\VaultEntity;
use OCA\VaultCheck\Db\VaultMapper;
use OCA\VaultCheck\Exception\VaultException;
use OCA\VaultCheck\Support\UniqueConflict;
use OCP\ISession;

/**
 * Vault key lifecycle (VC-01, SEC-A01/A02, SEC-B01).
 *
 * The server stores only client-produced AEAD envelopes (F3:
 * {"v":1,"alg":"xchacha20poly1305-ietf","n":b64(24B),"c":b64}) and the
 * X25519 public key. It never sees a passphrase, VMK, or secret key.
 *
 * Wire aliases accepted on input (canonical snake_case plus the JS core's
 * camelCase names): salt/saltB64, salt2/salt2B64, pubkey/pubkeyB64,
 * wrapped_vmk_pass/wrappedVmkPass, wrapped_vmk_recovery/
 * wrappedVmkRecovery, wrapped_sk/wrappedSk, kdf/kdfParams (m,t,p,
 * outLen|out_len).
 *
 * Lockdown/unlock: GET unlock-challenge issues a sealed nonce any time
 * the caller wants this session key-verified (issuing one is harmless —
 * only the key holder can unseal; outside lockdown this is the normal
 * rotation-proof path, inside lockdown the only unfreeze path). The
 * sealed payload embeds {"op":"unlock","nonce":b64} (SEC-A02);
 * verification consumes the stored challenge FIRST (atomic delete), then
 * checks op label, expiry, session binding and the nonce hash. A
 * successful unlock marks the session key-verified — the gate for pubkey
 * mutation and the source of the proof_of_current nonce required by
 * rotation — and clears lockdown when one is active.
 */
class VaultKeyService
{
	public const OP_UNLOCK = 'unlock';
	/** VC-19: same unseal primitive, separate op label — a response minted for one op never verifies for the other. */
	public const OP_ALIVE = 'alive';
	public const ENVELOPE_ALG = 'xchacha20poly1305-ietf';
	public const SEAL_ALG = 'x25519-seal';
	public const KDF_FLOOR_M = 19456;
	public const KDF_FLOOR_T = 2;
	public const KDF_FLOOR_P = 1;
	public const SALT_BYTES = 32;
	public const CHALLENGE_TTL_SECONDS = 300;
	public const CHALLENGE_ISSUE_CAP = 10;
	/** ADV-07 strict-envelope bounds. */
	public const MAX_ENVELOPE_BYTES = 131072;
	public const MIN_CIPHER_BYTES = 16;
	public const MAX_CIPHER_BYTES = 65552;
	/** Wrapped 32-byte key material: 32 B key + 16 B Poly1305 tag. */
	public const WRAPPED_KEY_BYTES = 48;
	/** Sealed 32-byte collection key: 32 B key + 48 B box overhead. */
	public const SEALED_CK_BYTES = 80;

	private const SESSION_UID_KEY = 'vaultcheck_kv_uid';
	private const SESSION_NONCE_KEY = 'vaultcheck_kv_nonce_hash';
	private const SESSION_HASH_KEY = 'vaultcheck_kv_session_hash';

	/** @var array<string,array{uid:string,nonceHash:string}> in-process fallback */
	private array $verifiedMemory = [];

	public function __construct(
		private readonly VaultMapper $vaults,
		private readonly UnlockMapper $unlocks,
		private readonly AuditService $audit,
		private readonly ?ISession $session = null,
		private readonly ?\Closure $aliveHook = null,
	) {
	}

	// ── validation helpers (shared with ItemService) ─────────────────────

	/** Strict-ish base64: standard or URL-safe alphabet, padding optional. */
	public static function decodeB64(string $value): ?string
	{
		$value = trim($value);
		if ($value === '') {
			return null;
		}
		$std = strtr($value, '-_', '+/');
		$rem = strlen($std) % 4;
		if ($rem !== 0) {
			$std .= str_repeat('=', 4 - $rem);
		}
		$raw = base64_decode($std, true);
		return $raw === false ? null : $raw;
	}

	/**
	 * Extract the KDF block (kdf|kdfParams|kdf_params, or flat kdf_m/kdf_t/
	 * kdf_p/kdf_outlen fields) and enforce the hard floor:
	 * m>=19456, t>=2, p>=1, outLen==32 — else 422 kdf_params_unsupported.
	 *
	 * @param array<string,mixed> $params
	 * @return array{algo:string,m:int,t:int,p:int,outLen:int}
	 */
	public static function assertKdfFloor(array $params): array
	{
		$kdf = null;
		foreach (['kdf', 'kdfParams', 'kdf_params'] as $key) {
			if (isset($params[$key]) && is_array($params[$key])) {
				$kdf = $params[$key];
				break;
			}
		}
		if ($kdf === null && (isset($params['kdf_m']) || isset($params['kdfM']))) {
			$kdf = [
				'm' => $params['kdf_m'] ?? $params['kdfM'] ?? null,
				't' => $params['kdf_t'] ?? $params['kdfT'] ?? null,
				'p' => $params['kdf_p'] ?? $params['kdfP'] ?? null,
				'outLen' => $params['kdf_outlen'] ?? $params['kdf_outLen'] ?? $params['kdfOutlen'] ?? null,
			];
		}
		$unsupported = static fn (): VaultException => new VaultException(
			'kdf_params_unsupported',
			'Unsupported KDF parameters',
			422,
		);
		if ($kdf === null) {
			throw $unsupported();
		}
		$algo = $kdf['algo'] ?? 'argon2id';
		$m = $kdf['m'] ?? null;
		$t = $kdf['t'] ?? null;
		$p = $kdf['p'] ?? 1;
		$outLen = $kdf['outLen'] ?? $kdf['out_len'] ?? $kdf['outlen'] ?? 32;
		if (!is_string($algo) || $algo !== 'argon2id'
			|| !is_int($m) || !is_int($t) || !is_int($p) || !is_int($outLen)
			|| $m < self::KDF_FLOOR_M || $t < self::KDF_FLOOR_T || $p < self::KDF_FLOOR_P
			|| $outLen !== 32) {
			throw $unsupported();
		}
		return ['algo' => 'argon2id', 'm' => $m, 't' => $t, 'p' => $p, 'outLen' => 32];
	}

	/**
	 * Enforce the F3 AEAD envelope strictly (ADV-07). Shape/lengths only —
	 * the server cannot (and must not try to) verify contents, but the
	 * intake gate is exact so no other alg/shape can be smuggled in:
	 * total JSON ≤128 KiB, exact key set {v,alg,n,c}, v===1 (int), alg
	 * pinned, n/c strict canonical base64, nonce exactly 24 B, and the
	 * decoded ciphertext either exactly $exactCipherBytes (wrapped key
	 * material: 48 B = 32 B key + 16 B tag) or within
	 * [MIN_CIPHER_BYTES, MAX_CIPHER_BYTES] by default.
	 *
	 * $maxCipherBytes raises the default upper bound only (file payloads,
	 * VC-12 ≤2 MiB); the lower bound stays MIN_CIPHER_BYTES.
	 *
	 * @throws VaultException validation_failed (422)
	 */
	public static function assertValidEnvelope(string $json, string $field, ?int $exactCipherBytes = null, ?int $maxCipherBytes = null, ?int $maxEnvelopeBytes = null): void
	{
		$fail = static fn (): VaultException => new VaultException(
			'validation_failed',
			'Invalid envelope for ' . $field,
			422,
		);
		if (strlen($json) > ($maxEnvelopeBytes ?? self::MAX_ENVELOPE_BYTES)) {
			throw $fail();
		}
		$env = json_decode($json, true);
		if (!is_array($env)) {
			throw $fail();
		}
		$keys = array_keys($env);
		sort($keys);
		if ($keys !== ['alg', 'c', 'n', 'v']
			|| ($env['v'] ?? null) !== 1
			|| ($env['alg'] ?? null) !== self::ENVELOPE_ALG
			|| !is_string($env['n']) || !is_string($env['c'])) {
			throw $fail();
		}
		foreach (['n', 'c'] as $part) {
			$b64 = $env[$part];
			if (preg_match('/^[A-Za-z0-9+\/]+={0,2}$/', $b64) !== 1
				|| strlen($b64) % 4 !== 0) {
				throw $fail();
			}
		}
		$nonce = base64_decode($env['n'], true);
		$cipher = base64_decode($env['c'], true);
		if ($nonce === false || strlen($nonce) !== 24 || $cipher === false) {
			throw $fail();
		}
		$cipherLen = strlen($cipher);
		if ($exactCipherBytes !== null) {
			if ($cipherLen !== $exactCipherBytes) {
				throw $fail();
			}
		} elseif ($cipherLen < self::MIN_CIPHER_BYTES || $cipherLen > ($maxCipherBytes ?? self::MAX_CIPHER_BYTES)) {
			throw $fail();
		}
	}

	/**
	 * Strict intake gate for sealed-box envelopes (VC-08 member wraps):
	 * exact keys {v,alg,c}, v===1, alg pinned to the seal alg, c strict
	 * canonical base64 decoding to exactly $exactCipherBytes (80 B for a
	 * sealed 32-byte collection key).
	 *
	 * @throws VaultException validation_failed (422)
	 */
	public static function assertValidSealEnvelope(string $json, string $field, ?int $exactCipherBytes = self::SEALED_CK_BYTES): void
	{
		$fail = static fn (): VaultException => new VaultException(
			'validation_failed',
			'Invalid seal envelope for ' . $field,
			422,
		);
		if (strlen($json) > self::MAX_ENVELOPE_BYTES) {
			throw $fail();
		}
		$env = json_decode($json, true);
		if (!is_array($env)) {
			throw $fail();
		}
		$keys = array_keys($env);
		sort($keys);
		if ($keys !== ['alg', 'c', 'v']
			|| ($env['v'] ?? null) !== 1
			|| ($env['alg'] ?? null) !== self::SEAL_ALG
			|| !is_string($env['c'])) {
			throw $fail();
		}
		$b64 = $env['c'];
		if (preg_match('/^[A-Za-z0-9+\/]+={0,2}$/', $b64) !== 1 || strlen($b64) % 4 !== 0) {
			throw $fail();
		}
		$cipher = base64_decode($b64, true);
		if ($cipher === false) {
			throw $fail();
		}
		if ($exactCipherBytes !== null && strlen($cipher) !== $exactCipherBytes) {
			throw $fail();
		}
	}

	/**
	 * @param array<string,mixed> $params
	 * @return array{0:bool,1:mixed} [present, value] for the first alias found
	 */
	public static function pickParam(array $params, string ...$names): array
	{
		foreach ($names as $name) {
			if (array_key_exists($name, $params)) {
				return [true, $params[$name]];
			}
		}
		return [false, null];
	}

	private static function stringField(array $params, string $field, string ...$aliases): string
	{
		[, $value] = self::pickParam($params, $field, ...$aliases);
		if (!is_string($value) || $value === '') {
			throw new VaultException('validation_failed', sprintf('Missing or invalid field: %s', $field), 422);
		}
		return $value;
	}

	private static function assertSaltPair(string $saltB64, string $salt2B64): void
	{
		$salt = self::decodeB64($saltB64);
		$salt2 = self::decodeB64($salt2B64);
		if ($salt === null || strlen($salt) !== self::SALT_BYTES
			|| $salt2 === null || strlen($salt2) !== self::SALT_BYTES) {
			throw new VaultException('validation_failed', 'Salts must be base64-encoded 32-byte values', 422);
		}
		// SEC-A01: salt2 is an independent CSPRNG value — equality is fatal.
		if (hash_equals($salt, $salt2)) {
			throw new VaultException('validation_failed', 'salt and salt2 must differ', 422);
		}
	}

	private static function assertPubkey(string $pubkeyB64): void
	{
		$raw = self::decodeB64($pubkeyB64);
		if ($raw === null || strlen($raw) !== SODIUM_CRYPTO_BOX_PUBLICKEYBYTES) {
			throw new VaultException('validation_failed', 'Pubkey must be a base64-encoded 32-byte X25519 key', 422);
		}
	}

	// ── lifecycle ─────────────────────────────────────────────────────────

	public function getVault(string $uid): ?VaultEntity
	{
		return $this->vaults->findByUid($uid);
	}

	/** VC-01 pubkey discovery (TOFU+pinning is client-side, §5). */
	public function pubkeyFor(string $uid): ?string
	{
		$vault = $this->vaults->findByUid($uid);
		return $vault?->getPubkey();
	}

	/**
	 * Persist a mutated vault row under CAS on its pre-mutation version.
	 * Zero affected rows = a concurrent mutation won → 409.
	 */
	private function persistCas(VaultEntity $vault, int $expectedVersion): VaultEntity
	{
		if (!$this->vaults->updateCas($vault, $expectedVersion)) {
			throw new VaultException('version_conflict', 'Vault version conflict — refresh and retry', 409);
		}
		return $vault;
	}

	public function requireVault(string $uid): VaultEntity
	{
		$vault = $this->vaults->findByUid($uid);
		if ($vault === null) {
			throw new VaultException('vault_not_found', 'Vault not found', 404);
		}
		return $vault;
	}

	/**
	 * @param array<string,mixed> $params wire body (see class docblock)
	 */
	public function init(string $uid, array $params, ?string $ip): VaultEntity
	{
		$kdf = self::assertKdfFloor($params);
		$salt = self::stringField($params, 'salt', 'saltB64', 'salt_b64');
		$salt2 = self::stringField($params, 'salt2', 'salt2B64', 'salt2_b64');
		self::assertSaltPair($salt, $salt2);
		$pubkey = self::stringField($params, 'pubkey', 'pubkeyB64', 'publicKey', 'public_key');
		self::assertPubkey($pubkey);
		$wrappedPass = self::stringField($params, 'wrapped_vmk_pass', 'wrappedVmkPass');
		$wrappedRecovery = self::stringField($params, 'wrapped_vmk_recovery', 'wrappedVmkRecovery');
		$wrappedSk = self::stringField($params, 'wrapped_sk', 'wrappedSk');
		self::assertValidEnvelope($wrappedPass, 'wrapped_vmk_pass', self::WRAPPED_KEY_BYTES);
		self::assertValidEnvelope($wrappedRecovery, 'wrapped_vmk_recovery', self::WRAPPED_KEY_BYTES);
		self::assertValidEnvelope($wrappedSk, 'wrapped_sk', self::WRAPPED_KEY_BYTES);

		if ($this->vaults->findByUid($uid) !== null) {
			throw new VaultException('vault_exists', 'Vault already exists', 409);
		}
		$now = new \DateTime('now', new \DateTimeZone('UTC'));
		$vault = new VaultEntity();
		$vault->setUid($uid);
		$vault->setSchemaVersion(1);
		$vault->setSalt($salt);
		$vault->setSalt2($salt2);
		$vault->setPubkey($pubkey);
		$vault->setWrappedVmkPass($wrappedPass);
		$vault->setWrappedVmkRecovery($wrappedRecovery);
		$vault->setWrappedSk($wrappedSk);
		$vault->setKdfAlgo($kdf['algo']);
		$vault->setKdfM($kdf['m']);
		$vault->setKdfT($kdf['t']);
		$vault->setKdfP($kdf['p']);
		$vault->setKdfOutlen($kdf['outLen']);
		$vault->setVersion(1);
		$vault->setLockdownAt(null);
		$vault->setCreatedAt($now);
		$vault->setUpdatedAt($now);
		try {
			$vault = $this->vaults->insert($vault);
		} catch (\Throwable $e) {
			if (UniqueConflict::isUniqueConstraintViolation($e)) {
				throw new VaultException('vault_exists', 'Vault already exists', 409, $e);
			}
			throw $e;
		}
		$this->audit->record($uid, 'vault_init', null, $ip);
		return $vault;
	}

	/**
	 * Rotation (passphrase change): CAS on base_version + proof_of_current
	 * (SEC-B01) — the nonce plaintext from a consumed unlock challenge in a
	 * key-verified session. Only fields present in $params are replaced;
	 * the RESULTING salt pair and KDF params are re-validated.
	 *
	 * @param array<string,mixed> $params
	 */
	public function rotate(string $uid, array $params, string $sessionId, ?string $ip): VaultEntity
	{
		$vault = $this->requireVault($uid);
		if ($vault->getLockdownAt() !== null) {
			throw new VaultException('forbidden', 'Vault mutations are frozen during lockdown', 403);
		}
		[, $baseVersion] = self::pickParam($params, 'base_version', 'baseVersion');
		if (!is_int($baseVersion)) {
			throw new VaultException('validation_failed', 'base_version (int) is required', 422);
		}
		if ($baseVersion !== (int)$vault->getVersion()) {
			throw new VaultException('version_conflict', 'Vault version conflict — refresh and retry', 409);
		}
		[, $proof] = self::pickParam($params, 'proof_of_current', 'proofOfCurrent');
		if (!is_string($proof) || $proof === '' || !$this->isKeyVerified($uid, $sessionId)) {
			throw new VaultException('forbidden', 'proof_of_current from a key-verified session is required', 403);
		}
		$proofRaw = self::decodeB64($proof);
		$expectedHash = $this->verifiedNonceHash($sessionId);
		if ($proofRaw === null || $expectedHash === null
			|| !hash_equals($expectedHash, hash('sha256', $proofRaw))) {
			throw new VaultException('forbidden', 'proof_of_current does not match this session', 403);
		}

		// Candidate resulting state.
		$salt = $vault->getSalt();
		$salt2 = $vault->getSalt2();
		[$hasSalt, $v] = self::pickParam($params, 'salt', 'saltB64', 'salt_b64');
		if ($hasSalt) {
			if (!is_string($v) || $v === '') {
				throw new VaultException('validation_failed', 'Invalid salt', 422);
			}
			$salt = $v;
		}
		[$hasSalt2, $v] = self::pickParam($params, 'salt2', 'salt2B64', 'salt2_b64');
		if ($hasSalt2) {
			if (!is_string($v) || $v === '') {
				throw new VaultException('validation_failed', 'Invalid salt2', 422);
			}
			$salt2 = $v;
		}
		self::assertSaltPair($salt, $salt2);

		$kdf = [
			'algo' => $vault->getKdfAlgo(),
			'm' => (int)$vault->getKdfM(),
			't' => (int)$vault->getKdfT(),
			'p' => (int)$vault->getKdfP(),
			'outLen' => (int)$vault->getKdfOutlen(),
		];
		if (isset($params['kdf']) || isset($params['kdfParams']) || isset($params['kdf_params'])
			|| isset($params['kdf_m']) || isset($params['kdfM'])) {
			$kdf = self::assertKdfFloor($params);
		}

		$pubkey = $vault->getPubkey();
		[$hasPubkey, $v] = self::pickParam($params, 'pubkey', 'pubkeyB64', 'publicKey', 'public_key');
		if ($hasPubkey) {
			if (!is_string($v) || $v === '') {
				throw new VaultException('validation_failed', 'Invalid pubkey', 422);
			}
			self::assertPubkey($v);
			$pubkey = $v;
		}
		$wrappedPass = $vault->getWrappedVmkPass();
		[$has, $v] = self::pickParam($params, 'wrapped_vmk_pass', 'wrappedVmkPass');
		if ($has) {
			if (!is_string($v)) {
				throw new VaultException('validation_failed', 'Invalid wrapped_vmk_pass', 422);
			}
			self::assertValidEnvelope($v, 'wrapped_vmk_pass', self::WRAPPED_KEY_BYTES);
			$wrappedPass = $v;
		}
		$wrappedRecovery = $vault->getWrappedVmkRecovery();
		[$has, $v] = self::pickParam($params, 'wrapped_vmk_recovery', 'wrappedVmkRecovery');
		if ($has) {
			if (!is_string($v)) {
				throw new VaultException('validation_failed', 'Invalid wrapped_vmk_recovery', 422);
			}
			self::assertValidEnvelope($v, 'wrapped_vmk_recovery', self::WRAPPED_KEY_BYTES);
			$wrappedRecovery = $v;
		}
		$wrappedSk = $vault->getWrappedSk();
		[$has, $v] = self::pickParam($params, 'wrapped_sk', 'wrappedSk');
		if ($has) {
			if (!is_string($v)) {
				throw new VaultException('validation_failed', 'Invalid wrapped_sk', 422);
			}
			self::assertValidEnvelope($v, 'wrapped_sk', self::WRAPPED_KEY_BYTES);
			$wrappedSk = $v;
		}

		$expectedVersion = (int)$vault->getVersion();
		$vault->setSalt($salt);
		$vault->setSalt2($salt2);
		$vault->setPubkey($pubkey);
		$vault->setWrappedVmkPass($wrappedPass);
		$vault->setWrappedVmkRecovery($wrappedRecovery);
		$vault->setWrappedSk($wrappedSk);
		$vault->setKdfAlgo($kdf['algo']);
		$vault->setKdfM($kdf['m']);
		$vault->setKdfT($kdf['t']);
		$vault->setKdfP($kdf['p']);
		$vault->setKdfOutlen($kdf['outLen']);
		$vault->setVersion($expectedVersion + 1);
		$vault->setUpdatedAt(new \DateTime('now', new \DateTimeZone('UTC')));
		$vault = $this->persistCas($vault, $expectedVersion);
		$this->audit->record($uid, 'vault_rotate', null, $ip);
		return $vault;
	}

	/**
	 * Pubkey-only mutation (key-mutation gate): requires a key-verified
	 * session, else 403 pubkey_mutation_forbidden. Optional CAS via
	 * base_version when supplied.
	 *
	 * @param array<string,mixed> $params
	 */
	public function updatePubkey(string $uid, array $params, string $sessionId, ?string $ip): VaultEntity
	{
		$vault = $this->requireVault($uid);
		if ($vault->getLockdownAt() !== null) {
			throw new VaultException('forbidden', 'Vault mutations are frozen during lockdown', 403);
		}
		if (!$this->isKeyVerified($uid, $sessionId)) {
			throw new VaultException('pubkey_mutation_forbidden', 'A key-verified session is required to change the pubkey', 403);
		}
		[, $baseVersion] = self::pickParam($params, 'base_version', 'baseVersion');
		if ($baseVersion !== null) {
			if (!is_int($baseVersion)) {
				throw new VaultException('validation_failed', 'base_version must be an int', 422);
			}
			if ($baseVersion !== (int)$vault->getVersion()) {
				throw new VaultException('version_conflict', 'Vault version conflict — refresh and retry', 409);
			}
		}
		$pubkey = self::stringField($params, 'pubkey', 'pubkeyB64', 'publicKey', 'public_key');
		self::assertPubkey($pubkey);

		$expectedVersion = (int)$vault->getVersion();
		$vault->setPubkey($pubkey);
		[$has, $v] = self::pickParam($params, 'wrapped_sk', 'wrappedSk');
		if ($has) {
			if (!is_string($v)) {
				throw new VaultException('validation_failed', 'Invalid wrapped_sk', 422);
			}
			self::assertValidEnvelope($v, 'wrapped_sk', self::WRAPPED_KEY_BYTES);
			$vault->setWrappedSk($v);
		}
		$vault->setVersion($expectedVersion + 1);
		$vault->setUpdatedAt(new \DateTime('now', new \DateTimeZone('UTC')));
		$vault = $this->persistCas($vault, $expectedVersion);
		$this->audit->record($uid, 'vault_pubkey_put', null, $ip);
		return $vault;
	}

	public function lockdown(string $uid, ?string $ip): VaultEntity
	{
		$vault = $this->requireVault($uid);
		if ($vault->getLockdownAt() !== null) {
			return $vault; // idempotent
		}
		$expectedVersion = (int)$vault->getVersion();
		$vault->setLockdownAt(new \DateTime('now', new \DateTimeZone('UTC')));
		$vault->setVersion($expectedVersion + 1);
		$vault->setUpdatedAt(new \DateTime('now', new \DateTimeZone('UTC')));
		$vault = $this->persistCas($vault, $expectedVersion);
		$this->audit->record($uid, 'vault_lockdown', null, $ip);
		return $vault;
	}

	/**
	 * Issue a single-use unlock challenge sealed to the stored pubkey.
	 * Available any time (issuing is harmless — only the key holder can
	 * unseal): during lockdown it is the unfreeze path, otherwise it is
	 * how a session becomes key-verified for rotation/pubkey mutation.
	 * The client unseals {"op":"unlock","nonce":b64} and POSTs it to /unlock.
	 *
	 * @return array{sealed:string,op:string,expires_at:string}
	 */
	public function issueUnlockChallenge(string $uid, string $sessionId): array
	{
		return $this->issueChallenge($uid, $sessionId, self::OP_UNLOCK);
	}

	/**
	 * VC-19 alive check-in challenge — identical primitive to unlock,
	 * but the sealed payload + stored row carry op 'alive' so the
	 * response cannot be spent as an unlock (and vice versa).
	 *
	 * @return array{sealed:string,op:string,expires_at:string}
	 */
	public function issueAliveChallenge(string $uid, string $sessionId): array
	{
		return $this->issueChallenge($uid, $sessionId, self::OP_ALIVE);
	}

	/**
	 * @return array{sealed:string,op:string,expires_at:string}
	 */
	private function issueChallenge(string $uid, string $sessionId, string $op): array
	{
		$vault = $this->requireVault($uid);
		$pubkeyRaw = self::decodeB64($vault->getPubkey());
		if ($pubkeyRaw === null || strlen($pubkeyRaw) !== SODIUM_CRYPTO_BOX_PUBLICKEYBYTES) {
			throw new VaultException('validation_failed', 'Stored pubkey is invalid', 422);
		}
		$nonceRaw = random_bytes(32);
		$payload = json_encode([
			'op' => $op,
			'nonce' => base64_encode($nonceRaw),
		], JSON_THROW_ON_ERROR);
		$sealedRaw = sodium_crypto_box_seal($payload, $pubkeyRaw);
		$envelope = json_encode([
			'v' => 1,
			'alg' => self::SEAL_ALG,
			'c' => base64_encode($sealedRaw),
		], JSON_THROW_ON_ERROR);

		$now = new \DateTime('now', new \DateTimeZone('UTC'));
		// BL-7: issuance is bounded — every GET wrote a row otherwise,
		// and the daily purge was the only brake. Sweep this user's
		// expired rows, then cap concurrent open challenges per
		// uid+session+op; a scraper hits 429 instead of growing the table.
		$this->unlocks->deleteExpiredByUid($uid, $now);
		$active = $this->unlocks->countActiveByUidSessionOp($uid, hash('sha256', $sessionId), $op, $now);
		if ($active >= self::CHALLENGE_ISSUE_CAP) {
			throw new VaultException('rate_limited', 'Too many open challenges — use the latest one or wait for it to expire.', 429);
		}
		$expires = (clone $now)->modify('+' . self::CHALLENGE_TTL_SECONDS . ' seconds');
		$challenge = new UnlockEntity();
		$challenge->setUid($uid);
		$challenge->setSessionHash(hash('sha256', $sessionId));
		$challenge->setOp($op);
		$challenge->setNonceHash(hash('sha256', $nonceRaw));
		$challenge->setExpiresAt($expires);
		$challenge->setCreatedAt($now);
		try {
			$this->unlocks->insert($challenge);
		} catch (\Throwable $e) {
			if (UniqueConflict::isUniqueConstraintViolation($e)) {
				throw new VaultException('unlock_challenge_conflict', 'Unlock challenge conflict — request a fresh challenge', 409, $e);
			}
			throw $e;
		}

		return [
			'sealed' => $envelope,
			'op' => $op,
			'expires_at' => $expires->format(DATE_ATOM),
		];
	}

	/**
	 * Verify an unlock response. Consume-first: the stored challenge is
	 * deleted atomically BEFORE op/expiry/nonce checks, so any captured
	 * response is single-use even on failure. On success the session is
	 * marked key-verified and any lockdown is cleared.
	 *
	 * @return array{ok:true,locked_down:bool}
	 */
	public function verifyUnlock(string $uid, string $sessionId, string $op, string $nonceB64, ?string $ip): array
	{
		$vault = $this->requireVault($uid);
		$challenge = $this->consumeVerifiedChallenge($uid, $sessionId, $op, $nonceB64, self::OP_UNLOCK);
		$nonceHash = $challenge->getNonceHash();

		$this->markKeyVerified($uid, $sessionId, $nonceHash);
		$wasLocked = $vault->getLockdownAt() !== null;
		if ($wasLocked) {
			$expectedVersion = (int)$vault->getVersion();
			$vault->setLockdownAt(null);
			$vault->setVersion($expectedVersion + 1);
			$vault->setUpdatedAt(new \DateTime('now', new \DateTimeZone('UTC')));
			$this->persistCas($vault, $expectedVersion);
		}
		$this->audit->record($uid, 'vault_unlock', null, $ip);
		// A successful unseal IS key-possession proof — it feeds the
		// dead man's switch timer (VC-19 alive source).
		$this->touchAlive($uid);
		return ['ok' => true, 'locked_down' => $vault->getLockdownAt() !== null];
	}

	/**
	 * VC-19 alive check-in: verify an op='alive' unseal response and
	 * refresh the owner's last_alive_at via the injected hook. Unlike
	 * verifyUnlock this does NOT mark the session key-verified and
	 * does NOT clear a lockdown — the alive proof is not an unlock.
	 *
	 * @return array{ok:true}
	 */
	public function verifyAlive(string $uid, string $sessionId, string $op, string $nonceB64, ?string $ip): array
	{
		$this->requireVault($uid);
		$this->consumeVerifiedChallenge($uid, $sessionId, $op, $nonceB64, self::OP_ALIVE);
		$this->audit->record($uid, 'dms_alive', null, $ip);
		$this->touchAlive($uid);
		return ['ok' => true];
	}

	/**
	 * Consume-first challenge verification for a fixed expected op:
	 * the stored row is deleted atomically before any check (replay-
	 * safe even on failure), then the submitted op label AND the
	 * stored op must both equal $expectedOp — so a response minted as
	 * 'alive' fails at /unlock and an 'unlock' response fails at
	 * /alive (SEC-A02 both directions).
	 */
	private function consumeVerifiedChallenge(string $uid, string $sessionId, string $op, string $nonceB64, string $expectedOp): UnlockEntity
	{
		$invalid = static fn (): VaultException => new VaultException(
			'unlock_challenge_invalid',
			'Invalid or expired challenge',
			403,
		);

		$nonceRaw = self::decodeB64($nonceB64);
		if ($nonceRaw === null) {
			throw $invalid();
		}
		$nonceHash = hash('sha256', $nonceRaw);
		$sessionHash = hash('sha256', $sessionId);
		// Consume FIRST — before trusting the submitted op label or nonce.
		$challenge = $this->unlocks->consume($uid, $sessionHash, $nonceHash);
		if ($challenge === null) {
			throw $invalid();
		}
		if (!hash_equals($expectedOp, $op) || !hash_equals($expectedOp, $challenge->getOp())) {
			throw $invalid(); // wrong-op (SEC-A02) — already consumed above
		}
		if (!hash_equals($challenge->getNonceHash(), $nonceHash)) {
			throw $invalid();
		}
		if ($challenge->getExpiresAt() <= new \DateTime('now', new \DateTimeZone('UTC'))) {
			throw $invalid();
		}
		return $challenge;
	}

	/** Best-effort hook: refresh the DMS last_alive_at for a proven-alive uid. */
	private function touchAlive(string $uid): void
	{
		if ($this->aliveHook === null) {
			return;
		}
		try {
			($this->aliveHook)($uid);
		} catch (\Throwable) {
			// A DMS bookkeeping failure must never break the unseal path.
		}
	}

	// ── key-verified session state ────────────────────────────────────────

	public function markKeyVerified(string $uid, string $sessionId, string $nonceHash): void
	{
		if ($sessionId !== '') {
			$this->verifiedMemory[$sessionId] = ['uid' => $uid, 'nonceHash' => $nonceHash];
		}
		if ($this->session !== null) {
			try {
				$this->session->set(self::SESSION_UID_KEY, $uid);
				$this->session->set(self::SESSION_NONCE_KEY, $nonceHash);
				$this->session->set(self::SESSION_HASH_KEY, hash('sha256', $sessionId));
			} catch (\Throwable) {
				// No live PHP session (e.g. app-password request) — the
				// in-memory map above is the fallback for this process.
			}
		}
	}

	public function isKeyVerified(string $uid, string $sessionId): bool
	{
		return $this->verifiedNonceHash($sessionId) !== null
			&& $this->verifiedUid($sessionId) !== null
			&& hash_equals((string)$this->verifiedUid($sessionId), $uid);
	}

	public function verifiedNonceHash(string $sessionId): ?string
	{
		if ($sessionId !== '' && isset($this->verifiedMemory[$sessionId])) {
			return $this->verifiedMemory[$sessionId]['nonceHash'];
		}
		if ($this->session !== null) {
			try {
				$hash = $this->session->get(self::SESSION_HASH_KEY);
				$nonce = $this->session->get(self::SESSION_NONCE_KEY);
				if (is_string($hash) && is_string($nonce) && hash_equals($hash, hash('sha256', $sessionId))) {
					return $nonce;
				}
			} catch (\Throwable) {
			}
		}
		return null;
	}

	private function verifiedUid(string $sessionId): ?string
	{
		if ($sessionId !== '' && isset($this->verifiedMemory[$sessionId])) {
			return $this->verifiedMemory[$sessionId]['uid'];
		}
		if ($this->session !== null) {
			try {
				$hash = $this->session->get(self::SESSION_HASH_KEY);
				$uid = $this->session->get(self::SESSION_UID_KEY);
				if (is_string($hash) && is_string($uid) && hash_equals($hash, hash('sha256', $sessionId))) {
					return $uid;
				}
			} catch (\Throwable) {
			}
		}
		return null;
	}

	public function eraseUser(string $uid): void
	{
		$this->unlocks->deleteByUid($uid);
		$this->vaults->deleteByUid($uid);
	}

	/** @return array<string,mixed> wire shape for GET /vault */
	public static function serialize(VaultEntity $vault): array
	{
		$fmt = static fn (?\DateTime $dt): ?string => $dt?->format(DATE_ATOM);
		return [
			'schema' => (int)$vault->getSchemaVersion(),
			'version' => (int)$vault->getVersion(),
			'uid' => $vault->getUid(),
			'salt' => $vault->getSalt(),
			'salt2' => $vault->getSalt2(),
			'pubkey' => $vault->getPubkey(),
			'wrapped_vmk_pass' => $vault->getWrappedVmkPass(),
			'wrapped_vmk_recovery' => $vault->getWrappedVmkRecovery(),
			'wrapped_sk' => $vault->getWrappedSk(),
			'kdf' => [
				'algo' => $vault->getKdfAlgo(),
				'm' => (int)$vault->getKdfM(),
				't' => (int)$vault->getKdfT(),
				'p' => (int)$vault->getKdfP(),
				'outLen' => (int)$vault->getKdfOutlen(),
				'out_len' => (int)$vault->getKdfOutlen(),
				'salt' => $vault->getSalt(),
				'salt2' => $vault->getSalt2(),
			],
			'lockdown_at' => $fmt($vault->getLockdownAt()),
			'locked_down' => $vault->getLockdownAt() !== null,
			'created_at' => $fmt($vault->getCreatedAt()),
			'updated_at' => $fmt($vault->getUpdatedAt()),
		];
	}
}
