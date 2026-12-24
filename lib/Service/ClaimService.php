<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Alexander Mäule <info@software-by-design.de>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\VaultCheck\Service;

use OCA\VaultCheck\Db\ClaimEntity;
use OCA\VaultCheck\Db\ClaimMapper;
use OCA\VaultCheck\Db\ItemEntity;
use OCA\VaultCheck\Db\ItemMapper;
use OCA\VaultCheck\Exception\VaultException;
use OCA\VaultCheck\Support\UniqueConflict;
use OCP\ICache;

/**
 * One-time claim links (VC-12, freezes F13–F15/F17).
 *
 * The server stores only SHA256(claim_id) and client-sealed payloads.
 * The unwrapping secret travels in the URL fragment (never sent to
 * the server); the sealed CEK is an AEAD envelope under a key derived
 * from that fragment secret, so DB contents alone cannot unwrap
 * (fragment-discipline AC). Send-mode fetch consumes atomically
 * (UPDATE … WHERE claimed_at IS NULL); request-mode submit consumes
 * atomically the same way behind PoW + attempt backoff (SEC-B09).
 * Issuance is role-gated: personal items owner-only, collection
 * items manager-only. Creation is rate-limited per uid (30/h);
 * public fetch/submit carry per-IP cache throttles.
 */
class ClaimService
{
	public const TTL_DEFAULT = 3600;
	public const TTL_MIN = 60;
	public const TTL_MAX = 86400;
	public const CREATE_LIMIT_PER_HOUR = 30;
	public const POW_BASE_BITS = 12;
	public const POW_MAX_BITS = 20;
	public const MAX_CLAIM_CIPHER_BYTES = 2097168;
	/**
	 * Pass-gate guessing bound (MOMOS 2026-12-21). The only active limit was
	 * the per-IP anon rate limit; rotating source addresses reset it and the
	 * declared NC bruteforce protection never registered an attempt because
	 * the 401 responses were not marked throttled. Failures are counted per
	 * CLAIM in the cache (an attacker-uncontrolled key, never the durable
	 * row — MOMOS 2026-12-24 F-01) and arm an exponential lock.
	 */
	public const PASS_FREE_ATTEMPTS = 3;
	public const PASS_BACKOFF_BASE_SECONDS = 30;
	public const PASS_BACKOFF_MAX_SECONDS = 3600;
	private const PASS_GUARD_TTL = 86400;

	public function __construct(
		private readonly ClaimMapper $claims,
		private readonly ItemMapper $items,
		private readonly CollectionService $collections,
		private readonly AuditService $audit,
		private readonly ICache $cache,
		private readonly ?VaultKeyService $vaultKeys = null,
	) {
	}

	private static function now(): \DateTime
	{
		return new \DateTime('now', new \DateTimeZone('UTC'));
	}

	public static function hashClaimId(string $claimId): string
	{
		return hash('sha256', $claimId);
	}

	public static function isValidClaimId(string $claimId): bool
	{
		return preg_match('/^[0-9a-f]{32,128}$/i', $claimId) === 1;
	}

	/** Leading zero bits of a binary hash (PoW difficulty measure). */
	public static function leadingZeroBits(string $binaryHash): int
	{
		$bits = 0;
		$len = strlen($binaryHash);
		for ($i = 0; $i < $len; $i++) {
			$b = ord($binaryHash[$i]);
			if ($b === 0) {
				$bits += 8;
				continue;
			}
			while (($b & 0x80) === 0) {
				$bits++;
				$b <<= 1;
			}
			break;
		}
		return $bits;
	}

	/** PoW difficulty grows with failed attempts (SEC-B09 backoff). */
	public static function powDifficulty(int $attempts): int
	{
		return min(self::POW_MAX_BITS, self::POW_BASE_BITS + 2 * max(0, $attempts));
	}

	public static function powValid(string $challenge, int $nonce, int $difficultyBits): bool
	{
		return self::leadingZeroBits(hash('sha256', $challenge . '|' . $nonce, true)) >= $difficultyBits;
	}

	// ── issuance ────────────────────────────────────────────────────────────

	/**
	 * @param array<string,mixed> $params send: {item_id?, payload_kind?,
	 *   ciphertext?, sealed_cek, ttl?, max_claims?, claim_pass_hash?,
	 *   claim_id?, idempotency_key?}; request: {mode:'request',
	 *   sealed_to, ttl?, claim_pass_hash?, claim_id?, idempotency_key?}
	 * @return array{claim_id:?string,claim:ClaimEntity,replayed:bool,expires_at:string}
	 */
	public function createClaim(string $uid, array $params, ?string $ip, string $sessionId = ''): array
	{
		$this->assertMutationAllowed($uid, $sessionId);

		[, $modeRaw] = VaultKeyService::pickParam($params, 'mode');
		$mode = is_string($modeRaw) && $modeRaw !== '' ? $modeRaw : 'send';
		if ($mode !== 'send' && $mode !== 'request') {
			throw new VaultException('validation_failed', 'Invalid mode', 422);
		}

		// Idempotent replay: a retried timeout returns the same link
		// instead of minting a second carrier for the same secret.
		[, $idemRaw] = VaultKeyService::pickParam($params, 'idempotency_key', 'idempotencyKey');
		$idemKey = is_string($idemRaw) && $idemRaw !== '' && strlen($idemRaw) <= 64 ? $idemRaw : null;
		if ($idemKey !== null) {
			$existing = $this->claims->findByIdemKey($uid, $idemKey);
			if ($existing !== null && $existing->getClaimedAt() === null && $existing->getSubmittedAt() === null) {
				[, $sentId] = VaultKeyService::pickParam($params, 'claim_id', 'claimId');
				return [
					'claim_id' => is_string($sentId) ? $sentId : null,
					'claim' => $existing,
					'replayed' => true,
					'expires_at' => $existing->getExpiresAt()->format(DATE_ATOM),
				];
			}
		}

		$ttl = $this->parseTtl($params);
		[, $maxClaims] = VaultKeyService::pickParam($params, 'max_claims', 'maxClaims');
		if ($maxClaims !== null && $maxClaims !== 1) {
			throw new VaultException('validation_failed', 'Invalid max_claims', 422);
		}
		$passHash = $this->parsePassHash($params);
		// SEC-C08: passphrase gate is default-on — an intercepted link is
		// first-claim-wins, so waiving the gate must be an explicit
		// decision, never an omission. Form-encoded "false" (string)
		// does NOT waive; only a real truthy value does.
		[, $noPass] = VaultKeyService::pickParam($params, 'no_passphrase', 'noPassphrase');
		$waived = $noPass === true || $noPass === 1 || $noPass === '1' || $noPass === 'true';
		if ($passHash === null && !$waived) {
			throw new VaultException('claim_pass_required', 'Claim links are passphrase-gated by default; send claim_pass_hash or set no_passphrase:true to waive it.', 422);
		}
		$claimId = $this->parseClaimId($params);

		$now = self::now();
		$claim = new ClaimEntity();
		$claim->setClaimHash(self::hashClaimId($claimId));
		$claim->setUid($uid);
		$claim->setMode($mode);
		$claim->setClaimPassHash($passHash);
		$claim->setIdemKey($idemKey);
		$claim->setSubmitAttempts(0);
		$claim->setExpiresAt((clone $now)->modify('+' . $ttl . ' seconds'));
		$claim->setCreatedAt($now);
		$claim->setUpdatedAt($now);

		if ($mode === 'request') {
			[, $sealedTo] = VaultKeyService::pickParam($params, 'sealed_to', 'sealedTo');
			if (!is_string($sealedTo) || !self::isPubkeyB64($sealedTo)) {
				throw new VaultException('validation_failed', 'Invalid sealed_to', 422);
			}
			$claim->setPayloadKind('request');
			$claim->setSealedTo($sealedTo);
		} else {
			$this->fillSendPayload($claim, $uid, $params);
		}

		try {
			// Rate-limit check runs inside the create transaction under
			// the per-user vault row lock (ADV-17a pattern) — outside it
			// a concurrent burst can slip past the per-hour ceiling.
			$claim = $this->items->transaction(function () use ($uid, $claim): ClaimEntity {
				$this->items->lockUserVault($uid);
				if ($this->claims->countRecentByUid($uid, self::now()->modify('-1 hour')) >= self::CREATE_LIMIT_PER_HOUR) {
					throw new VaultException('rate_limited', 'Too many claim links created. Try again later.', 429);
				}
				return $this->claims->insert($claim);
			});
		} catch (\Throwable $e) {
			// BL-4: lost a concurrent-create race on the (uid, idem_key)
			// unique index — answer with the winner's row as a replay
			// instead of surfacing a raw 500. Non-unique database failures
			// must never take this replay branch.
			if (UniqueConflict::isUniqueConstraintViolation($e) && $idemKey !== null) {
				$winner = $this->claims->findByIdemKey($uid, $idemKey);
				if ($winner !== null && $winner->getClaimedAt() === null && $winner->getSubmittedAt() === null) {
					return [
						'claim_id' => $claimId,
						'claim' => $winner,
						'replayed' => true,
						'expires_at' => $winner->getExpiresAt()->format(DATE_ATOM),
					];
				}
			}
			if (UniqueConflict::isUniqueConstraintViolation($e)) {
				throw new VaultException('claim_conflict', 'Claim link conflict — use a fresh claim id or retry', 409, $e);
			}
			throw $e;
		}
		$this->audit->record($uid, 'claim_create', (string)$claim->getId(), $ip);
		return [
			'claim_id' => $claimId,
			'claim' => $claim,
			'replayed' => false,
			'expires_at' => $claim->getExpiresAt()->format(DATE_ATOM),
		];
	}

	/** Resolve + gate a send-mode payload (item snapshot or freeform). */
	private function fillSendPayload(ClaimEntity $claim, string $uid, array $params): void
	{
		[, $sealedCek] = VaultKeyService::pickParam($params, 'sealed_cek', 'sealedCek');
		if (!is_string($sealedCek) || $sealedCek === '') {
			throw new VaultException('validation_failed', 'Missing or invalid field: sealed_cek', 422);
		}
		VaultKeyService::assertValidEnvelope($sealedCek, 'sealed_cek', VaultKeyService::WRAPPED_KEY_BYTES);
		$claim->setSealedCek($sealedCek);

		[, $kindRaw] = VaultKeyService::pickParam($params, 'payload_kind', 'payloadKind');
		$kind = is_string($kindRaw) && $kindRaw !== '' ? $kindRaw : 'item';
		if (!in_array($kind, ['item', 'text', 'file'], true)) {
			throw new VaultException('validation_failed', 'Invalid payload_kind', 422);
		}
		$claim->setPayloadKind($kind);

		if ($kind === 'item') {
			[, $itemId] = VaultKeyService::pickParam($params, 'item_id', 'itemId');
			if (!is_string($itemId) || $itemId === '' || strlen($itemId) > 64) {
				throw new VaultException('validation_failed', 'Invalid item_id', 422);
			}
			$item = $this->resolveIssuableItem($uid, $itemId);
			// Snapshot ciphertext+version: the sealed CEK is bound to
			// this version's AAD; later edits must not silently rotate
			// what an outstanding link delivers.
			$claim->setItemId($item->getItemId());
			$claim->setItemVersion((int)$item->getVersion());
			$claim->setCollectionId($item->getCollectionId());
			$claim->setCiphertext($item->getCiphertext());
			return;
		}

		[, $ciphertext] = VaultKeyService::pickParam($params, 'ciphertext');
		if (!is_string($ciphertext) || $ciphertext === '') {
			throw new VaultException('validation_failed', 'Missing or invalid field: ciphertext', 422);
		}
		self::assertClaimCiphertext($ciphertext, $kind);
		$claim->setCiphertext($ciphertext);
	}

	/**
	 * Issuance gate (VC-12): personal items owner-only; collection
	 * items manager-only. Non-members get the uniform 404; members
	 * below manager get 403 insufficient_role (VC-08 discipline).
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

	// ── public fetch / info / submit ────────────────────────────────────────

	/**
	 * Non-consuming state probe for the public page (mode, pass gate,
	 * consumed/expired). Request mode additionally serves sealed_to
	 * after the pass gate so the page can verify the fragment-bound
	 * fingerprint before any submission (SEC-21).
	 *
	 * @return array<string,mixed>
	 */
	public function claimInfo(string $claimId, ?string $passHash): array
	{
		$row = $this->lookup($claimId);
		$state = $this->stateOf($row);
		$out = [
			'mode' => $row->getMode(),
			'status' => $state,
			'pass_required' => $row->getClaimPassHash() !== null,
			'expires_at' => $row->getExpiresAt()->format(DATE_ATOM),
		];
		if ($state === 'pending') {
			$this->assertPass($row, $passHash);
			if ($row->getMode() === 'request') {
				$out['sealed_to'] = $row->getSealedTo();
				$out['pow_difficulty'] = self::powDifficulty((int)$row->getSubmitAttempts());
			}
		}
		return $out;
	}

	/**
	 * Consuming fetch (send mode). The atomic tryConsume is the only
	 * serve path: losers of a concurrent race re-read state and get
	 * the same 410 a sequential second fetch gets.
	 *
	 * @return array<string,mixed>
	 */
	public function fetchClaim(string $claimId, ?string $passHash, ?string $ip): array
	{
		$row = $this->lookup($claimId);
		if ($row->getMode() !== 'send') {
			// Request links are never served by fetch; the info probe
			// carries sealed_to for the submit page.
			throw new VaultException('not_found', 'Claim not found', 404);
		}
		$this->assertUsable($row);
		$this->assertIpQuota($ip);
		$this->assertPass($row, $passHash);

		$now = self::now();
		if (!$this->claims->tryConsume((int)$row->getId(), $now)) {
			$fresh = $this->claims->findByHash($row->getClaimHash()) ?? $row;
			$this->throwState($fresh);
			// Consume failed but the re-read still shows pending (stale
			// row, or the row vanished under the `?? $row` fallback):
			// never serve an unconsumed claim — fail closed as consumed.
			throw new VaultException('claim_consumed', 'This claim link has already been used', 410);
		}
		$this->audit->record($row->getUid(), 'claim_fetch', (string)$row->getId(), $ip);
		return [
			'mode' => 'send',
			'payload_kind' => $row->getPayloadKind(),
			'ciphertext' => $row->getCiphertext(),
			'sealed_cek' => $row->getSealedCek(),
			'item_id' => $row->getItemId(),
			'item_version' => $row->getItemVersion() === null ? null : (int)$row->getItemVersion(),
			'collection_id' => $row->getCollectionId() === null ? null : (int)$row->getCollectionId(),
			'expires_at' => $row->getExpiresAt()->format(DATE_ATOM),
		];
	}

	/**
	 * Request-mode submit (SEC-B09): per-IP quota → PoW → pass gate →
	 * quota pre-check → atomic single-use land. Failure paths mutate no
	 * durable state (MOMOS 2026-12-24 F-01). The sealed
	 * payload is a box_seal to the requester pubkey; the server sees
	 * ciphertext only.
	 *
	 * @param array<string,mixed> $params {sealed_payload, pow_nonce, claim_pass_hash?}
	 * @return array{ok:true}
	 */
	public function submitClaim(string $claimId, array $params, ?string $ip): array
	{
		$row = $this->lookup($claimId);
		if ($row->getMode() !== 'request') {
			throw new VaultException('not_found', 'Claim not found', 404);
		}
		$this->assertUsable($row);
		$this->assertIpQuota($ip);

		// MOMOS 2026-12-24 F-01: failed PoW must never consume a durable
		// counter — a deliberately invalid nonce costs the attacker nothing,
		// so counting failures made the anti-spam budget itself a kill
		// switch (10 junk POSTs permanently 429'd a live link). PoW is
		// checked BEFORE the pass gate so pass-guessing also costs work.
		[, $nonceRaw] = VaultKeyService::pickParam($params, 'pow_nonce', 'powNonce');
		$difficulty = self::powDifficulty((int)$row->getSubmitAttempts());
		if (!is_int($nonceRaw) || !self::powValid($claimId, $nonceRaw, $difficulty)) {
			throw new VaultException('pow_required', 'Proof of work required. Please retry.', 428);
		}
		[, $passHash] = VaultKeyService::pickParam($params, 'claim_pass_hash', 'passHash');
		$this->assertPass($row, is_string($passHash) ? $passHash : null);

		[, $sealed] = VaultKeyService::pickParam($params, 'sealed_payload', 'sealedPayload');
		if (!is_string($sealed) || $sealed === '') {
			throw new VaultException('validation_failed', 'Missing or invalid field: sealed_payload', 422);
		}
		self::assertSealedPayload($sealed);

		if ($this->items->countActiveByUid($row->getUid()) >= ItemService::QUOTA_ITEMS) {
			throw new VaultException('quota_exceeded', 'Item quota exceeded', 429);
		}

		if (!$this->claims->trySubmit((int)$row->getId(), $sealed, self::now())) {
			$fresh = $this->claims->findByHash($row->getClaimHash()) ?? $row;
			$this->throwState($fresh);
			throw new VaultException('claim_consumed', 'This claim link has already been used', 410);
		}
		$this->audit->record($row->getUid(), 'claim_submit', (string)$row->getId(), $ip);
		return ['ok' => true];
	}

	// ── owner surfaces ──────────────────────────────────────────────────────

	/** @return list<array<string,mixed>> */
	public function listClaims(string $uid): array
	{
		return array_map(
			fn (ClaimEntity $r): array => $this->serializeClaim($r),
			$this->claims->findForUser($uid),
		);
	}

	/** @return list<array<string,mixed>> submitted secrets awaiting landing */
	public function listInbox(string $uid): array
	{
		return array_map(
			fn (ClaimEntity $r): array => $this->serializeClaim($r, true),
			$this->claims->findInbox($uid),
		);
	}

	/**
	 * Land an inbox entry (VC-12/SEC-13): the owner client has unsealed
	 * the submitted payload, re-encrypted it under the vault zone key
	 * and created the item — passing its item_id here lets the server
	 * stamp source='request' + untrusted on that row in the same call,
	 * so the marker does not depend on client self-reporting.
	 *
	 * @return array<string,mixed>
	 */
	public function markLanded(string $uid, int $claimRowId, ?string $itemId = null): array
	{
		// One transaction over the shared connection: the landed flip and
		// the SEC-13 flag commit together or not at all.
		$this->items->transaction(function () use ($uid, $claimRowId, $itemId): void {
			if (!$this->claims->markLanded($claimRowId, $uid, self::now())) {
				throw new VaultException('not_found', 'Claim not found', 404);
			}
			if (is_string($itemId) && $itemId !== '' && strlen($itemId) <= 64) {
				$item = $this->items->findByUidAndItemId($uid, $itemId);
				if ($item !== null) {
					$this->items->markRequestSourced((int)$item->getId(), $uid, self::now());
				}
			}
		});
		$rows = $this->claims->findForUser($uid);
		foreach ($rows as $r) {
			if ((int)$r->getId() === $claimRowId) {
				return $this->serializeClaim($r, true);
			}
		}
		return ['id' => $claimRowId, 'status' => 'landed'];
	}

	/**
	 * Owner revoke. Accepts the claim_id (known right after creation)
	 * or the row id (what the links list serializes); both burn the
	 * link by setting claimed_at, so a revoked link reads back 410
	 * consumed like a spent one — no revoked/not-revoked oracle.
	 */
	public function revoke(string $uid, string $idOrClaimId, ?string $ip): array
	{
		$row = self::isValidClaimId($idOrClaimId)
			? $this->claims->findByHash(self::hashClaimId($idOrClaimId))
			: (ctype_digit($idOrClaimId) ? $this->claims->findByRowId((int)$idOrClaimId) : null);
		if ($row === null) {
			throw new VaultException('not_found', 'Claim not found', 404);
		}
		if ($row->getUid() !== $uid) {
			throw new VaultException('not_found', 'Claim not found', 404);
		}
		if ($row->getClaimedAt() === null && $row->getSubmittedAt() === null) {
			$this->claims->tryRevoke((int)$row->getId(), self::now());
			$row = $this->claims->findByHash($row->getClaimHash()) ?? $row;
			$this->audit->record($uid, 'claim_revoke', (string)$row->getId(), $ip);
		}
		return $this->serializeClaim($row);
	}

	/** Erasure leg (VC-02): the user's links and inbox die with the user. */
	public function eraseUser(string $uid): void
	{
		$this->claims->deleteByUid($uid);
	}

	/** Retention sweep leg: purge rows expired >30 d ago (VC-12). */
	public function purgeExpired(): int
	{
		return $this->claims->deleteExpiredBefore(self::now()->modify('-30 days'));
	}

	// ── serialization ───────────────────────────────────────────────────────

	/** @return array<string,mixed> */
	public function serializeClaim(ClaimEntity $r, bool $withPayload = false): array
	{
		$fmt = static fn (?\DateTime $dt): ?string => $dt?->format(DATE_ATOM);
		$out = [
			'id' => (int)$r->getId(),
			'mode' => $r->getMode(),
			'payload_kind' => $r->getPayloadKind(),
			'status' => $this->stateOf($r),
			'item_id' => $r->getItemId(),
			'collection_id' => $r->getCollectionId() === null ? null : (int)$r->getCollectionId(),
			'pass_required' => $r->getClaimPassHash() !== null,
			'claimed_at' => $fmt($r->getClaimedAt()),
			'submitted_at' => $fmt($r->getSubmittedAt()),
			'landed_at' => $fmt($r->getLandedAt()),
			'expires_at' => $fmt($r->getExpiresAt()),
			'created_at' => $fmt($r->getCreatedAt()),
		];
		if ($withPayload) {
			$out['submitted_payload'] = $r->getSubmittedPayload();
			$out['sealed_to'] = $r->getSealedTo();
		}
		return $out;
	}

	// ── helpers ─────────────────────────────────────────────────────────────

	private function lookup(string $claimId): ClaimEntity
	{
		if (!self::isValidClaimId($claimId)) {
			throw new VaultException('not_found', 'Claim not found', 404);
		}
		$row = $this->claims->findByHash(self::hashClaimId($claimId));
		if ($row === null) {
			throw new VaultException('not_found', 'Claim not found', 404);
		}
		return $row;
	}

	private function stateOf(ClaimEntity $r): string
	{
		if ($r->getLandedAt() !== null) {
			return 'landed';
		}
		if ($r->getSubmittedAt() !== null) {
			return 'submitted';
		}
		if ($r->getClaimedAt() !== null) {
			return 'claimed';
		}
		if ($r->getExpiresAt() <= self::now()) {
			return 'expired';
		}
		return 'pending';
	}

	private function assertUsable(ClaimEntity $row): void
	{
		$this->throwState($row);
	}

	/** Map a terminal/expiry state to its 410; pending passes silently. */
	private function throwState(ClaimEntity $row): void
	{
		if ($row->getClaimedAt() !== null || $row->getSubmittedAt() !== null) {
			throw new VaultException('claim_consumed', 'This claim link has already been used', 410);
		}
		if ($row->getExpiresAt() <= self::now()) {
			throw new VaultException('claim_expired', 'This claim link has expired', 410);
		}
	}

	private function assertPass(ClaimEntity $row, ?string $passHash): void
	{
		$expected = $row->getClaimPassHash();
		if ($expected === null) {
			return;
		}
		$this->assertPassBackoff($row);
		// MOMOS 2026-12-24 F-01: an absent hash is a probe (the claim page
		// loads /info before the user types anything) — only a presented,
		// wrong hash is a guess and earns backoff. Probes still 401 and
		// throttle via BruteForceProtection; they just can't burn budget.
		if ($passHash === null) {
			throw new VaultException('claim_pass_required', 'A passphrase is required for this claim link', 401);
		}
		if (!hash_equals($expected, $passHash)) {
			$this->notePassFailure($row);
			throw new VaultException('claim_pass_required', 'A passphrase is required for this claim link', 401);
		}
	}

	/**
	 * Per-claim lock armed by repeated pass failures. Keyed on the stored
	 * claim hash (the attacker already knows the link; the row is not
	 * something they can mint or clear), never on the source address.
	 */
	private function assertPassBackoff(ClaimEntity $row): void
	{
		$until = (int)$this->cache->get($this->passGuardKey($row));
		if ($until > time()) {
			throw new VaultException('rate_limited', 'Too many passphrase attempts. Try again later.', 429);
		}
	}

	private function notePassFailure(ClaimEntity $row): void
	{
		// MOMOS 2026-12-24 F-01: pass guesses count in the cache, never in
		// submit_attempts — that counter also drives PoW difficulty and the
		// old SUBMIT_MAX_ATTEMPTS kill, so writing attacker-fabricated
		// failures there let anyone burn a link (and escalate the honest
		// submitter's work factor) for free.
		$key = $this->passGuardKey($row) . '_n';
		$attempts = (int)$this->cache->get($key) + 1;
		$this->cache->set($key, (string)$attempts, self::PASS_GUARD_TTL);
		if ($attempts <= self::PASS_FREE_ATTEMPTS) {
			return;
		}
		$delay = min(
			self::PASS_BACKOFF_MAX_SECONDS,
			self::PASS_BACKOFF_BASE_SECONDS * (2 ** ($attempts - self::PASS_FREE_ATTEMPTS - 1)),
		);
		$this->cache->set($this->passGuardKey($row), (string)(time() + $delay), self::PASS_GUARD_TTL);
	}

	private function passGuardKey(ClaimEntity $row): string
	{
		return 'vc_claim_pass_' . $row->getClaimHash();
	}

	/** Per-IP public-surface throttle (F17; cache-backed, 30/min). */
	private function assertIpQuota(?string $ip): void
	{
		if ($ip === null || $ip === '') {
			return;
		}
		$key = 'vc_claim_ip_' . hash('sha256', $ip);
		$count = (int)$this->cache->get($key);
		if ($count >= 30) {
			throw new VaultException('rate_limited', 'Too many attempts. Try again later.', 429);
		}
		$this->cache->set($key, $count + 1, 60);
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

	/** @param array<string,mixed> $params */
	private function parseTtl(array $params): int
	{
		[, $raw] = VaultKeyService::pickParam($params, 'ttl', 'ttl_seconds', 'ttlSeconds');
		if ($raw === null || $raw === '') {
			return self::TTL_DEFAULT;
		}
		if (!is_int($raw) || $raw < self::TTL_MIN || $raw > self::TTL_MAX) {
			throw new VaultException('validation_failed', 'Invalid ttl', 422);
		}
		return $raw;
	}

	/** @param array<string,mixed> $params */
	private function parsePassHash(array $params): ?string
	{
		[, $raw] = VaultKeyService::pickParam($params, 'claim_pass_hash', 'claimPassHash');
		if ($raw === null || $raw === '') {
			return null;
		}
		if (!is_string($raw) || preg_match('/^[0-9a-f]{64}$/i', $raw) !== 1) {
			throw new VaultException('validation_failed', 'Invalid claim_pass_hash', 422);
		}
		return strtolower($raw);
	}

	/** @param array<string,mixed> $params */
	private function parseClaimId(array $params): string
	{
		[, $raw] = VaultKeyService::pickParam($params, 'claim_id', 'claimId');
		if ($raw === null || $raw === '') {
			return bin2hex(random_bytes(32));
		}
		if (!is_string($raw) || !self::isValidClaimId($raw)) {
			throw new VaultException('validation_failed', 'Invalid claim_id', 422);
		}
		return strtolower($raw);
	}

	private static function isPubkeyB64(string $value): bool
	{
		$raw = VaultKeyService::decodeB64($value);
		return $raw !== null && strlen($raw) === 32;
	}

	/**
	 * Claim ciphertext intake: same F3 envelope discipline as items,
	 * with the file-blob ceiling (≤2 MiB decoded) instead of 64 KiB.
	 */
	public static function assertClaimCiphertext(string $json, string $kind): void
	{
		$fail = static fn (): VaultException => new VaultException(
			'validation_failed',
			'Invalid ciphertext',
			422,
		);
		if (strlen($json) > 3 * 1024 * 1024) {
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
			|| ($env['alg'] ?? null) !== VaultKeyService::ENVELOPE_ALG
			|| !is_string($env['n']) || !is_string($env['c'])) {
			throw $fail();
		}
		$nonce = VaultKeyService::decodeB64($env['n']);
		$cipher = VaultKeyService::decodeB64($env['c']);
		if ($nonce === null || strlen($nonce) !== 24 || $cipher === null) {
			throw $fail();
		}
		$limit = $kind === 'file' ? self::MAX_CLAIM_CIPHER_BYTES : VaultKeyService::MAX_CIPHER_BYTES;
		if (strlen($cipher) < VaultKeyService::MIN_CIPHER_BYTES || strlen($cipher) > $limit) {
			throw $fail();
		}
	}

	/** Request-mode sealed payload: seal envelope, ≤64 KiB plaintext. */
	public static function assertSealedPayload(string $json): void
	{
		VaultKeyService::assertValidSealEnvelope($json, 'sealed_payload', null);
		$env = json_decode($json, true);
		$cipher = is_array($env) && isset($env['c']) && is_string($env['c'])
			? VaultKeyService::decodeB64($env['c']) : null;
		if ($cipher === null || strlen($cipher) > VaultKeyService::MAX_CIPHER_BYTES) {
			throw new VaultException('validation_failed', 'Invalid sealed_payload', 422);
		}
	}
}
