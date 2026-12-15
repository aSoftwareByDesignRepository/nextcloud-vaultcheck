<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Alexander Mäule <info@software-by-design.de>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\VaultCheck\Service;

use OCA\VaultCheck\Db\AgentMapper;
use OCA\VaultCheck\Db\LicenseState;
use OCA\VaultCheck\Db\LicenseStateMapper;
use OCA\VaultCheck\Db\MobileSeat;
use OCA\VaultCheck\Db\MobileSeatMapper;
use OCA\VaultCheck\Exception\MobileGateException;
use OCA\VaultCheck\Exception\VaultException;
use OCA\VaultCheck\License\Vck2Codec;
use OCP\AppFramework\Utility\ITimeFactory;
use OCP\IConfig;
use OCP\IDBConnection;
use OCP\IUserManager;
use OCP\Lock\ILockingProvider;
use OCP\Lock\LockedException;

/**
 * VCK2 singleton license + named mobile seats + paid agent-token counter
 * (web UI stays ungated; the companion is the licensed surface).
 *
 * gratisSeats (app config `gratis_seats`, default 0): a reversible product
 * hook (VC-06 BQ-2). 0 = hard seat gate; >0 = that many self-assigned
 * companion seats work without any license. Seats assigned under gratis
 * count against the gratis budget only while no license is applied.
 * The companion bootstrap claims a gratis seat via
 * {@see trySelfAssignGratisSeat()} so first-run mobile (which verifies
 * the strict gratis shape in its bootstrap licensing block) can pass
 * the seat gate without ever presenting a signed envelope; every
 * gated API re-checks the seat server-side regardless.
 */
class LicenseService
{
	public const MOBILE_APP_STATUS = 'available';
	public const FREE_AGENT_SLOTS = 3;

	private const SEAT_LOCK = 'vaultcheck/seat_assign';
	private const LICENSE_LOCK = 'vaultcheck/license_apply';
	private const APP_ID = 'vaultcheck';
	private const KEY_GRATIS_SEATS = 'gratis_seats';

	public function __construct(
		private readonly IDBConnection $db,
		private readonly LicenseStateMapper $licenseState,
		private readonly MobileSeatMapper $seats,
		private readonly AgentMapper $agents,
		private readonly ITimeFactory $timeFactory,
		private readonly IUserManager $userManager,
		private readonly ILockingProvider $locking,
		private readonly IConfig $config,
		private readonly AuditService $audit,
	) {
	}

	public function gratisSeats(): int
	{
		return max(0, min(100, (int)$this->config->getAppValue(self::APP_ID, self::KEY_GRATIS_SEATS, '0')));
	}

	/** @return array<string, mixed> */
	public function status(): array
	{
		$state = $this->licenseState->findSingleton();
		$today = $this->timeFactory->getDateTime()->format('Y-m-d');
		$valid = $state !== null && Vck2Codec::isValidOn($state->getValidUntil(), $today);
		$daysLeft = null;
		$expiresSoon = false;
		if ($state !== null) {
			$until = \DateTimeImmutable::createFromFormat('!Y-m-d', $state->getValidUntil());
			$todayDt = \DateTimeImmutable::createFromFormat('!Y-m-d', $today);
			if ($until !== false && $todayDt !== false) {
				$daysLeft = (int)$todayDt->diff($until)->format('%r%a');
				$expiresSoon = $daysLeft >= 0 && $daysLeft <= 30;
			}
		}
		return [
			'state' => $state === null ? null : [
				'customerId' => $state->getCustomerId(),
				'issuedAt' => $state->getIssuedAt(),
				'validUntil' => $state->getValidUntil(),
				'mobileSeats' => $state->getMobileSeats(),
				'agentTokens' => $state->getAgentTokens(),
				'valid' => $valid,
				'expiresSoon' => $expiresSoon,
				'daysRemaining' => $daysLeft,
				'appliedAt' => $state->getAppliedAt(),
				'appliedBy' => $state->getAppliedBy(),
			],
			'seats' => [
				'assigned' => $this->seats->countAll(),
				'limit' => $this->effectiveSeatLimit(),
			],
			'agents' => [
				'used' => null, // per-uid; populated via gateState()
				'paidLimit' => $state?->getAgentTokens() ?? 0,
				'freeLimit' => self::FREE_AGENT_SLOTS,
			],
			'gratisSeats' => $this->gratisSeats(),
			'envelope' => $this->buildEnvelope(),
			'mobileAppStatus' => self::MOBILE_APP_STATUS,
		];
	}

	/**
	 * @return array{format: string, payloadB64: string, signatureB64: string}|null
	 */
	public function buildEnvelope(): ?array
	{
		$state = $this->licenseState->findSingleton();
		if ($state === null) {
			return null;
		}
		$today = $this->timeFactory->getDateTime()->format('Y-m-d');
		if (!Vck2Codec::isValidOn($state->getValidUntil(), $today)) {
			return null;
		}
		return [
			'format' => Vck2Codec::FORMAT,
			'payloadB64' => $state->getPayloadB64(),
			'signatureB64' => $state->getSignatureB64(),
		];
	}

	/** Licensed seat limit, else the gratis hook when no license is stored. */
	public function effectiveSeatLimit(): int
	{
		$state = $this->licenseState->findSingleton();
		return $state !== null ? $state->getMobileSeats() : $this->gratisSeats();
	}

	public function isMobilePlanActive(): bool
	{
		$state = $this->licenseState->findSingleton();
		if ($state === null) {
			return $this->gratisSeats() > 0;
		}
		if ($state->getMobileSeats() < 1) {
			return false;
		}
		$today = $this->timeFactory->getDateTime()->format('Y-m-d');
		return Vck2Codec::isValidOn($state->getValidUntil(), $today);
	}

	public function isUserSeated(string $uid): bool
	{
		return $this->seats->findByUid($uid) !== null;
	}

	public function activeAgentCount(string $uid): int
	{
		return $this->agents->countActiveByUid($uid);
	}

	/** Paid agent-token capacity the current license grants. */
	public function agentTokenLimit(): int
	{
		return $this->licenseState->findSingleton()?->getAgentTokens() ?? 0;
	}

	/**
	 * VM-03: may this owner create one more agent token? The first
	 * FREE_AGENT_SLOTS are free; every token beyond that consumes one unit
	 * of the license's agentTokens counter.
	 */
	public function mayCreateAgentToken(string $uid): bool
	{
		$activeForUid = $this->activeAgentCount($uid);
		if ($activeForUid < self::FREE_AGENT_SLOTS) {
			return true;
		}
		$paidNeeded = $activeForUid + 1 - self::FREE_AGENT_SLOTS;
		return $paidNeeded <= $this->agentTokenLimit();
	}

	/**
	 * Mobile gate inputs for one user.
	 *
	 * @return array{hasLicense: bool, licenseValid: bool, seatAssigned: bool,
	 *               seatWithinLimit: bool, planActive: bool, expiresAt: ?string,
	 *               gratis: bool, agentsUsed: int, agentsLimit: int,
	 *               payloadB64: ?string, signatureB64: ?string}
	 */
	public function gateState(string $uid): array
	{
		$state = $this->licenseState->findSingleton();
		$gratis = $state === null && $this->gratisSeats() > 0;
		$limit = $state !== null ? $state->getMobileSeats() : $this->gratisSeats();
		$seat = $this->seats->findByUid($uid);
		$withinLimit = false;
		if ($seat !== null) {
			$rankInput = array_map(
				static fn (MobileSeat $s): array => ['id' => (int)$s->getId(), 'assignedAt' => $s->getAssignedAt()],
				$this->seats->findAllRanked(),
			);
			$withinLimit = SeatRank::isWithinLimit($rankInput, (int)$seat->getId(), $limit);
		}
		$today = $this->timeFactory->getDateTime()->format('Y-m-d');
		$licenseValid = $state !== null && Vck2Codec::isValidOn($state->getValidUntil(), $today);
		return [
			'hasLicense' => $state !== null,
			'licenseValid' => $licenseValid,
			'seatAssigned' => $seat !== null,
			'seatWithinLimit' => $withinLimit,
			'planActive' => $licenseValid || $gratis,
			'expiresAt' => $state?->getValidUntil(),
			'gratis' => $gratis,
			'agentsUsed' => $this->activeAgentCount($uid),
			'agentsLimit' => self::FREE_AGENT_SLOTS + $this->agentTokenLimit(),
			'payloadB64' => $state?->getPayloadB64(),
			'signatureB64' => $state?->getSignatureB64(),
		];
	}

	/**
	 * Gate for companion APIs. Web UI stays ungated.
	 *
	 * @throws MobileGateException
	 */
	public function assertMobileAccess(string $uid): void
	{
		$state = $this->gateState($uid);
		if ($state['hasLicense']) {
			if (!$state['licenseValid']) {
				throw new MobileGateException('license_expired');
			}
		} elseif (!$state['gratis']) {
			throw new MobileGateException('license_missing');
		}
		if (!$state['seatAssigned']) {
			if ($state['gratis']) {
				// Gratis path: self-assign within the gratis budget.
				$this->selfAssignGratisSeat($uid);
				return;
			}
			throw new MobileGateException('seat_required');
		}
		if (!$state['seatWithinLimit']) {
			throw new MobileGateException('seat_limit_exceeded');
		}
	}

	/**
	 * @throws MobileGateException
	 */
	/**
	 * Bootstrap claim (VC-06 gratis first-run): seat the user under the
	 * gratis budget when eligible, without throwing — the bootstrap
	 * endpoint must render its gate state, never 402. Returns true when
	 * the user holds a seat row after the call (pre-existing or newly
	 * claimed); false when gratis is ineligible (licence stored,
	 * budget exhausted/zero). Eligibility is re-validated inside the
	 * seat lock so a licence applied concurrently cannot be raced by a
	 * gratis insert.
	 */
	public function trySelfAssignGratisSeat(string $uid, ?string $ip = null): bool
	{
		$state = $this->gateState($uid);
		if ($state['seatAssigned']) {
			return true;
		}
		if (!$state['gratis']) {
			return false;
		}
		try {
			$this->selfAssignGratisSeat($uid, $ip);
		} catch (MobileGateException) {
			return false;
		}
		return $this->isUserSeated($uid);
	}

	private function selfAssignGratisSeat(string $uid, ?string $ip = null): void
	{
		$this->withExclusiveLock(
			self::SEAT_LOCK,
			'seat_limit_exceeded',
			function () use ($uid, $ip): void {
				if ($this->seats->findByUid($uid) !== null) {
					return;
				}
				// Re-validate inside the lock: gratis exists only while
				// no licence is stored and the budget is still open.
				// A racing licence apply (or budget cut) must win.
				if ($this->licenseState->findSingleton() !== null || $this->gratisSeats() < 1) {
					throw new MobileGateException('seat_limit_exceeded');
				}
				if ($this->seats->countAll() >= $this->gratisSeats()) {
					throw new MobileGateException('seat_limit_exceeded');
				}
				$seat = new MobileSeat();
				$seat->setUid($uid);
				$seat->setAssignedAt($this->timeFactory->getTime());
				$seat->setAssignedBy('gratis');
				$this->seats->insert($seat);
				$this->audit->record($uid, 'seat_assign', $uid, $ip);
			},
		);
	}

	/** @return array<string, mixed> */
	public function apply(string $uid, string $wireKey, ?string $ip = null): array
	{
		$error = Vck2Codec::classifyError($wireKey);
		if ($error !== '') {
			$message = match ($error) {
				Vck2Codec::ERROR_INVALID_FORMAT => 'The key does not have the expected VCK2.<payload>.<signature> shape.',
				Vck2Codec::ERROR_INVALID_SIGNATURE => 'The signature does not match — the key was altered or not issued for this product.',
				default => 'The key payload failed validation for VaultCheck.',
			};
			throw new VaultException('license_invalid', $message, 422);
		}

		/** @var array{payload: array<string, mixed>, payloadB64: string, signatureB64: string} $verified */
		$verified = Vck2Codec::parseAndVerify($wireKey);
		$payload = $verified['payload'];

		return $this->withExclusiveLock(
			self::LICENSE_LOCK,
			'license_busy',
			function () use ($uid, $payload, $verified, $ip): array {
				$state = new LicenseState();
				$state->setCustomerId((string)$payload['customerId']);
				$state->setIssuedAt((string)$payload['issuedAt']);
				$state->setValidUntil((string)$payload['validUntil']);
				$state->setMobileSeats((int)$payload['mobileSeats']);
				$state->setAgentTokens((int)$payload['agentTokens']);
				$state->setPayloadB64($verified['payloadB64']);
				$state->setSignatureB64($verified['signatureB64']);
				$state->setAppliedAt($this->timeFactory->getTime());
				$state->setAppliedBy($uid);

				$this->db->beginTransaction();
				try {
					$this->licenseState->deleteAll();
					$this->licenseState->insert($state);
					$this->db->commit();
				} catch (\Throwable $e) {
					$this->db->rollBack();
					throw $e;
				}
				$this->audit->record($uid, 'license_apply', (string)$payload['customerId'], $ip);

				return $this->mutationResponse($this->status());
			},
		);
	}

	/** @return array<string, mixed> */
	public function remove(string $uid, ?string $ip = null): array
	{
		return $this->withExclusiveLock(
			self::LICENSE_LOCK,
			'license_busy',
			function () use ($uid, $ip): array {
				$this->db->beginTransaction();
				try {
					$this->seats->deleteAll();
					$this->licenseState->deleteAll();
					$this->db->commit();
				} catch (\Throwable $e) {
					$this->db->rollBack();
					throw $e;
				}
				$this->audit->record($uid, 'license_remove', null, $ip);
				return $this->mutationResponse($this->status());
			},
		);
	}

	/**
	 * Successful license mutations persist before they answer — the synced
	 * license page treats only an explicit ok flag as success (family
	 * contract, same wrapper dutycheck emits).
	 *
	 * @param array<string, mixed> $status
	 * @return array<string, mixed>
	 */
	private function mutationResponse(array $status): array
	{
		$state = is_array($status['state'] ?? null) ? $status['state'] : null;
		$valid = (bool)($state['valid'] ?? false);
		$license = [
			'state' => $state === null ? 'missing' : ($valid ? 'valid' : 'expired'),
			'valid' => $valid,
		];
		if ($state !== null) {
			$license['customerId'] = $state['customerId'] ?? null;
			$license['validUntil'] = $state['validUntil'] ?? null;
			$license['mobileSeats'] = $state['mobileSeats'] ?? null;
			$license['agentTokens'] = $state['agentTokens'] ?? null;
		}

		return array_merge($status, [
			'ok' => true,
			'license' => $license,
			'licenseStatus' => $license,
		]);
	}

	/**
	 * @return array{data: list<array<string, mixed>>, total: int, limit: int, offset: int}
	 */
	public function listSeats(int $limit = 50, int $offset = 0): array
	{
		$limit = max(1, min(200, $limit));
		$offset = max(0, $offset);
		$ranked = $this->seats->findAllRanked();
		$seatLimit = $this->effectiveSeatLimit();
		$rankInput = array_map(
			static fn (MobileSeat $s): array => ['id' => (int)$s->getId(), 'assignedAt' => $s->getAssignedAt()],
			$ranked,
		);
		$rows = [];
		foreach ($ranked as $seat) {
			$rows[] = [
				'uid' => $seat->getUid(),
				'displayName' => $this->userManager->get($seat->getUid())?->getDisplayName() ?? $seat->getUid(),
				'assignedAt' => $seat->getAssignedAt(),
				'assignedBy' => $seat->getAssignedBy(),
				'withinLimit' => SeatRank::isWithinLimit($rankInput, (int)$seat->getId(), $seatLimit),
			];
		}
		return [
			'data' => array_slice($rows, $offset, $limit),
			'total' => count($rows),
			'limit' => $limit,
			'offset' => $offset,
		];
	}

	/**
	 * @return array{created: bool, seat: array<string, mixed>}
	 */
	public function assignSeat(string $adminUid, mixed $userId, ?string $ip = null): array
	{
		if (!is_string($userId) || trim($userId) === '') {
			throw new VaultException('unknown_user', 'This Nextcloud user does not exist.', 404);
		}
		$userId = trim($userId);
		if (!$this->userManager->userExists($userId)) {
			throw new VaultException('unknown_user', 'This Nextcloud user does not exist.', 404);
		}
		$existing = $this->seats->findByUid($userId);
		if ($existing !== null) {
			return ['created' => false, 'seat' => $this->seatRow($existing)];
		}

		return $this->withExclusiveLock(
			self::SEAT_LOCK,
			'seat_busy',
			function () use ($adminUid, $userId, $ip): array {
				$existing = $this->seats->findByUid($userId);
				if ($existing !== null) {
					return ['created' => false, 'seat' => $this->seatRow($existing)];
				}
				$limit = $this->effectiveSeatLimit();
				if ($this->seats->countAll() >= $limit) {
					throw new VaultException(
						'seat_limit_exceeded',
						'All licensed seats are assigned. Remove a seat or upgrade the license.',
						409,
					);
				}
				$seat = new MobileSeat();
				$seat->setUid($userId);
				$seat->setAssignedAt($this->timeFactory->getTime());
				$seat->setAssignedBy($adminUid);
				try {
					$seat = $this->seats->insert($seat);
				} catch (\OCP\DB\Exception) {
					$existing = $this->seats->findByUid($userId);
					if ($existing !== null) {
						return ['created' => false, 'seat' => $this->seatRow($existing)];
					}
					throw new VaultException('seat_assign_failed', 'Could not assign the seat.', 500);
				}
				$this->audit->record($adminUid, 'seat_assign', $userId, $ip);
				return ['created' => true, 'seat' => $this->seatRow($seat)];
			},
		);
	}

	public function removeSeat(string $uid, string $actorUid, ?string $ip = null): void
	{
		$seat = $this->seats->findByUid($uid);
		if ($seat === null) {
			throw new VaultException('seat_not_found', 'Seat not found.', 404);
		}
		$this->seats->delete($seat);
		$this->audit->record($actorUid, 'seat_revoke', $uid, $ip);
	}

	/**
	 * Directory search for the license seat picker — family contract:
	 * `{ id, displayName, hasSeat }`, merging uid + display-name hits.
	 *
	 * @return list<array{id: string, displayName: string, hasSeat: bool}>
	 */
	public function searchUsersForSeats(string $query, int $limit = 25): array
	{
		$query = trim($query);
		if (mb_strlen($query) < 2) {
			return [];
		}
		$limit = max(1, min(50, $limit));
		$byId = $this->userManager->search($query, $limit, 0);
		$byName = $this->userManager->searchDisplayName($query, $limit, 0);
		$assigned = [];
		foreach ($this->seats->findAllRanked() as $seat) {
			$assigned[$seat->getUid()] = true;
		}
		$merged = [];
		foreach (array_merge($byId, $byName) as $user) {
			if ($user === null) {
				continue;
			}
			if (method_exists($user, 'isEnabled') && !$user->isEnabled()) {
				continue;
			}
			$uid = (string)$user->getUID();
			if ($uid === '' || isset($merged[$uid])) {
				continue;
			}
			$merged[$uid] = [
				'id' => $uid,
				'displayName' => (string)$user->getDisplayName(),
				'hasSeat' => isset($assigned[$uid]),
			];
			if (count($merged) >= $limit) {
				break;
			}
		}
		return array_values($merged);
	}

	/**
	 * @return array<string, mixed>
	 */
	private function seatRow(MobileSeat $seat): array
	{
		$limit = $this->effectiveSeatLimit();
		$ranked = $this->seats->findAllRanked();
		$rankInput = array_map(
			static fn (MobileSeat $s): array => ['id' => (int)$s->getId(), 'assignedAt' => $s->getAssignedAt()],
			$ranked,
		);
		return [
			'uid' => $seat->getUid(),
			'displayName' => $this->userManager->get($seat->getUid())?->getDisplayName() ?? $seat->getUid(),
			'assignedAt' => $seat->getAssignedAt(),
			'assignedBy' => $seat->getAssignedBy(),
			'withinLimit' => SeatRank::isWithinLimit($rankInput, (int)$seat->getId(), $limit),
		];
	}

	/**
	 * Seat rows of a deleted account are freed (GDPR / seat accounting).
	 */
	public function eraseUser(string $uid): void
	{
		$this->seats->deleteByUserId($uid);
	}

	/**
	 * Exclusive lock, LicenseException-shaped busy errors (family CAS pattern).
	 *
	 * @template T
	 * @param callable(): T $fn
	 * @return T
	 */
	private function withExclusiveLock(string $key, string $busyCode, callable $fn): mixed
	{
		$attempts = 0;
		while (true) {
			try {
				$this->locking->acquireLock($key, ILockingProvider::LOCK_EXCLUSIVE);
				break;
			} catch (LockedException) {
				if (++$attempts >= 40) {
					if ($busyCode === 'seat_limit_exceeded') {
						throw new MobileGateException('seat_limit_exceeded');
					}
					throw new VaultException($busyCode, 'Another license update is in progress. Try again in a moment.', 409);
				}
				usleep(25_000);
			}
		}
		try {
			return $fn();
		} finally {
			$this->locking->releaseLock($key, ILockingProvider::LOCK_EXCLUSIVE);
		}
	}
}
