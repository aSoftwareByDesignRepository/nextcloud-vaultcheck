<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Alexander Mäule <info@software-by-design.de>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\VaultCheck\Tests\Unit\Service;

use OCA\VaultCheck\Db\AgentMapper;
use OCA\VaultCheck\Db\AuditEntity;
use OCA\VaultCheck\Db\LicenseState;
use OCA\VaultCheck\Db\LicenseStateMapper;
use OCA\VaultCheck\Db\MobileSeat;
use OCA\VaultCheck\Db\MobileSeatMapper;
use OCA\VaultCheck\Exception\MobileGateException;
use OCA\VaultCheck\Service\AuditService;
use OCA\VaultCheck\Service\LicenseService;
use OCP\AppFramework\Utility\ITimeFactory;
use OCP\IConfig;
use OCP\IDBConnection;
use OCP\IUserManager;
use OCP\Lock\ILockingProvider;
use PHPUnit\Framework\TestCase;

final class LicenseServiceTest extends TestCase
{
	/** @var list<MobileSeat> */
	private array $store = [];
	private int $seatSeq = 0;
	/** @var list<array{0:string,1:string,2:?string,3:?string}> */
	private array $auditLog = [];

	/**
	 * @param callable(): ?LicenseState $licenseProvider
	 * @param list<string> $preseats uids already holding a seat row
	 */
	private function service(callable $licenseProvider, int $gratisSeats, array $preseats = []): LicenseService
	{
		$this->store = [];
		$this->seatSeq = 0;
		$this->auditLog = [];
		foreach ($preseats as $uid) {
			$this->insertSeat($uid, 'admin');
		}

		$config = $this->createMock(IConfig::class);
		$config->method('getAppValue')->willReturnCallback(
			static fn (string $app, string $key, string $default = ''): string => $key === 'gratis_seats'
				? (string)$gratisSeats
				: $default,
		);

		$time = $this->createMock(ITimeFactory::class);
		$time->method('getDateTime')->willReturn(new \DateTime('2026-12-15'));
		$time->method('getTime')->willReturn(1700000000);

		$licenseState = $this->createMock(LicenseStateMapper::class);
		$licenseState->method('findSingleton')->willReturnCallback($licenseProvider);

		$seats = $this->createMock(MobileSeatMapper::class);
		$seats->method('findByUid')->willReturnCallback(function (string $uid): ?MobileSeat {
			foreach ($this->store as $seat) {
				if ($seat->getUid() === $uid) {
					return $seat;
				}
			}
			return null;
		});
		$seats->method('countAll')->willReturnCallback(fn (): int => count($this->store));
		$seats->method('findAllRanked')->willReturnCallback(fn (): array => $this->store);
		$seats->method('insert')->willReturnCallback(function (MobileSeat $seat): MobileSeat {
			$seat->setId(++$this->seatSeq);
			$this->store[] = $seat;
			return $seat;
		});

		$agents = $this->createMock(AgentMapper::class);
		$agents->method('countActiveByUid')->willReturn(0);

		$audit = $this->createMock(AuditService::class);
		$audit->method('record')->willReturnCallback(
			function (string $uid, string $action, ?string $targetId = null, ?string $ip = null): AuditEntity {
				$this->auditLog[] = [$uid, $action, $targetId, $ip];
				return $this->createMock(AuditEntity::class);
			},
		);

		return new LicenseService(
			$this->createMock(IDBConnection::class),
			$licenseState,
			$seats,
			$agents,
			$time,
			$this->createMock(IUserManager::class),
			$this->createMock(ILockingProvider::class),
			$config,
			$audit,
		);
	}

	private function insertSeat(string $uid, string $assignedBy): void
	{
		$seat = new MobileSeat();
		$seat->setId(++$this->seatSeq);
		$seat->setUid($uid);
		$seat->setAssignedAt(1700000000 + $this->seatSeq);
		$seat->setAssignedBy($assignedBy);
		$this->store[] = $seat;
	}

	private function storedLicense(string $validUntil = '2030-01-01', int $mobileSeats = 5): LicenseState
	{
		$state = new LicenseState();
		$state->setCustomerId('acme');
		$state->setIssuedAt('2026-01-01');
		$state->setValidUntil($validUntil);
		$state->setMobileSeats($mobileSeats);
		$state->setAgentTokens(0);
		$state->setPayloadB64('PAYLOAD');
		$state->setSignatureB64('SIG');
		return $state;
	}

	public function testTrySelfAssignGratisSeatClaimsWithinBudgetAndAudits(): void
	{
		$service = $this->service(static fn (): ?LicenseState => null, 2);

		$this->assertTrue($service->trySelfAssignGratisSeat('alice', '203.0.113.7'));

		$this->assertCount(1, $this->store);
		$this->assertSame('alice', $this->store[0]->getUid());
		$this->assertSame('gratis', $this->store[0]->getAssignedBy());
		$this->assertSame([['alice', 'seat_assign', 'alice', '203.0.113.7']], $this->auditLog);
	}

	public function testTrySelfAssignGratisSeatIsIdempotentForSeatedUser(): void
	{
		$service = $this->service(static fn (): ?LicenseState => null, 2, ['alice']);

		$this->assertTrue($service->trySelfAssignGratisSeat('alice'));

		$this->assertCount(1, $this->store);
		$this->assertSame([], $this->auditLog);
	}

	public function testTrySelfAssignGratisSeatFailsClosedWhenBudgetExhausted(): void
	{
		$service = $this->service(static fn (): ?LicenseState => null, 2, ['bob', 'carol']);

		$this->assertFalse($service->trySelfAssignGratisSeat('alice'));

		$this->assertCount(2, $this->store);
		$this->assertSame([], $this->auditLog);
	}

	public function testTrySelfAssignGratisSeatRefusesWhenLicenceStored(): void
	{
		$license = $this->storedLicense();
		$service = $this->service(static fn (): ?LicenseState => $license, 5);

		$this->assertFalse($service->trySelfAssignGratisSeat('alice'));

		$this->assertCount(0, $this->store);
	}

	public function testTrySelfAssignGratisSeatRefusesWhenBudgetZero(): void
	{
		$service = $this->service(static fn (): ?LicenseState => null, 0);

		$this->assertFalse($service->trySelfAssignGratisSeat('alice'));

		$this->assertCount(0, $this->store);
	}

	public function testTrySelfAssignGratisSeatRevalidatesInsideLockAgainstRacingLicence(): void
	{
		// Licence lands between the gateState read and the seat lock:
		// the in-lock revalidation must win, no gratis row may appear.
		$license = $this->storedLicense();
		$calls = 0;
		$service = $this->service(function () use (&$calls, $license): ?LicenseState {
			return ++$calls === 1 ? null : $license;
		}, 5);

		$this->assertFalse($service->trySelfAssignGratisSeat('alice'));

		$this->assertCount(0, $this->store);
		$this->assertSame([], $this->auditLog);
	}

	public function testAssertMobileAccessGratisPathStillSelfAssigns(): void
	{
		$service = $this->service(static fn (): ?LicenseState => null, 1);

		$service->assertMobileAccess('alice'); // must not throw

		$this->assertCount(1, $this->store);
		$this->assertSame('gratis', $this->store[0]->getAssignedBy());
	}

	public function testAssertMobileAccessLicensedUnseatedThrowsSeatRequired(): void
	{
		$license = $this->storedLicense();
		$service = $this->service(static fn (): ?LicenseState => $license, 5);

		try {
			$service->assertMobileAccess('alice');
			$this->fail('expected MobileGateException');
		} catch (MobileGateException $e) {
			$this->assertSame('seat_required', $e->getErrorCode());
		}
		$this->assertCount(0, $this->store);
	}

	public function testAssertMobileAccessNoLicenceNoGratisThrowsLicenseMissing(): void
	{
		$service = $this->service(static fn (): ?LicenseState => null, 0);

		try {
			$service->assertMobileAccess('alice');
			$this->fail('expected MobileGateException');
		} catch (MobileGateException $e) {
			$this->assertSame('license_missing', $e->getErrorCode());
		}
	}
}
