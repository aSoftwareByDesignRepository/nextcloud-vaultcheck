<?php

declare(strict_types=1);

namespace OCA\VaultCheck\Tests\Unit\Service;

use OCA\VaultCheck\Exception\MobileGateException;
use OCA\VaultCheck\Exception\VaultException;
use OCA\VaultCheck\Service\CollectionSeatGate;
use OCA\VaultCheck\Service\LicenseService;
use OCP\AppFramework\Utility\ITimeFactory;
use OCP\IConfig;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;

/**
 * VC-20.1 team-data seat gate. One seat model: the gate answers "would
 * the companion seat check let this user in" plus the activation-time
 * grace window. Personal vault is out of scope by construction (the
 * gate is only ever consulted for collection rows/zones).
 */
final class CollectionSeatGateTest extends TestCase
{
	private const APP = 'vaultcheck';
	private const NOW = 1_800_000_000;

	private LicenseService&MockObject $license;
	private IConfig&MockObject $config;
	private ITimeFactory&MockObject $time;
	/** @var array<string,string> user-value store emulation */
	private array $userValues = [];

	protected function setUp(): void
	{
		$this->license = $this->createMock(LicenseService::class);
		$this->config = $this->createMock(IConfig::class);
		$this->time = $this->createMock(ITimeFactory::class);
		$this->time->method('getTime')->willReturn(self::NOW);
		$this->userValues = [];
		$this->config->method('getUserValue')->willReturnCallback(
			fn (string $uid, string $app, string $key, string $default = ''): string => $this->userValues[$key] ?? $default,
		);
		$this->config->method('setUserValue')->willReturnCallback(
			function (string $uid, string $app, string $key, string $value): void {
				$this->userValues[$key] = $value;
			},
		);
	}

	private function gate(int $graceUntil = 0): CollectionSeatGate
	{
		$this->config->method('getAppValue')->willReturnCallback(
			static fn (string $app, string $key, string $default = ''): string => $key === 'coll_gate_grace_until' ? (string)$graceUntil : $default,
		);
		return new CollectionSeatGate($this->license, $this->config, $this->time);
	}

	private function seated(): void
	{
		$this->license->method('assertMobileAccess');
	}

	private function unseated(): void
	{
		$this->license->method('assertMobileAccess')->willThrowException(
			new MobileGateException('seat_required'),
		);
	}

	public function testSeatedUserAllowed(): void
	{
		$this->seated();
		$access = $this->gate()->access('alice');
		$this->assertTrue($access['has_seat']);
		$this->assertTrue($access['allowed']);
		$this->assertNull($access['grace_until']);
	}

	public function testUnseatedUserGatedWithoutGrace(): void
	{
		$this->unseated();
		$access = $this->gate()->access('alice');
		$this->assertFalse($access['has_seat']);
		$this->assertFalse($access['allowed']);
		$this->assertNull($access['grace_until']);
	}

	public function testUnseatedUserInsideGraceWindowAllowed(): void
	{
		$this->unseated();
		$access = $this->gate(self::NOW + 3600)->access('alice');
		$this->assertFalse($access['has_seat']);
		$this->assertTrue($access['allowed']);
		$this->assertSame(self::NOW + 3600, $access['grace_until']);
	}

	public function testExpiredGraceBlocksAgain(): void
	{
		$this->unseated();
		$access = $this->gate(self::NOW - 1)->access('alice');
		$this->assertFalse($access['allowed']);
		$this->assertNull($access['grace_until']);
	}

	public function testSeatedUserNeverReportsGrace(): void
	{
		// A seated user inside the window must not surface grace copy —
		// the seat is the truth.
		$this->seated();
		$access = $this->gate(self::NOW + 3600)->access('alice');
		$this->assertNull($access['grace_until']);
	}

	public function testSeatServiceFailureFailsClosed(): void
	{
		$this->license->method('assertMobileAccess')->willThrowException(new \RuntimeException('db down'));
		$this->assertFalse($this->gate()->access('alice')['allowed']);
	}

	public function testSeatBlockShape(): void
	{
		$this->unseated();
		$block = $this->gate()->seatBlock('alice', [3, 7], 5);
		$this->assertSame([
			'requires_seat' => true,
			'has_seat' => false,
			'grace_until' => null,
			'withheld' => 5,
		], $block);
	}

	public function testSeatBlockPersonalOnlyMember(): void
	{
		$this->unseated();
		$block = $this->gate()->seatBlock('alice', [], 0);
		$this->assertFalse($block['requires_seat']);
		$this->assertSame(0, $block['withheld']);
	}

	public function testWriteGateThrowsSeatRequired(): void
	{
		$this->unseated();
		$this->expectException(VaultException::class);
		try {
			$this->gate()->assertWriteAllowed('alice');
		} catch (VaultException $e) {
			$this->assertSame('seat_required', $e->getErrorCode());
			$this->assertSame(403, $e->getStatus());
			throw $e;
		}
	}

	public function testWriteGatePassesInGrace(): void
	{
		$this->unseated();
		$this->gate(self::NOW + 3600)->assertWriteAllowed('alice');
		$this->addToAssertionCount(1);
	}

	public function testFlipDetectionOnlyOnGain(): void
	{
		$this->unseated();
		$gate = $this->gate();
		// First observation: records state, never a flip.
		$this->assertFalse($gate->flipToAllowed('alice', false));
		// Stable false: no flip.
		$this->assertFalse($gate->flipToAllowed('alice', false));
		// 0→1: the one transition that must force a resync.
		$this->assertTrue($gate->flipToAllowed('alice', true));
		// Stable true: no flip.
		$this->assertFalse($gate->flipToAllowed('alice', true));
		// 1→0 (seat lost): deliberately no reset — clients hide cached rows.
		$this->assertFalse($gate->flipToAllowed('alice', false));
	}
}
