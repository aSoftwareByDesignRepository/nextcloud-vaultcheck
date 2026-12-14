<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Alexander Mäule <info@software-by-design.de>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\VaultCheck\Tests\Unit\Service;

use OCA\VaultCheck\Db\CompanionToken;
use OCA\VaultCheck\Db\CompanionTokenMapper;
use OCA\VaultCheck\Service\CompanionTokenService;
use OCP\AppFramework\Utility\ITimeFactory;
use PHPUnit\Framework\TestCase;

final class CompanionTokenServiceTest extends TestCase
{
	private function svc(array &$rows, int $now): CompanionTokenService
	{
		$mapper = $this->createMock(CompanionTokenMapper::class);
		$mapper->method('findByTokenHash')->willReturnCallback(
			static fn (string $h): ?CompanionToken => $rows[$h] ?? null
		);
		$mapper->method('insert')->willReturnCallback(
			static function (CompanionToken $e) use (&$rows): CompanionToken {
				$rows[$e->getTokenHash()] = $e;
				return $e;
			}
		);
		$time = $this->createMock(ITimeFactory::class);
		$time->method('getTime')->willReturn($now);
		return new CompanionTokenService($mapper, $time);
	}

	private function row(string $secret, int $firstSeen): CompanionToken
	{
		$e = new CompanionToken();
		$e->setTokenHash(CompanionTokenService::hashSecret($secret));
		$e->setUid('alice');
		$e->setFirstSeenAt($firstSeen);
		return $e;
	}

	public function testFirstUseRecordsAndPasses(): void
	{
		$rows = [];
		self::assertFalse($this->svc($rows, 1_000_000)->isExpired('secret-a', 'alice'));
		self::assertArrayHasKey(CompanionTokenService::hashSecret('secret-a'), $rows);
	}

	public function testBoundaryMinusOneSecondPasses(): void
	{
		$now = 1_000_000;
		$rows = [CompanionTokenService::hashSecret('s') => $this->row('s', $now - CompanionTokenService::TTL_SECONDS + 1)];
		self::assertFalse($this->svc($rows, $now)->isExpired('s', 'alice'));
	}

	public function testBoundaryPlusOneSecondFails(): void
	{
		$now = 1_000_000;
		$rows = [CompanionTokenService::hashSecret('s') => $this->row('s', $now - CompanionTokenService::TTL_SECONDS - 1)];
		self::assertTrue($this->svc($rows, $now)->isExpired('s', 'alice'));
	}

	public function testRotatedCredentialGetsFreshWindow(): void
	{
		$now = 1_000_000;
		$old = 'secret-old';
		$rows = [CompanionTokenService::hashSecret($old) => $this->row($old, $now - CompanionTokenService::TTL_SECONDS - 1)];
		self::assertFalse($this->svc($rows, $now)->isExpired('secret-new', 'alice'));
	}
}
