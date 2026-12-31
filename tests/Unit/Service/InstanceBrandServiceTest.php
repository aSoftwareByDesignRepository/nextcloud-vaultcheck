<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Alexander Mäule <info@software-by-design.de>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\VaultCheck\Tests\Unit\Service;

use OCA\VaultCheck\Service\InstanceBrandService;
use OCP\IConfig;
use PHPUnit\Framework\TestCase;

final class InstanceBrandServiceTest extends TestCase
{
	public function testReturnsConfiguredThemingName(): void
	{
		$config = $this->createMock(IConfig::class);
		$config->method('getAppValue')
			->with('theming', 'name', InstanceBrandService::FALLBACK_NAME)
			->willReturn('Acme Workspace');

		self::assertSame('Acme Workspace', (new InstanceBrandService($config))->name());
	}

	public function testFallsBackWhenNameEmpty(): void
	{
		$config = $this->createMock(IConfig::class);
		$config->method('getAppValue')->willReturn('   ');

		self::assertSame('Nextcloud', (new InstanceBrandService($config))->name());
	}
}
