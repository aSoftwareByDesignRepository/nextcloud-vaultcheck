<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Alexander Mäule <info@software-by-design.de>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\VaultCheck\Service;

use OCP\IConfig;

final class InstanceBrandService
{
	public const FALLBACK_NAME = 'Nextcloud';

	public function __construct(
		private readonly IConfig $config,
	) {
	}

	public function name(): string
	{
		$name = trim((string)$this->config->getAppValue('theming', 'name', self::FALLBACK_NAME));
		return $name !== '' ? $name : self::FALLBACK_NAME;
	}
}
