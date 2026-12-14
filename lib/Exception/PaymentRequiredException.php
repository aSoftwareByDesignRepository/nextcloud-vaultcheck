<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Alexander Mäule <info@software-by-design.de>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\VaultCheck\Exception;

/**
 * HTTP 402 — companion seat / license required (never thrown for browser session web).
 */
class PaymentRequiredException extends \RuntimeException
{
	public function __construct(string $code = 'LICENSE_REQUIRED')
	{
		parent::__construct($code);
	}

	public function getErrorCode(): string
	{
		return $this->getMessage() !== '' ? $this->getMessage() : 'LICENSE_REQUIRED';
	}
}
