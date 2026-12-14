<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Alexander Mäule <info@software-by-design.de>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\VaultCheck\Exception;

/**
 * Mobile gate ladder failure — HTTP 402 with one of:
 * license_missing | license_expired | seat_required | seat_limit_exceeded.
 */
class MobileGateException extends \RuntimeException
{
	public function __construct(
		private readonly string $errorCode,
	) {
		parent::__construct($errorCode, 402);
	}

	public function getErrorCode(): string
	{
		return $this->errorCode;
	}
}
