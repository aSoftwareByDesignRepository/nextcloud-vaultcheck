<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Alexander Mäule <info@software-by-design.de>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\VaultCheck\Exception;

/**
 * Domain error carrying the API error code ({error:<code>}) and HTTP status.
 * Controllers translate it to JSON; services throw it, never return it.
 */
final class VaultException extends \Exception
{
	public function __construct(
		private readonly string $errorCode,
		string $message,
		private readonly int $status,
		?\Throwable $previous = null,
	) {
		parent::__construct($message, 0, $previous);
	}

	public function getErrorCode(): string
	{
		return $this->errorCode;
	}

	public function getStatus(): int
	{
		return $this->status;
	}
}
