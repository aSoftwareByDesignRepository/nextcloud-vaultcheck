<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Alexander Mäule <info@software-by-design.de>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\VaultCheck\Exception;

/**
 * HTTP 401 — companion request without a verified app-password credential.
 */
class MobileUnauthenticatedException extends \RuntimeException
{
}
