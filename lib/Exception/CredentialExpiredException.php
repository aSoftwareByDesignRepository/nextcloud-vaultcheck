<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Alexander Mäule <info@software-by-design.de>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\VaultCheck\Exception;

/**
 * HTTP 401 credential_expired — companion app-password older than the 90 d
 * TTL (SEC-B06). The client must re-link (login flow) or rotate the token.
 */
class CredentialExpiredException extends \RuntimeException
{
}
