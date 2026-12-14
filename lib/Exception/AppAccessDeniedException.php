<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Alexander Mäule <info@software-by-design.de>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\VaultCheck\Exception;

/**
 * Thrown by AppAccessMiddleware before the controller runs, when the
 * current user fails the access door. Carries no detail — uniform denial.
 */
final class AppAccessDeniedException extends \Exception
{
}
