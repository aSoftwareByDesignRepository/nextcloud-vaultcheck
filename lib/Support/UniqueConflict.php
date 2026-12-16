<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Alexander Mäule <info@software-by-design.de>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\VaultCheck\Support;

use OCP\DB\Exception as DbException;

/**
 * Was this throwable (or any cause in its previous chain) a unique-constraint
 * violation? AppFramework/QBMapper layers re-wrap driver errors, so inspect
 * the whole chain before deciding that a write lost a natural-key race.
 */
final class UniqueConflict
{
	public static function isUniqueConstraintViolation(\Throwable $e): bool
	{
		for ($t = $e; $t !== null; $t = $t->getPrevious()) {
			if ($t instanceof DbException
				&& $t->getReason() === DbException::REASON_UNIQUE_CONSTRAINT_VIOLATION) {
				return true;
			}
		}
		return false;
	}
}
