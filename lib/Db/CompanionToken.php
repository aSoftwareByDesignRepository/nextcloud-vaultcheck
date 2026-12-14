<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Alexander Mäule <info@software-by-design.de>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\VaultCheck\Db;

use OCP\AppFramework\Db\Entity;

/**
 * First-seen tracking for companion app-password credentials (SEC-B06).
 *
 * Nextcloud's authtoken table carries no `created` column, so the 90 d
 * credential TTL is measured from the first companion request that
 * presented this credential: rotation mints a NEW token value → new
 * hash → fresh window. The raw credential is never stored — only its
 * SHA-256.
 *
 * @method string getTokenHash()
 * @method void setTokenHash(string $v)
 * @method string getUid()
 * @method void setUid(string $v)
 * @method int getFirstSeenAt()
 * @method void setFirstSeenAt(int $v)
 */
class CompanionToken extends Entity
{
	protected string $tokenHash = '';
	protected string $uid = '';
	protected int $firstSeenAt = 0;

	public function __construct()
	{
		$this->addType('tokenHash', 'string');
		$this->addType('uid', 'string');
		$this->addType('firstSeenAt', 'integer');
	}
}
