<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Alexander Mäule <info@software-by-design.de>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\VaultCheck\Db;

use OCP\AppFramework\Db\Entity;

/**
 * Single-use unlock challenge (SEC-A02). Only hashes are stored: the nonce
 * hash and the requesting session's hash. Rows are consumed (deleted)
 * atomically on first verification attempt, success or failure.
 *
 * @method string getUid()
 * @method void setUid(string $v)
 * @method string getSessionHash()
 * @method void setSessionHash(string $v)
 * @method string getOp()
 * @method void setOp(string $v)
 * @method string getNonceHash()
 * @method void setNonceHash(string $v)
 * @method \DateTime getExpiresAt()
 * @method void setExpiresAt(\DateTime $v)
 * @method \DateTime getCreatedAt()
 * @method void setCreatedAt(\DateTime $v)
 */
class UnlockEntity extends Entity
{
	protected $uid;
	protected $sessionHash;
	protected $op;
	protected $nonceHash;
	protected $expiresAt;
	protected $createdAt;

	public function __construct()
	{
		$this->addType('id', 'integer');
		$this->addType('expiresAt', 'datetime');
		$this->addType('createdAt', 'datetime');
	}
}
