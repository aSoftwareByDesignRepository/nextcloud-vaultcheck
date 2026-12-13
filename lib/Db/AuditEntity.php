<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Alexander Mäule <info@software-by-design.de>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\VaultCheck\Db;

use OCP\AppFramework\Db\Entity;

/**
 * Peppered audit row (SEC-B02). ip_hash = HMAC(pepper, salt|ip) with a
 * per-row 16-byte hex salt; pepper lives in NC system config, never here.
 *
 * @method string getUid()
 * @method void setUid(string $v)
 * @method string getAction()
 * @method void setAction(string $v)
 * @method string|null getTargetId()
 * @method void setTargetId(?string $v)
 * @method string getSalt()
 * @method void setSalt(string $v)
 * @method string|null getIpHash()
 * @method void setIpHash(?string $v)
 * @method \DateTime getCreatedAt()
 * @method void setCreatedAt(\DateTime $v)
 */
class AuditEntity extends Entity
{
	protected $uid;
	protected $action;
	protected $targetId;
	protected $salt;
	protected $ipHash;
	protected $createdAt;

	public function __construct()
	{
		$this->addType('id', 'integer');
		$this->addType('createdAt', 'datetime');
	}
}
