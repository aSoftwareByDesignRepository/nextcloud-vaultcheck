<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Alexander Mäule <info@software-by-design.de>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\VaultCheck\Db;

use OCP\AppFramework\Db\Entity;

/**
 * Collection membership (VC-08/VC-09): one row per (collection, uid).
 * wrapped_ck is the CK sealed to the member's X25519 pubkey
 * (crypto_box_seal envelope); NULL until a member's client fulfills
 * the pending handover. status pending until the recipient acks.
 *
 * @method int getCollectionId()
 * @method void setCollectionId(int $v)
 * @method string getUid()
 * @method void setUid(string $v)
 * @method string getRole()
 * @method void setRole(string $v)
 * @method string|null getWrappedCk()
 * @method void setWrappedCk(?string $v)
 * @method string getStatus()
 * @method void setStatus(string $v)
 * @method string getSource()
 * @method void setSource(string $v)
 * @method string|null getAddedBy()
 * @method void setAddedBy(?string $v)
 * @method \DateTime|null getExpiresAt()
 * @method void setExpiresAt(?\DateTime $v)
 * @method int getVersion()
 * @method void setVersion(int $v)
 * @method \DateTime getCreatedAt()
 * @method void setCreatedAt(\DateTime $v)
 * @method \DateTime|null getAckedAt()
 * @method void setAckedAt(?\DateTime $v)
 * @method \DateTime getUpdatedAt()
 * @method void setUpdatedAt(\DateTime $v)
 */
class CollMemberEntity extends Entity
{
	protected $collectionId;
	protected $uid;
	protected $role;
	protected $wrappedCk;
	protected $status;
	protected $source;
	protected $addedBy;
	protected $expiresAt;
	protected $version;
	protected $createdAt;
	protected $ackedAt;
	protected $updatedAt;

	public function __construct()
	{
		$this->addType('id', 'integer');
		$this->addType('collectionId', 'integer');
		$this->addType('version', 'integer');
		$this->addType('expiresAt', 'datetime');
		$this->addType('createdAt', 'datetime');
		$this->addType('ackedAt', 'datetime');
		$this->addType('updatedAt', 'datetime');
	}
}
