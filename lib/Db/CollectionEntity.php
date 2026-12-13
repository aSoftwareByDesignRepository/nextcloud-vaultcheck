<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Alexander Mäule <info@software-by-design.de>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\VaultCheck\Db;

use OCP\AppFramework\Db\Entity;

/**
 * Shared collection (VC-08). The name exists only as name_ct (sealed
 * under the collection key) — the server never sees it.
 *
 * @method string getNameCt()
 * @method void setNameCt(string $v)
 * @method int getKeyVersion()
 * @method void setKeyVersion(int $v)
 * @method string getCreatedBy()
 * @method void setCreatedBy(string $v)
 * @method int getRotationPending()
 * @method void setRotationPending(int $v)
 * @method string|null getIdemKey()
 * @method void setIdemKey(?string $v)
 * @method int getTombstone()
 * @method void setTombstone(int $v)
 * @method \DateTime|null getDeletedAt()
 * @method void setDeletedAt(?\DateTime $v)
 * @method \DateTime getCreatedAt()
 * @method void setCreatedAt(\DateTime $v)
 * @method \DateTime getUpdatedAt()
 * @method void setUpdatedAt(\DateTime $v)
 */
class CollectionEntity extends Entity
{
	protected $nameCt;
	protected $keyVersion;
	protected $createdBy;
	protected $rotationPending;
	protected $idemKey;
	protected $tombstone;
	protected $deletedAt;
	protected $createdAt;
	protected $updatedAt;

	public function __construct()
	{
		$this->addType('id', 'integer');
		$this->addType('keyVersion', 'integer');
		$this->addType('rotationPending', 'integer');
		$this->addType('tombstone', 'integer');
		$this->addType('deletedAt', 'datetime');
		$this->addType('createdAt', 'datetime');
		$this->addType('updatedAt', 'datetime');
	}
}
