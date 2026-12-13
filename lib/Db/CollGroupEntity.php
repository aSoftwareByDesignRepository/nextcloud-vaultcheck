<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Alexander Mäule <info@software-by-design.de>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\VaultCheck\Db;

use OCP\AppFramework\Db\Entity;

/**
 * Group→collection role grant (VC-09): members of the NC group gain
 * collection membership at this role via pending rows.
 *
 * @method int getCollectionId()
 * @method void setCollectionId(int $v)
 * @method string getGid()
 * @method void setGid(string $v)
 * @method string getRole()
 * @method void setRole(string $v)
 * @method string|null getAddedBy()
 * @method void setAddedBy(?string $v)
 * @method \DateTime getCreatedAt()
 * @method void setCreatedAt(\DateTime $v)
 */
class CollGroupEntity extends Entity
{
	protected $collectionId;
	protected $gid;
	protected $role;
	protected $addedBy;
	protected $createdAt;

	public function __construct()
	{
		$this->addType('id', 'integer');
		$this->addType('collectionId', 'integer');
		$this->addType('createdAt', 'datetime');
	}
}
