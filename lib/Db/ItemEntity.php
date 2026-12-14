<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Alexander Mäule <info@software-by-design.de>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\VaultCheck\Db;

use OCP\AppFramework\Db\Entity;

/**
 * Personal-zone item (VC-02). Ciphertext and wrapped CEK are opaque
 * client-produced AEAD envelopes; titles/types live inside the ciphertext.
 *
 * @method string getItemId()
 * @method void setItemId(string $v)
 * @method string getUid()
 * @method void setUid(string $v)
 * @method int|null getCollectionId()
 * @method void setCollectionId(?int $v)
 * @method int getVersion()
 * @method void setVersion(int $v)
 * @method string getCiphertext()
 * @method void setCiphertext(string $v)
 * @method string getWrappedCek()
 * @method void setWrappedCek(string $v)
 * @method int getTombstone()
 * @method void setTombstone(int $v)
 * @method string getSource()
 * @method void setSource(string $v)
 * @method int getUntrusted()
 * @method void setUntrusted(int $v)
 * @method \DateTime|null getDeletedAt()
 * @method void setDeletedAt(?\DateTime $v)
 * @method \DateTime getCreatedAt()
 * @method void setCreatedAt(\DateTime $v)
 * @method \DateTime getUpdatedAt()
 * @method void setUpdatedAt(\DateTime $v)
 * @method int getSyncSeq()
 * @method void setSyncSeq(int $v)
 */
class ItemEntity extends Entity
{
	protected $itemId;
	protected $uid;
	protected $collectionId;
	protected $version;
	protected $ciphertext;
	protected $wrappedCek;
	protected $tombstone;
	protected $source = 'vault';
	protected $untrusted = 0;
	protected $deletedAt;
	protected $createdAt;
	protected $updatedAt;
	protected $syncSeq = 0;

	public function __construct()
	{
		$this->addType('id', 'integer');
		$this->addType('collectionId', 'integer');
		$this->addType('version', 'integer');
		$this->addType('tombstone', 'integer');
		$this->addType('untrusted', 'integer');
		$this->addType('deletedAt', 'datetime');
		$this->addType('createdAt', 'datetime');
		$this->addType('updatedAt', 'datetime');
		$this->addType('syncSeq', 'integer');
	}
}
