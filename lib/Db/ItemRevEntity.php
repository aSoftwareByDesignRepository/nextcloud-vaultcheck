<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Alexander Mäule <info@software-by-design.de>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\VaultCheck\Db;

use OCP\AppFramework\Db\Entity;

/**
 * Prior item ciphertext (VC-15, retention 10/item). Stores the wrapped
 * CEK alongside the ciphertext (deviation D-VC10) so historical
 * revisions decrypt; restore is a client re-PUT as a new version.
 *
 * @method int|null getCollectionId()
 * @method void setCollectionId(?int $v)
 * @method string getItemId()
 * @method void setItemId(string $v)
 * @method int getVersion()
 * @method void setVersion(int $v)
 * @method string getAad()
 * @method void setAad(string $v)
 * @method string getCiphertext()
 * @method void setCiphertext(string $v)
 * @method string getWrappedCek()
 * @method void setWrappedCek(string $v)
 * @method \DateTime getSavedAt()
 * @method void setSavedAt(\DateTime $v)
 */
class ItemRevEntity extends Entity
{
	protected $collectionId;
	protected $itemId;
	protected $version;
	protected $aad;
	protected $ciphertext;
	protected $wrappedCek;
	protected $savedAt;

	public function __construct()
	{
		$this->addType('id', 'integer');
		$this->addType('collectionId', 'integer');
		$this->addType('version', 'integer');
		$this->addType('savedAt', 'datetime');
	}
}
