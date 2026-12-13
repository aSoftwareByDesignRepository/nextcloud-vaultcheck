<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Alexander Mäule <info@software-by-design.de>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\VaultCheck\Db;

use OCP\AppFramework\Db\Entity;

/**
 * Vault key metadata (VC-01). Holds ONLY client-produced envelopes and the
 * X25519 public key — nothing here can derive or unwrap the VMK server-side.
 *
 * @method string getUid()
 * @method void setUid(string $v)
 * @method int getSchemaVersion()
 * @method void setSchemaVersion(int $v)
 * @method string getSalt()
 * @method void setSalt(string $v)
 * @method string getSalt2()
 * @method void setSalt2(string $v)
 * @method string getPubkey()
 * @method void setPubkey(string $v)
 * @method string getWrappedVmkPass()
 * @method void setWrappedVmkPass(string $v)
 * @method string getWrappedVmkRecovery()
 * @method void setWrappedVmkRecovery(string $v)
 * @method string getWrappedSk()
 * @method void setWrappedSk(string $v)
 * @method string getKdfAlgo()
 * @method void setKdfAlgo(string $v)
 * @method int getKdfM()
 * @method void setKdfM(int $v)
 * @method int getKdfT()
 * @method void setKdfT(int $v)
 * @method int getKdfP()
 * @method void setKdfP(int $v)
 * @method int getKdfOutlen()
 * @method void setKdfOutlen(int $v)
 * @method int getVersion()
 * @method void setVersion(int $v)
 * @method \DateTime|null getLockdownAt()
 * @method void setLockdownAt(?\DateTime $v)
 * @method \DateTime getCreatedAt()
 * @method void setCreatedAt(\DateTime $v)
 * @method \DateTime getUpdatedAt()
 * @method void setUpdatedAt(\DateTime $v)
 */
class VaultEntity extends Entity
{
	protected $uid;
	protected $schemaVersion;
	protected $salt;
	protected $salt2;
	protected $pubkey;
	protected $wrappedVmkPass;
	protected $wrappedVmkRecovery;
	protected $wrappedSk;
	protected $kdfAlgo;
	protected $kdfM;
	protected $kdfT;
	protected $kdfP;
	protected $kdfOutlen;
	protected $version;
	protected $lockdownAt;
	protected $createdAt;
	protected $updatedAt;

	public function __construct()
	{
		$this->addType('id', 'integer');
		$this->addType('schemaVersion', 'integer');
		$this->addType('kdfM', 'integer');
		$this->addType('kdfT', 'integer');
		$this->addType('kdfP', 'integer');
		$this->addType('kdfOutlen', 'integer');
		$this->addType('version', 'integer');
		$this->addType('lockdownAt', 'datetime');
		$this->addType('createdAt', 'datetime');
		$this->addType('updatedAt', 'datetime');
	}
}
