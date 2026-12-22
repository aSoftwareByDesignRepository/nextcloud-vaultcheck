<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Alexander Mäule <info@software-by-design.de>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\VaultCheck\Db;

use OCP\AppFramework\Db\Entity;

/**
 * Agent access profile row (VC-11). Only SHA256(token) and
 * SHA256(bootstrap) are stored — the raw bearer exists once inside
 * the client-sealed package. scope_json is advisory/display; the
 * enforced copy is embedded in sealed_package.
 *
 * @method string getAgentId()
 * @method void setAgentId(string $v)
 * @method string getUid()
 * @method void setUid(string $v)
 * @method string getLabel()
 * @method void setLabel(string $v)
 * @method string getTokenHash()
 * @method void setTokenHash(string $v)
 * @method string getPubkey()
 * @method void setPubkey(string $v)
 * @method string|null getBootstrapHash()
 * @method void setBootstrapHash(?string $v)
 * @method string getScopeJson()
 * @method void setScopeJson(string $v)
 * @method string getSealedPackage()
 * @method void setSealedPackage(string $v)
 * @method int getScopeVersion()
 * @method void setScopeVersion(int $v)
 * @method \DateTime|null getClaimedAt()
 * @method void setClaimedAt(?\DateTime $v)
 * @method \DateTime getExpiresAt()
 * @method void setExpiresAt(\DateTime $v)
 * @method \DateTime|null getRevokedAt()
 * @method void setRevokedAt(?\DateTime $v)
 * @method \DateTime|null getLastUsedAt()
 * @method void setLastUsedAt(?\DateTime $v)
 * @method string|null getIdemKey()
 * @method void setIdemKey(?string $v)
 * @method int|null getCollectionId()
 * @method void setCollectionId(?int $v)
 * @method \DateTime getCreatedAt()
 * @method void setCreatedAt(\DateTime $v)
 * @method \DateTime getUpdatedAt()
 * @method void setUpdatedAt(\DateTime $v)
 */
class AgentEntity extends Entity
{
	protected $agentId;
	protected $uid;
	protected $label;
	protected $tokenHash;
	protected $pubkey;
	protected $bootstrapHash;
	protected $scopeJson;
	protected $sealedPackage;
	protected $scopeVersion;
	protected $claimedAt;
	protected $expiresAt;
	protected $revokedAt;
	protected $lastUsedAt;
	protected $idemKey;
	/** Scoped collection for collection grants; NULL for item-scoped grants. */
	protected $collectionId;
	protected $createdAt;
	protected $updatedAt;

	public function __construct()
	{
		$this->addType('id', 'integer');
		$this->addType('scopeVersion', 'integer');
		$this->addType('collectionId', 'integer');
		$this->addType('claimedAt', 'datetime');
		$this->addType('expiresAt', 'datetime');
		$this->addType('revokedAt', 'datetime');
		$this->addType('lastUsedAt', 'datetime');
		$this->addType('createdAt', 'datetime');
		$this->addType('updatedAt', 'datetime');
	}
}
