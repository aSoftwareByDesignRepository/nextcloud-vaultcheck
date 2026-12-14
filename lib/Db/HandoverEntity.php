<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Alexander Mäule <info@software-by-design.de>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\VaultCheck\Db;

use OCP\AppFramework\Db\Entity;

/**
 * Trustee handover package (VC-19): a client-sealed blob of
 * {VMK, recovery_key, scoped collection CKs} to the trustee's pubkey.
 * state: sealed | released | claimed | revoked.
 *
 * @method string getHandoverId()
 * @method void setHandoverId(string $v)
 * @method string getOwnerUid()
 * @method void setOwnerUid(string $v)
 * @method string getTrusteeUid()
 * @method void setTrusteeUid(string $v)
 * @method string getScopeJson()
 * @method void setScopeJson(string $v)
 * @method string getSealedBlob()
 * @method void setSealedBlob(string $v)
 * @method string getState()
 * @method void setState(string $v)
 * @method int getRekeyRequired()
 * @method void setRekeyRequired(int $v)
 * @method \DateTime getCreatedAt()
 * @method void setCreatedAt(\DateTime $v)
 * @method \DateTime getUpdatedAt()
 * @method void setUpdatedAt(\DateTime $v)
 * @method \DateTime|null getReleasedAt()
 * @method void setReleasedAt(?\DateTime $v)
 * @method \DateTime|null getClaimedAt()
 * @method void setClaimedAt(?\DateTime $v)
 * @method \DateTime|null getRevokedAt()
 * @method void setRevokedAt(?\DateTime $v)
 */
class HandoverEntity extends Entity
{
	protected $handoverId;
	protected $ownerUid;
	protected $trusteeUid;
	protected $scopeJson;
	protected $sealedBlob;
	protected $state;
	protected $rekeyRequired;
	protected $createdAt;
	protected $updatedAt;
	protected $releasedAt;
	protected $claimedAt;
	protected $revokedAt;

	public function __construct()
	{
		$this->addType('id', 'integer');
		$this->addType('rekeyRequired', 'integer');
		$this->addType('createdAt', 'datetime');
		$this->addType('updatedAt', 'datetime');
		$this->addType('releasedAt', 'datetime');
		$this->addType('claimedAt', 'datetime');
		$this->addType('revokedAt', 'datetime');
	}

	/** @return list<int> collection ids covered by this package */
	public function scopeCollections(): array
	{
		$decoded = json_decode((string)$this->getScopeJson(), true);
		$list = is_array($decoded) ? ($decoded['collections'] ?? []) : [];
		return is_array($list) ? array_values(array_map('intval', $list)) : [];
	}
}
