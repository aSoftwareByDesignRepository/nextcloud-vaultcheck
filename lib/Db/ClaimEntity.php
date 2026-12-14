<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Alexander Mäule <info@software-by-design.de>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\VaultCheck\Db;

use OCP\AppFramework\Db\Entity;

/**
 * One-time claim link row (VC-12, F13). Only SHA256(claim_id) is stored
 * (claim_hash); the unwrapping secret lives in the URL fragment and
 * never reaches the server. Ciphertext/sealed CEK are opaque
 * client-produced envelopes.
 *
 * @method string getClaimHash()
 * @method void setClaimHash(string $v)
 * @method string getUid()
 * @method void setUid(string $v)
 * @method string getMode()
 * @method void setMode(string $v)
 * @method string getPayloadKind()
 * @method void setPayloadKind(string $v)
 * @method string|null getItemId()
 * @method void setItemId(?string $v)
 * @method int|null getItemVersion()
 * @method void setItemVersion(?int $v)
 * @method int|null getCollectionId()
 * @method void setCollectionId(?int $v)
 * @method string|null getCiphertext()
 * @method void setCiphertext(?string $v)
 * @method string|null getSealedCek()
 * @method void setSealedCek(?string $v)
 * @method string|null getSealedTo()
 * @method void setSealedTo(?string $v)
 * @method string|null getSubmittedPayload()
 * @method void setSubmittedPayload(?string $v)
 * @method string|null getClaimPassHash()
 * @method void setClaimPassHash(?string $v)
 * @method string|null getIdemKey()
 * @method void setIdemKey(?string $v)
 * @method int getSubmitAttempts()
 * @method void setSubmitAttempts(int $v)
 * @method \DateTime|null getClaimedAt()
 * @method void setClaimedAt(?\DateTime $v)
 * @method \DateTime|null getSubmittedAt()
 * @method void setSubmittedAt(?\DateTime $v)
 * @method \DateTime|null getLandedAt()
 * @method void setLandedAt(?\DateTime $v)
 * @method \DateTime getExpiresAt()
 * @method void setExpiresAt(\DateTime $v)
 * @method \DateTime getCreatedAt()
 * @method void setCreatedAt(\DateTime $v)
 * @method \DateTime getUpdatedAt()
 * @method void setUpdatedAt(\DateTime $v)
 */
class ClaimEntity extends Entity
{
	protected $claimHash;
	protected $uid;
	protected $mode;
	protected $payloadKind;
	protected $itemId;
	protected $itemVersion;
	protected $collectionId;
	protected $ciphertext;
	protected $sealedCek;
	protected $sealedTo;
	protected $submittedPayload;
	protected $claimPassHash;
	protected $idemKey;
	protected $submitAttempts;
	protected $claimedAt;
	protected $submittedAt;
	protected $landedAt;
	protected $expiresAt;
	protected $createdAt;
	protected $updatedAt;

	public function __construct()
	{
		$this->addType('id', 'integer');
		$this->addType('itemVersion', 'integer');
		$this->addType('collectionId', 'integer');
		$this->addType('submitAttempts', 'integer');
		$this->addType('claimedAt', 'datetime');
		$this->addType('submittedAt', 'datetime');
		$this->addType('landedAt', 'datetime');
		$this->addType('expiresAt', 'datetime');
		$this->addType('createdAt', 'datetime');
		$this->addType('updatedAt', 'datetime');
	}
}
