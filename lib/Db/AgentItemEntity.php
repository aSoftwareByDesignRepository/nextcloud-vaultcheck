<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Alexander Mäule <info@software-by-design.de>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\VaultCheck\Db;

use OCP\AppFramework\Db\Entity;

/**
 * Item-scoped grant package (VC-11): the field-filtered view
 * re-encrypted under a fresh grant-CEK, sealed to the agent pubkey.
 * `deny` fields are physically absent from the view.
 *
 * @method int getAgentRowId()
 * @method void setAgentRowId(int $v)
 * @method string getItemId()
 * @method void setItemId(string $v)
 * @method string getSealedCek()
 * @method void setSealedCek(string $v)
 * @method string getViewCiphertext()
 * @method void setViewCiphertext(string $v)
 * @method int getItemVersion()
 * @method void setItemVersion(int $v)
 * @method \DateTime getCreatedAt()
 * @method void setCreatedAt(\DateTime $v)
 */
class AgentItemEntity extends Entity
{
	protected $agentRowId;
	protected $itemId;
	protected $sealedCek;
	protected $viewCiphertext;
	protected $itemVersion;
	protected $createdAt;

	public function __construct()
	{
		$this->addType('id', 'integer');
		$this->addType('agentRowId', 'integer');
		$this->addType('itemVersion', 'integer');
		$this->addType('createdAt', 'datetime');
	}
}
