<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Alexander Mäule <info@software-by-design.de>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\VaultCheck\Db;

use OCP\AppFramework\Db\Entity;

/**
 * Owner's dead-man's-switch config + release state (VC-19).
 * state: armed | pending_release | released. last_alive_at only ever
 * advances via key-possession proofs (unlock/alive unseals).
 *
 * @method string getOwnerUid()
 * @method void setOwnerUid(string $v)
 * @method int getCheckinDays()
 * @method void setCheckinDays(int $v)
 * @method string getWarnDays()
 * @method void setWarnDays(string $v)
 * @method int getVetoWindowDays()
 * @method void setVetoWindowDays(int $v)
 * @method \DateTime|null getLastAliveAt()
 * @method void setLastAliveAt(?\DateTime $v)
 * @method string getState()
 * @method void setState(string $v)
 * @method \DateTime|null getPendingSince()
 * @method void setPendingSince(?\DateTime $v)
 * @method string|null getWarnSent()
 * @method void setWarnSent(?string $v)
 * @method \DateTime getCreatedAt()
 * @method void setCreatedAt(\DateTime $v)
 * @method \DateTime getUpdatedAt()
 * @method void setUpdatedAt(\DateTime $v)
 */
class DmsEntity extends Entity
{
	protected $ownerUid;
	protected $checkinDays;
	protected $warnDays;
	protected $vetoWindowDays;
	protected $lastAliveAt;
	protected $state;
	protected $pendingSince;
	protected $warnSent;
	protected $createdAt;
	protected $updatedAt;

	public function __construct()
	{
		$this->addType('id', 'integer');
		$this->addType('checkinDays', 'integer');
		$this->addType('vetoWindowDays', 'integer');
		$this->addType('lastAliveAt', 'datetime');
		$this->addType('pendingSince', 'datetime');
		$this->addType('createdAt', 'datetime');
		$this->addType('updatedAt', 'datetime');
	}

	/** @return list<int> */
	public function warnDaysList(): array
	{
		$decoded = json_decode((string)$this->getWarnDays(), true);
		return is_array($decoded) ? array_values(array_map('intval', $decoded)) : [];
	}

	/** @return list<int> */
	public function warnSentList(): array
	{
		$decoded = json_decode((string)($this->getWarnSent() ?? '[]'), true);
		return is_array($decoded) ? array_values(array_map('intval', $decoded)) : [];
	}

	/** @param list<int> $days */
	public function setWarnSentList(array $days): void
	{
		$this->setWarnSent((string)json_encode(array_values($days)));
	}
}
