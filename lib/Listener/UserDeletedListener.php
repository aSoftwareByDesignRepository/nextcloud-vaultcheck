<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Alexander Mäule <info@software-by-design.de>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\VaultCheck\Listener;

use OCA\VaultCheck\Db\AuditMapper;
use OCA\VaultCheck\Db\ItemMapper;
use OCA\VaultCheck\Db\ItemRevMapper;
use OCA\VaultCheck\Db\UnlockMapper;
use OCA\VaultCheck\Db\VaultMapper;
use OCA\VaultCheck\Service\CollectionService;
use OCP\EventDispatcher\Event;
use OCP\EventDispatcher\IEventListener;
use OCP\User\Events\UserDeletedEvent;
use Psr\Log\LoggerInterface;

/**
 * User-deletion erasure (GDPR Art. 17 path, VC-02): purge the deleted
 * uid's vault row, personal items, audit rows, and unlock challenges.
 *
 * @template-implements IEventListener<UserDeletedEvent>
 */
class UserDeletedListener implements IEventListener
{
	public function __construct(
		private readonly VaultMapper $vaults,
		private readonly ItemMapper $items,
		private readonly AuditMapper $audit,
		private readonly UnlockMapper $unlocks,
		private readonly ItemRevMapper $revisions,
		private readonly CollectionService $collections,
		private readonly LoggerInterface $logger,
	) {
	}

	public function handle(Event $event): void
	{
		if (!$event instanceof UserDeletedEvent) {
			return;
		}
		$uid = $event->getUser()->getUID();
		try {
			// Personal-zone revisions die with their items; collection
			// items the user authored survive under remaining members.
			foreach ($this->items->findAllVisible($uid, []) as $item) {
				$this->revisions->deleteForItem(null, $item->getItemId());
			}
			// Memberships: wraps removed, rotation flagged, memberless
			// collections tombstoned (VC-02 erasure / VC-09 evaluation).
			$this->collections->eraseUserMemberships($uid);
			$this->unlocks->deleteByUid($uid);
			$this->items->deleteByUid($uid);
			$this->audit->deleteByUid($uid);
			$this->vaults->deleteByUid($uid);
			$this->logger->info('VaultCheck: erased data for deleted user', ['uid' => $uid]);
		} catch (\Throwable $e) {
			$this->logger->error('VaultCheck: failed erasing deleted user data', [
				'uid' => $uid,
				'exception' => $e,
			]);
		}
	}
}
