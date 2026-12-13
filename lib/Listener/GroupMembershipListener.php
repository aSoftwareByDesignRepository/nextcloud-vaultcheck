<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Alexander Mäule <info@software-by-design.de>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\VaultCheck\Listener;

use OCA\VaultCheck\Service\CollectionService;
use OCP\EventDispatcher\Event;
use OCP\EventDispatcher\IEventListener;
use OCP\Group\Events\GroupDeletedEvent;
use OCP\Group\Events\UserAddedEvent;
use OCP\Group\Events\UserRemovedEvent;
use OCP\IGroupManager;
use OCP\IUserManager;
use Psr\Log\LoggerInterface;

/**
 * Group-membership sync (VC-09 / SEC-A03): NC group events are
 * hints, never truth. Before acting, the handler cross-checks the
 * user's current group memberships via IGroupManager — a forged or
 * replayed event payload cannot mint or revoke access. Group
 * mutations themselves are admin-gated by Nextcloud; the cross-check
 * is the containment control for programmatic removal cascades.
 *
 * @template-implements IEventListener<UserAddedEvent|UserRemovedEvent|GroupDeletedEvent>
 */
class GroupMembershipListener implements IEventListener
{
	public function __construct(
		private readonly CollectionService $collections,
		private readonly IGroupManager $groupManager,
		private readonly IUserManager $userManager,
		private readonly LoggerInterface $logger,
	) {
	}

	public function handle(Event $event): void
	{
		try {
			if ($event instanceof UserAddedEvent) {
				$uid = $event->getUser()->getUID();
				$gid = $event->getGroup()->getGID();
				if ($this->isMember($uid, $gid)) {
					$this->collections->applyGroupJoin($uid, $gid);
				}
			} elseif ($event instanceof UserRemovedEvent) {
				$uid = $event->getUser()->getUID();
				$gid = $event->getGroup()->getGID();
				if (!$this->isMember($uid, $gid)) {
					$this->collections->applyGroupLeave($uid, $gid);
				}
			} elseif ($event instanceof GroupDeletedEvent) {
				$gid = $event->getGroup()->getGID();
				if (!$this->groupManager->groupExists($gid)) {
					$this->collections->applyGroupDeleted($gid);
				}
			}
		} catch (\Throwable $e) {
			$this->logger->error('VaultCheck: group membership sync failed', [
				'exception' => $e->getMessage(),
			]);
		}
	}

	private function isMember(string $uid, string $gid): bool
	{
		$user = $this->userManager->get($uid);
		if ($user === null) {
			return false;
		}
		foreach ($this->groupManager->getUserGroupIds($user) as $memberGid) {
			if ($memberGid === $gid) {
				return true;
			}
		}
		return false;
	}
}
