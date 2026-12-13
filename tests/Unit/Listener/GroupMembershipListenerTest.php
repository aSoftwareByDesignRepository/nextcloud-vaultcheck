<?php

declare(strict_types=1);

namespace OCA\VaultCheck\Tests\Unit\Listener;

use OCA\VaultCheck\Listener\GroupMembershipListener;
use OCA\VaultCheck\Service\CollectionService;
use OCP\Group\Events\UserAddedEvent;
use OCP\Group\Events\UserRemovedEvent;
use OCP\IGroup;
use OCP\IGroupManager;
use OCP\IUser;
use OCP\IUserManager;
use PHPUnit\Framework\TestCase;
use Psr\Log\NullLogger;

/**
 * SEC-A03: NC group events are hints, never truth. The listener
 * cross-checks IGroupManager before applying join/leave — a forged
 * or replayed event payload must not mint or revoke access.
 */
final class GroupMembershipListenerTest extends TestCase
{
	private function user(string $uid): IUser
	{
		$u = $this->createMock(IUser::class);
		$u->method('getUID')->willReturn($uid);
		return $u;
	}

	private function group(string $gid): IGroup
	{
		$g = $this->createMock(IGroup::class);
		$g->method('getGID')->willReturn($gid);
		return $g;
	}

	public function testForgedJoinEventIsIgnoredWhenMembershipCheckFails(): void
	{
		$collections = $this->createMock(CollectionService::class);
		$collections->expects($this->never())->method('applyGroupJoin');
		$collections->expects($this->never())->method('applyGroupLeave');

		$user = $this->user('mallory');
		$groupManager = $this->createMock(IGroupManager::class);
		$groupManager->method('getUserGroupIds')->willReturn([]); // not a member
		$userManager = $this->createMock(IUserManager::class);
		$userManager->method('get')->willReturn($user);

		$listener = new GroupMembershipListener($collections, $groupManager, $userManager, new NullLogger());
		$listener->handle(new UserAddedEvent($this->group('admins'), $user));
	}

	public function testGenuineJoinEventAppliesAfterCrossCheck(): void
	{
		$collections = $this->createMock(CollectionService::class);
		$collections->expects($this->once())->method('applyGroupJoin')
			->with('alice', 'admins');

		$user = $this->user('alice');
		$groupManager = $this->createMock(IGroupManager::class);
		$groupManager->method('getUserGroupIds')->willReturn(['admins']);
		$userManager = $this->createMock(IUserManager::class);
		$userManager->method('get')->willReturn($user);

		$listener = new GroupMembershipListener($collections, $groupManager, $userManager, new NullLogger());
		$listener->handle(new UserAddedEvent($this->group('admins'), $user));
	}

	public function testForgedLeaveEventIsIgnoredWhileUserStillMember(): void
	{
		$collections = $this->createMock(CollectionService::class);
		$collections->expects($this->never())->method('applyGroupLeave');

		$user = $this->user('alice');
		$groupManager = $this->createMock(IGroupManager::class);
		$groupManager->method('getUserGroupIds')->willReturn(['admins']); // still a member
		$userManager = $this->createMock(IUserManager::class);
		$userManager->method('get')->willReturn($user);

		$listener = new GroupMembershipListener($collections, $groupManager, $userManager, new NullLogger());
		$listener->handle(new UserRemovedEvent($this->group('admins'), $user));
	}
}
