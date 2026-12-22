<?php

declare(strict_types=1);

namespace OCA\VaultCheck\Tests\Unit\Controller;

use OCA\VaultCheck\Controller\DirectoryController;
use OCP\IConfig;
use OCP\IGroup;
use OCP\IGroupManager;
use OCP\IRequest;
use OCP\IUser;
use OCP\IUserManager;
use OCP\IUserSession;
use PHPUnit\Framework\TestCase;

/**
 * MOMOS 2026-12-15 finding 2: the picker directory must honor NC's
 * shareapi enumeration settings and must not allow term-less sweeping.
 */
final class DirectoryControllerTest extends TestCase
{
	private IUserManager $userManager;
	private IGroupManager $groupManager;
	private IUserSession $userSession;

	protected function setUp(): void
	{
		$this->userManager = $this->createMock(IUserManager::class);
		$this->groupManager = $this->createMock(IGroupManager::class);
		$this->userSession = $this->createMock(IUserSession::class);
	}

	/**
	 * @param array<string,bool> $sysBools
	 */
	private function controller(array $sysBools, string $term): DirectoryController
	{
		$request = $this->createMock(IRequest::class);
		$request->method('getParam')->willReturnCallback(
			static fn (string $key, mixed $default = null): mixed => ($key === 'search' || $key === 'q') ? $term : $default,
		);
		$config = $this->createMock(IConfig::class);
		$config->method('getSystemValueBool')->willReturnCallback(
			static fn (string $key, bool $default = false): bool => $sysBools[$key] ?? $default,
		);
		return new DirectoryController(
			'vaultcheck',
			$request,
			$this->userManager,
			$this->groupManager,
			$config,
			$this->userSession,
		);
	}

	public function testDirectorySearchRejectsShortTerm(): void
	{
		$this->userManager->expects($this->never())->method('search');
		$this->userManager->expects($this->never())->method('searchDisplayName');
		$res = $this->controller([], 'a')->users();
		$this->assertSame(['users' => []], $res->getData());
	}

	public function testDirectorySearchRespectsEnumerationOff(): void
	{
		$this->userManager->expects($this->never())->method('search');
		$this->userManager->expects($this->never())->method('searchDisplayName');
		$res = $this->controller(
			['shareapi_allow_share_dialog_user_enumeration' => false],
			'alice',
		)->users();
		$this->assertSame(['users' => []], $res->getData());

		// members endpoint collapses to a uniform 404 as well
		$res = $this->controller(
			['shareapi_allow_share_dialog_user_enumeration' => false],
			'staff',
		)->groupMembers('staff');
		$this->assertSame(404, $res->getStatus());
	}

	public function testGroupMembersDeniedToNonMemberWhenEnumerationRestricted(): void
	{
		$caller = $this->createMock(IUser::class);
		$this->userSession->method('getUser')->willReturn($caller);
		$group = $this->createMock(IGroup::class);
		$group->method('inGroup')->with($caller)->willReturn(false);
		$this->groupManager->method('get')->with('staff')->willReturn($group);

		$res = $this->controller(
			['shareapi_restrict_user_enumeration_to_group' => true],
			'x',
		)->groupMembers('staff');

		// uniform 404 — never distinguish "no such group" from "not yours"
		$this->assertSame(404, $res->getStatus());
		$this->assertSame('not_found', $res->getData()['error']);
	}

	/**
	 * MOMOS 2026-12-21: full-match-only restricts user search to exact
	 * matches, but the group roster endpoint would hand out every member
	 * anyway. It must honor that restriction too.
	 */
	public function testGroupMembersDeniedToNonMemberWhenFullMatchRestricted(): void
	{
		$caller = $this->createMock(IUser::class);
		$this->userSession->method('getUser')->willReturn($caller);
		$group = $this->createMock(IGroup::class);
		$group->method('inGroup')->with($caller)->willReturn(false);
		$this->groupManager->method('get')->with('staff')->willReturn($group);

		$res = $this->controller(
			['shareapi_restrict_user_enumeration_full_match' => true],
			'x',
		)->groupMembers('staff');

		$this->assertSame(404, $res->getStatus());
		$this->assertSame('not_found', $res->getData()['error']);
	}

	public function testGroupMembersAllowedForMember(): void
	{
		$caller = $this->createMock(IUser::class);
		$this->userSession->method('getUser')->willReturn($caller);
		$member = $this->createMock(IUser::class);
		$member->method('isEnabled')->willReturn(true);
		$member->method('getUID')->willReturn('bob');
		$member->method('getDisplayName')->willReturn('Bob');
		$group = $this->createMock(IGroup::class);
		$group->method('inGroup')->with($caller)->willReturn(true);
		$group->method('getUsers')->willReturn([$member]);
		$this->groupManager->method('get')->with('staff')->willReturn($group);

		$res = $this->controller(
			['shareapi_restrict_user_enumeration_to_group' => true],
			'x',
		)->groupMembers('staff');

		$this->assertSame(200, $res->getStatus());
		$this->assertSame('bob', $res->getData()['users'][0]['uid']);
	}
}
