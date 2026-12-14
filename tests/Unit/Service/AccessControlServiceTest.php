<?php

declare(strict_types=1);

namespace OCA\VaultCheck\Tests\Unit\Service;

use OCA\VaultCheck\Exception\VaultException;
use OCA\VaultCheck\Service\AccessControlService;
use OCP\IConfig;
use OCP\IGroup;
use OCP\IGroupManager;
use OCP\IUser;
use OCP\IUserManager;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;

final class AccessControlServiceTest extends TestCase
{
	private IConfig&MockObject $config;
	private IGroupManager&MockObject $groupManager;
	private IUserManager&MockObject $userManager;
	private AccessControlService $svc;

	/** @var array<string,string> appconfig key => value */
	private array $store = [];
	/** @var list<string> */
	private array $memberGids = [];
	private bool $systemAdmin = false;

	protected function setUp(): void
	{
		$this->store = [];
		$this->memberGids = [];
		$this->systemAdmin = false;

		$this->config = $this->createMock(IConfig::class);
		$this->config->method('getAppValue')->willReturnCallback(
			fn (string $app, string $key, string $default = ''): string =>
				$this->store[$key] ?? $default,
		);
		$this->config->method('setAppValue')->willReturnCallback(
			function (string $app, string $key, string $value): void {
				$this->store[$key] = $value;
			},
		);

		$this->groupManager = $this->createMock(IGroupManager::class);
		$this->groupManager->method('isAdmin')->willReturnCallback(
			fn (string $uid): bool => $this->systemAdmin,
		);
		$this->groupManager->method('isInGroup')->willReturnCallback(
			fn (string $uid, string $gid): bool => in_array($gid, $this->memberGids, true),
		);
		$this->groupManager->method('get')->willReturnCallback(
			function (string $gid): ?IGroup {
				if (!str_starts_with($gid, 'known-')) {
					return null;
				}
				$g = $this->createMock(IGroup::class);
				$g->method('getGID')->willReturn($gid);
				$g->method('getDisplayName')->willReturn($gid . ' team');
				return $g;
			},
		);

		$this->userManager = $this->createMock(IUserManager::class);
		$this->userManager->method('get')->willReturnCallback(
			function (string $uid): ?IUser {
				if (!str_starts_with($uid, 'known-')) {
					return null;
				}
				$u = $this->createMock(IUser::class);
				$u->method('getUID')->willReturn($uid);
				$u->method('getDisplayName')->willReturn('User ' . $uid);
				return $u;
			},
		);

		$this->svc = new AccessControlService($this->config, $this->groupManager, $this->userManager);
	}

	public function testOpenModeAllowsEveryone(): void
	{
		$this->assertTrue($this->svc->canAccessApp('anybody'));
		$this->assertTrue($this->svc->canAccessApp('known-alice'));
	}

	public function testEmptyUidDenied(): void
	{
		$this->assertFalse($this->svc->canAccessApp(''));
		$this->assertFalse($this->svc->isAppAdmin(''));
	}

	public function testListedModeDeniesUnlistedUser(): void
	{
		$this->svc->setAccessMode('listed');
		$this->assertFalse($this->svc->canAccessApp('known-bob'));
	}

	public function testListedModeAllowsListedUser(): void
	{
		$this->svc->setAccessMode('listed');
		$this->svc->setAccessUsers(['known-alice']);
		$this->assertTrue($this->svc->canAccessApp('known-alice'));
		$this->assertFalse($this->svc->canAccessApp('known-bob'));
	}

	public function testListedModeAllowsGroupMember(): void
	{
		$this->svc->setAccessMode('listed');
		$this->svc->setAccessGroups(['known-staff']);
		$this->memberGids = ['known-staff'];
		$this->assertTrue($this->svc->canAccessApp('known-bob'));
		$this->memberGids = [];
		$this->assertFalse($this->svc->canAccessApp('known-bob'));
	}

	public function testAppAdminAlwaysAllowed(): void
	{
		$this->svc->setAccessMode('listed');
		$this->svc->setAppAdmins(['known-admin']);
		$this->assertTrue($this->svc->canAccessApp('known-admin'));
		$this->assertTrue($this->svc->isAppAdmin('known-admin'));
		$this->assertFalse($this->svc->isAppAdmin('known-bob'));
	}

	public function testSystemAdminAlwaysAllowed(): void
	{
		$this->svc->setAccessMode('listed');
		$this->systemAdmin = true;
		$this->assertTrue($this->svc->canAccessApp('known-nc-admin'));
		$this->assertTrue($this->svc->isAppAdmin('known-nc-admin'));
	}

	public function testAssertAccessThrows(): void
	{
		$this->svc->setAccessMode('listed');
		$this->expectException(VaultException::class);
		$this->expectExceptionMessage('Access denied');
		$this->svc->assertAccess('known-bob');
	}

	public function testAssertAppAdminThrows(): void
	{
		$this->expectException(VaultException::class);
		$this->svc->assertAppAdmin('known-bob');
	}

	public function testBadModeRejected(): void
	{
		$this->expectException(VaultException::class);
		$this->svc->setAccessMode('private');
	}

	public function testUnknownUserRejected(): void
	{
		try {
			$this->svc->setAccessUsers(['ghost-user']);
			$this->fail('must throw');
		} catch (VaultException $e) {
			$this->assertSame('unknown_user', $e->getErrorCode());
			$this->assertSame(422, $e->getStatus());
		}
	}

	public function testUnknownGroupRejected(): void
	{
		try {
			$this->svc->setAccessGroups(['ghost-group']);
			$this->fail('must throw');
		} catch (VaultException $e) {
			$this->assertSame('unknown_group', $e->getErrorCode());
		}
	}

	public function testStoredListsRoundTrip(): void
	{
		$this->svc->setAccessUsers(['known-alice', 'known-bob']);
		$this->svc->setAccessGroups(['known-staff']);
		$this->assertSame(['known-alice', 'known-bob'], $this->svc->getAccessUsers());
		$this->assertSame(['known-staff'], $this->svc->getAccessGroups());
	}

	public function testCorruptJsonYieldsEmptyList(): void
	{
		$this->store['access_users_json'] = '{not-json';
		$this->assertSame([], $this->svc->getAccessUsers());
	}

	public function testUsersWithNamesHydratesDisplayNames(): void
	{
		$rows = $this->svc->usersWithNames(['known-alice', 'ghost']);
		$this->assertSame('User known-alice', $rows[0]['displayname']);
		$this->assertSame('ghost', $rows[1]['displayname']); // deleted user falls back to uid
	}
}
