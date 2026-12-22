<?php

declare(strict_types=1);

namespace OCA\VaultCheck\Tests\Unit\Service;

use OCA\VaultCheck\Service\DmsNotificationService;
use OCP\IConfig;
use OCP\IUserManager;
use OCP\L10N\IFactory as L10NFactory;
use OCP\Mail\IMailer;
use OCP\Notification\IManager as INotificationManager;
use OCP\Notification\INotification;
use PHPUnit\Framework\TestCase;
use Psr\Log\NullLogger;

/**
 * MOMOS 2026-12-15 finding 1: owner-triggered trustee mails dedupe to one
 * per (kind, owner, trustee) per CHURN_WINDOW — add/remove/config churn
 * must not be a mail + notification relay.
 */
final class DmsNotificationServiceTest extends TestCase
{
	private INotificationManager $notifications;
	private DmsNotificationService $svc;
	/** @var array<string,string> */
	private array $appValues = [];

	protected function setUp(): void
	{
		$this->notifications = $this->createMock(INotificationManager::class);
		$notification = $this->createMock(INotification::class);
		$notification->method('setApp')->willReturnSelf();
		$notification->method('setUser')->willReturnSelf();
		$notification->method('setDateTime')->willReturnSelf();
		$notification->method('setObject')->willReturnSelf();
		$notification->method('setSubject')->willReturnSelf();
		$this->notifications->method('createNotification')->willReturn($notification);

		$config = $this->createMock(IConfig::class);
		$config->method('getAppValue')->willReturnCallback(
			fn (string $app, string $key, string $default = ''): string => $this->appValues[$app . '/' . $key] ?? $default,
		);
		$config->method('setAppValue')->willReturnCallback(function (string $app, string $key, string $value): void {
			$this->appValues[$app . '/' . $key] = $value;
		});
		$config->method('deleteAppValue')->willReturnCallback(function (string $app, string $key): void {
			unset($this->appValues[$app . '/' . $key]);
		});
		$config->method('getAppKeys')->willReturnCallback(function (string $app): array {
			$keys = [];
			foreach (array_keys($this->appValues) as $flat) {
				if (str_starts_with($flat, $app . '/')) {
					$keys[] = substr($flat, strlen($app) + 1);
				}
			}
			return $keys;
		});

		// No user/email → sendMail early-returns; the notification leg is
		// the observable send in these tests.
		$users = $this->createMock(IUserManager::class);
		$users->method('get')->willReturn(null);

		$this->svc = new DmsNotificationService(
			$this->notifications,
			$this->createMock(IMailer::class),
			$this->createMock(L10NFactory::class),
			$config,
			$users,
			new NullLogger(),
		);
	}

	public function testTrusteeAddRemoveMailThrottledPerPair(): void
	{
		$this->notifications->expects($this->exactly(4))->method('notify');
		$this->svc->trusteeAdded('victim', 'owner');
		$this->svc->trusteeAdded('victim', 'owner');   // deduped
		$this->svc->trusteeAdded('other', 'owner');    // different trustee → fires
		$this->svc->trusteeAdded('victim', 'owner2');  // different owner → fires
		$this->svc->trusteeRemoved('victim', 'owner'); // different kind → first send fires
		$this->svc->trusteeRemoved('victim', 'owner'); // deduped
	}

	public function testConfigShortenMailsEachTrusteeOncePerWindow(): void
	{
		$this->notifications->expects($this->once())->method('notify');
		$this->svc->trusteeConfigChanged('victim', 'owner');
		$this->svc->trusteeConfigChanged('victim', 'owner');
		$this->svc->trusteeConfigChanged('victim', 'owner');
	}

	public function testRekeyMailsOncePerWindow(): void
	{
		$this->notifications->expects($this->once())->method('notify');
		$this->svc->rekeyRequired('owner');
		$this->svc->rekeyRequired('owner');
	}

	/**
	 * MOMOS 2026-12-21: per-pair dedupe alone is keyed on the victim the
	 * attacker chooses, so rotating trustees mails unbounded victims. The
	 * owner daily budget is the attacker-uncontrolled companion bound.
	 */
	public function testOwnerDailyCapBoundsVictimRotation(): void
	{
		$this->notifications->expects($this->exactly(DmsNotificationService::OWNER_DAILY_MAIL_CAP))
			->method('notify');
		for ($i = 0; $i < DmsNotificationService::OWNER_DAILY_MAIL_CAP + 5; $i++) {
			$this->svc->trusteeAdded('victim' . $i, 'owner');
		}
	}

	public function testPurgeChurnStateDropsOnlyExpiredKeys(): void
	{
		$old = (string)(time() - DmsNotificationService::CHURN_KEY_RETENTION_SECONDS - 60);
		$this->appValues['vaultcheck/vc_ntfy_ta_deadbeef'] = $old;
		$this->appValues['vaultcheck/vc_ntfy_tr_deadbeef'] = $old;
		$this->appValues['vaultcheck/vc_ntfy_cap_' . sha1('owner') . '_20200101'] = '5';
		$this->appValues['vaultcheck/vc_ntfy_ta_live'] = (string)time();
		$this->appValues['vaultcheck/unrelated_setting'] = 'keep';

		$this->assertSame(3, $this->svc->purgeChurnState());
		$this->assertArrayNotHasKey('vaultcheck/vc_ntfy_ta_deadbeef', $this->appValues);
		$this->assertArrayNotHasKey('vaultcheck/vc_ntfy_cap_' . sha1('owner') . '_20200101', $this->appValues);
		$this->assertArrayHasKey('vaultcheck/vc_ntfy_ta_live', $this->appValues);
		$this->assertArrayHasKey('vaultcheck/unrelated_setting', $this->appValues);
	}
}
