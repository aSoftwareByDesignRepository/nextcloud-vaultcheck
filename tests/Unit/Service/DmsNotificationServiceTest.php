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
}
