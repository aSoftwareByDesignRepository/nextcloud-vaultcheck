<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Alexander Mäule <info@software-by-design.de>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\VaultCheck\AppInfo;

use OCP\App\IAppManager;
use OCA\VaultCheck\Service\UpgradeBackupService;
use OCA\VaultCheck\Repair\BackupBeforeUpdate;
use OCA\VaultCheck\BackgroundJob\DmsTransitionJob;
use OCA\VaultCheck\BackgroundJob\RetentionPurgeJob;
use OCA\VaultCheck\Controller\AccessSettingsController;
use OCA\VaultCheck\Controller\ClaimController;
use OCA\VaultCheck\Controller\ClaimPageController;
use OCA\VaultCheck\Controller\CollectionController;
use OCA\VaultCheck\Controller\CompanionController;
use OCA\VaultCheck\Controller\DirectoryController;
use OCA\VaultCheck\Controller\DmsController;
use OCA\VaultCheck\Controller\ExportController;
use OCA\VaultCheck\Controller\ItemController;
use OCA\VaultCheck\Controller\LicenseController;
use OCA\VaultCheck\Controller\PageController;
use OCA\VaultCheck\Controller\SettingsController;
use OCA\VaultCheck\Controller\VaultController;
use OCA\VaultCheck\Controller\AgentController;
use OCA\VaultCheck\Db\AgentItemMapper;
use OCA\VaultCheck\Db\AgentMapper;
use OCA\VaultCheck\Db\AuditMapper;
use OCA\VaultCheck\Db\ClaimMapper;
use OCA\VaultCheck\Db\CompanionTokenMapper;
use OCA\VaultCheck\Db\CollectionMapper;
use OCA\VaultCheck\Db\CollGroupMapper;
use OCA\VaultCheck\Db\CollMemberMapper;
use OCA\VaultCheck\Db\DmsMapper;
use OCA\VaultCheck\Db\LicenseStateMapper;
use OCA\VaultCheck\Db\MobileSeatMapper;
use OCA\VaultCheck\Db\HandoverMapper;
use OCA\VaultCheck\Db\ItemRevMapper;
use OCA\VaultCheck\Db\ItemMapper;
use OCA\VaultCheck\Db\UnlockMapper;
use OCA\VaultCheck\Db\VaultMapper;
use OCA\VaultCheck\Listener\GroupMembershipListener;
use OCA\VaultCheck\Listener\UserDeletedListener;
use OCA\VaultCheck\Middleware\AppAccessMiddleware;
use OCA\VaultCheck\Middleware\CompanionLicenseMiddleware;
use OCA\VaultCheck\Notification\Notifier;
use OCA\VaultCheck\Repair\EnsureVaultCheckDefaults;
use OCA\VaultCheck\Repair\EnsureVaultCheckSchema;
use OCA\VaultCheck\Repair\UninstallDropTables;
use OCA\VaultCheck\Service\AccessControlService;
use OCA\VaultCheck\Service\AgentService;
use OCA\VaultCheck\Service\InstanceBrandService;
use OCA\VaultCheck\Service\AuditService;
use OCA\VaultCheck\Service\ClaimService;
use OCA\VaultCheck\Service\CollectionSeatGate;
use OCA\VaultCheck\Service\CollectionService;
use OCA\VaultCheck\Service\CompanionTokenService;
use OCA\VaultCheck\Service\CursorService;
use OCA\VaultCheck\Service\LicenseService;
use OCA\VaultCheck\Service\DmsNotificationService;
use OCA\VaultCheck\Service\DmsService;
use OCA\VaultCheck\Service\ExportService;
use OCA\VaultCheck\Service\ItemService;
use OCA\VaultCheck\Service\VaultKeyService;
use OCA\VaultCheck\Support\NavGate;
use OCP\AppFramework\App;
use OCP\AppFramework\Bootstrap\IBootContext;
use OCP\AppFramework\Bootstrap\IBootstrap;
use OCP\AppFramework\Bootstrap\IRegistrationContext;
use OCP\AppFramework\Utility\ITimeFactory;
use OCP\Files\IRootFolder;
use OCP\ICacheFactory;
use OCP\IConfig;
use OCP\IDBConnection;
use OCP\IRequest;
use OCP\ISession;
use OCP\IURLGenerator;
use OCP\IUserSession;
use OCP\L10N\IFactory;
use OCP\Security\Bruteforce\IThrottler;
use OCP\Group\Events\GroupDeletedEvent;
use OCP\Group\Events\UserAddedEvent;
use OCP\Group\Events\UserRemovedEvent;
use OCP\IGroupManager;
use OCP\IUserManager;
use OCP\Lock\ILockingProvider;
use OCP\User\Events\UserDeletedEvent;
use Psr\Log\LoggerInterface;
use OCA\VaultCheck\Repair\VerifyDeployedTree;

class Application extends App implements IBootstrap
{
	public const APP_ID = 'vaultcheck';

	public function __construct()
	{
		parent::__construct(self::APP_ID);
	}

	public function register(IRegistrationContext $context): void
	{
		$context->registerService(VerifyDeployedTree::class, function ($c): VerifyDeployedTree {
			return new VerifyDeployedTree();
		});
		// Repair steps — explicit registration, full constructor args
		// (never rely on autowiring here).
		$context->registerService(EnsureVaultCheckSchema::class, function ($c): EnsureVaultCheckSchema {
			return new EnsureVaultCheckSchema(
				$c->get(IDBConnection::class),
				$c->get(IConfig::class),
			);
		});
		$context->registerService(EnsureVaultCheckDefaults::class, function ($c): EnsureVaultCheckDefaults {
			return new EnsureVaultCheckDefaults(
				$c->get(IConfig::class),
				$c->get(\OCP\BackgroundJob\IJobList::class),
				$c->get(IDBConnection::class),
			);
		});
		$context->registerService(UninstallDropTables::class, function ($c): UninstallDropTables {
			return new UninstallDropTables(
				$c->get(\OCP\IDBConnection::class),
				$c->get(\OCP\IConfig::class),
				$c->get(IRootFolder::class),
			);
		});
		$context->registerService(UpgradeBackupService::class, function ($c): UpgradeBackupService {
			return new UpgradeBackupService(
				$c->get(\OCP\IDBConnection::class),
				$c->get(\OCP\IConfig::class),
				$c->get(IRootFolder::class),
				$c->get(IAppManager::class),
				$c->get(ILockingProvider::class),
				$c->get(\Psr\Log\LoggerInterface::class),
			);
		});

		$context->registerService(BackupBeforeUpdate::class, function ($c): BackupBeforeUpdate {
			return new BackupBeforeUpdate(
				$c->get(UpgradeBackupService::class),
			);
		});


		// Core services (explicit factories so ISession/IConfig wiring is
		// deterministic in every container path).
		$context->registerService(AccessControlService::class, function ($c): AccessControlService {
			return new AccessControlService(
				$c->get(IConfig::class),
				$c->get(IGroupManager::class),
				$c->get(IUserManager::class),
			);
		});
		$context->registerService(AuditService::class, function ($c): AuditService {
			return new AuditService(
				new AuditMapper($c->get(IDBConnection::class)),
				$c->get(IConfig::class),
			);
		});
		$context->registerService(CursorService::class, function ($c): CursorService {
			return new CursorService($c->get(IConfig::class));
		});
		$context->registerService(VaultKeyService::class, function ($c): VaultKeyService {
			$db = $c->get(IDBConnection::class);
			return new VaultKeyService(
				new VaultMapper($db),
				new UnlockMapper($db),
				$c->get(AuditService::class),
				$c->get(ISession::class),
				// VC-19: every successful unseal is a key-possession proof →
				// it feeds the DMS timer. Lazy closure — resolving
				// DmsService here would circularly build CollectionService.
				static fn (string $uid) => $c->get(DmsService::class)->touchAlive($uid),
			);
		});
		$context->registerService(CollectionService::class, function ($c): CollectionService {
			$db = $c->get(IDBConnection::class);
			return new CollectionService(
				new CollectionMapper($db),
				new CollMemberMapper($db),
				new CollGroupMapper($db),
				new ItemMapper($db),
				$c->get(AuditService::class),
				$c->get(VaultKeyService::class),
				$c->get(IUserManager::class),
				$c->get(IGroupManager::class),
				$c->get(IConfig::class),
				$c->get(LoggerInterface::class),
				// VC-19 rekey flag, lazy (DmsService → CollectionService).
				static fn (int $collectionId) => $c->get(DmsService::class)->flagRekeyRequired($collectionId),
			);
		});
		$context->registerService(CollectionSeatGate::class, function ($c): CollectionSeatGate {
			return new CollectionSeatGate(
				$c->get(LicenseService::class),
				$c->get(IConfig::class),
				$c->get(ITimeFactory::class),
			);
		});
		$context->registerService(ItemService::class, function ($c): ItemService {
			$db = $c->get(IDBConnection::class);
			return new ItemService(
				new ItemMapper($db),
				$c->get(AuditService::class),
				$c->get(CursorService::class),
				$c->get(VaultKeyService::class),
				$c->get(CollectionService::class),
				new ItemRevMapper($db),
				$c->get(CollectionSeatGate::class),
			);
		});
		$context->registerService(RetentionPurgeJob::class, function ($c): RetentionPurgeJob {
			$db = $c->get(IDBConnection::class);
			return new RetentionPurgeJob(
				$c->get(ITimeFactory::class),
				new AuditMapper($db),
				new ItemMapper($db),
				new UnlockMapper($db),
				new CollMemberMapper($db),
				new CollectionMapper($db),
				new CollGroupMapper($db),
				new ItemRevMapper($db),
				$c->get(CollectionService::class),
				new ClaimMapper($db),
				$c->get(AgentService::class),
				$c->get(DmsNotificationService::class),
				$c->get(LoggerInterface::class),
				new HandoverMapper($db),
			);
		});
		$context->registerService(ClaimService::class, function ($c): ClaimService {
			$db = $c->get(IDBConnection::class);
			return new ClaimService(
				new ClaimMapper($db),
				new ItemMapper($db),
				$c->get(CollectionService::class),
				$c->get(AuditService::class),
				$c->get(ICacheFactory::class)->createDistributed(self::APP_ID),
				$c->get(VaultKeyService::class),
			);
		});
		$context->registerService(AgentService::class, function ($c): AgentService {
			$db = $c->get(IDBConnection::class);
			return new AgentService(
				new AgentMapper($db),
				new AgentItemMapper($db),
				new ItemMapper($db),
				$c->get(CollectionService::class),
				$c->get(AuditService::class),
				$c->get(VaultKeyService::class),
				$c->get(ICacheFactory::class)->createDistributed(self::APP_ID),
				$c->get(LicenseService::class),
				$c->get(IUserManager::class),
			);
		});
		$context->registerService(ExportService::class, function ($c): ExportService {
			$db = $c->get(IDBConnection::class);
			return new ExportService(
				$c->get(VaultKeyService::class),
				new ItemMapper($db),
				new CollectionMapper($db),
				new CollMemberMapper($db),
				$c->get(CollectionService::class),
				$c->get(AuditService::class),
				$c->get(IRootFolder::class),
				$c->get(CollectionSeatGate::class),
				$c->get(IConfig::class),
			);
		});
		// VC-19 dead man's switch.
		$context->registerService(DmsNotificationService::class, function ($c): DmsNotificationService {
			return new DmsNotificationService(
				$c->get(\OCP\Notification\IManager::class),
				$c->get(\OCP\Mail\IMailer::class),
				$c->get(IFactory::class),
				$c->get(IConfig::class),
				$c->get(IUserManager::class),
				$c->get(LoggerInterface::class),
			);
		});
		$context->registerService(DmsService::class, function ($c): DmsService {
			$db = $c->get(IDBConnection::class);
			return new DmsService(
				new DmsMapper($db),
				new HandoverMapper($db),
				new ItemMapper($db),
				$c->get(VaultKeyService::class),
				$c->get(CollectionService::class),
				$c->get(AuditService::class),
				$c->get(IUserManager::class),
				$c->get(LoggerInterface::class),
				$c->get(DmsNotificationService::class),
				$c->get(ICacheFactory::class)->createDistributed(self::APP_ID),
			);
		});
		$context->registerService(DmsTransitionJob::class, function ($c): DmsTransitionJob {
			return new DmsTransitionJob(
				$c->get(ITimeFactory::class),
				$c->get(DmsService::class),
				$c->get(LoggerInterface::class),
			);
		});
		$context->registerService(UserDeletedListener::class, function ($c): UserDeletedListener {
			$db = $c->get(IDBConnection::class);
			return new UserDeletedListener(
				new VaultMapper($db),
				new ItemMapper($db),
				new AuditMapper($db),
				new UnlockMapper($db),
				new ItemRevMapper($db),
				$c->get(CollectionService::class),
				new ClaimMapper($db),
				$c->get(AgentService::class),
				$c->get(LoggerInterface::class),
				$c->get(DmsService::class),
				$c->get(LicenseService::class),
				$c->get(CompanionTokenService::class),
			);
		});
		$context->registerService(GroupMembershipListener::class, function ($c): GroupMembershipListener {
			return new GroupMembershipListener(
				$c->get(CollectionService::class),
				$c->get(IGroupManager::class),
				$c->get(IUserManager::class),
				$c->get(LoggerInterface::class),
			);
		});

		$context->registerService(VaultController::class, function ($c): VaultController {
			return new VaultController(
				self::APP_ID,
				$c->get(IRequest::class),
				$c->get(IUserSession::class),
				$c->get(VaultKeyService::class),
				$c->get(ISession::class),
			);
		});
		$context->registerService(ItemController::class, function ($c): ItemController {
			return new ItemController(
				self::APP_ID,
				$c->get(IRequest::class),
				$c->get(IUserSession::class),
				$c->get(ItemService::class),
				$c->get(ISession::class),
			);
		});
		$context->registerService(CollectionController::class, function ($c): CollectionController {
			return new CollectionController(
				self::APP_ID,
				$c->get(IRequest::class),
				$c->get(IUserSession::class),
				$c->get(CollectionService::class),
				$c->get(ISession::class),
			);
		});
		$context->registerService(AgentController::class, function ($c): AgentController {
			return new AgentController(
				self::APP_ID,
				$c->get(IRequest::class),
				$c->get(IUserSession::class),
				$c->get(AgentService::class),
				$c->get(ISession::class),
			);
		});
		$context->registerService(ClaimController::class, function ($c): ClaimController {
			return new ClaimController(
				self::APP_ID,
				$c->get(IRequest::class),
				$c->get(IUserSession::class),
				$c->get(ClaimService::class),
				$c->get(ISession::class),
			);
		});
		$context->registerService(ExportController::class, function ($c): ExportController {
			return new ExportController(
				self::APP_ID,
				$c->get(IRequest::class),
				$c->get(IUserSession::class),
				$c->get(ExportService::class),
			);
		});
		$context->registerService(DmsController::class, function ($c): DmsController {
			return new DmsController(
				self::APP_ID,
				$c->get(IRequest::class),
				$c->get(IUserSession::class),
				$c->get(VaultKeyService::class),
				$c->get(DmsService::class),
				$c->get(ISession::class),
			);
		});
		$context->registerService(DirectoryController::class, function ($c): DirectoryController {
			return new DirectoryController(
				self::APP_ID,
				$c->get(IRequest::class),
				$c->get(IUserManager::class),
				$c->get(IGroupManager::class),
				$c->get(IConfig::class),
				$c->get(IUserSession::class),
			);
		});
		$context->registerService(PageController::class, function ($c): PageController {
			return new PageController(
				self::APP_ID,
				$c->get(IRequest::class),
				$c->get(IUserSession::class),
				$c->get(IURLGenerator::class),
				$c->get(IConfig::class),
				$c->get(AccessControlService::class),
				$c->get(LicenseService::class),
			);
		});
		$context->registerService(ClaimPageController::class, function ($c): ClaimPageController {
			return new ClaimPageController(
				self::APP_ID,
				$c->get(IRequest::class),
				$c->get(IFactory::class),
			);
		});
		$context->registerService(SettingsController::class, function ($c): SettingsController {
			return new SettingsController(
				self::APP_ID,
				$c->get(IRequest::class),
				$c->get(IUserSession::class),
				$c->get(IConfig::class),
			);
		});
		$context->registerService(AccessSettingsController::class, function ($c): AccessSettingsController {
			return new AccessSettingsController(
				self::APP_ID,
				$c->get(IRequest::class),
				$c->get(IUserSession::class),
				$c->get(AccessControlService::class),
			);
		});

		$context->registerService(CompanionController::class, function ($c): CompanionController {
			return new CompanionController(
				self::APP_ID,
				$c->get(IRequest::class),
				$c->get(IUserSession::class),
				$c->get(ISession::class),
				$c->get(LicenseService::class),
				$c->get(VaultKeyService::class),
				new DmsMapper($c->get(IDBConnection::class)),
				$c->get(\OCP\App\IAppManager::class),
			);
		});
		$context->registerService(LicenseController::class, function ($c): LicenseController {
			return new LicenseController(
				self::APP_ID,
				$c->get(IRequest::class),
				$c->get(IUserSession::class),
				$c->get(LicenseService::class),
				$c->get(AccessControlService::class),
				$c->get(CollectionSeatGate::class),
				$c->get(CollectionService::class),
				$c->get(IURLGenerator::class),
			);
		});
		$context->registerService(InstanceBrandService::class, function ($c): InstanceBrandService {
			return new InstanceBrandService($c->get(\OCP\IConfig::class));
		});
		$context->registerService(AppAccessMiddleware::class, function ($c): AppAccessMiddleware {
			return new AppAccessMiddleware(
				$c->get(IUserSession::class),
				$c->get(AccessControlService::class),
				$c->get(IRequest::class),
				$c->get(IURLGenerator::class),
				$c->get(IFactory::class),
				$c->get(InstanceBrandService::class),
			);
		});
		$context->registerMiddleware(AppAccessMiddleware::class);

		$context->registerService(LicenseService::class, function ($c): LicenseService {
			$db = $c->get(IDBConnection::class);
			return new LicenseService(
				$db,
				new LicenseStateMapper($db),
				new MobileSeatMapper($db),
				new AgentMapper($db),
				$c->get(ITimeFactory::class),
				$c->get(IUserManager::class),
				$c->get(ILockingProvider::class),
				$c->get(IConfig::class),
				$c->get(AuditService::class),
			);
		});
		$context->registerService(CompanionTokenService::class, function ($c): CompanionTokenService {
			return new CompanionTokenService(
				new CompanionTokenMapper($c->get(IDBConnection::class)),
				$c->get(ITimeFactory::class),
			);
		});
		$context->registerService(CompanionLicenseMiddleware::class, function ($c): CompanionLicenseMiddleware {
			return new CompanionLicenseMiddleware(
				$c->get(IRequest::class),
				$c->get(ISession::class),
				$c->get(IUserSession::class),
				$c->get(\OCP\Authentication\Token\IProvider::class),
				$c->get(LicenseService::class),
				$c->get(CompanionTokenService::class),
				$c->get(LoggerInterface::class),
			);
		});
		$context->registerMiddleware(CompanionLicenseMiddleware::class);

		$context->registerNotifierService(Notifier::class);

		$context->registerEventListener(UserDeletedEvent::class, UserDeletedListener::class);
		$context->registerEventListener(UserAddedEvent::class, GroupMembershipListener::class);
		$context->registerEventListener(UserRemovedEvent::class, GroupMembershipListener::class);
		$context->registerEventListener(GroupDeletedEvent::class, GroupMembershipListener::class);
	}

	public function boot(IBootContext $context): void
	{
		$app = $context->getAppContainer();
		// Menu entry only for users with app access — VaultCheck is member-shaped
		// but has a configurable whole-app access door, so a static entry would
		// advertise a dead/403 door to excluded users.
		NavGate::register(
			$app,
			'vaultcheck.page.index',
			'app.svg',
			'VaultCheck',
			12,
			static fn(string $uid): bool => $app->get(AccessControlService::class)->canAccessApp($uid),
		);
	}
}
