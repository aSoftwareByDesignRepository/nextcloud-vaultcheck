<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Alexander Mäule <info@software-by-design.de>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\VaultCheck\AppInfo;

use OCA\VaultCheck\BackgroundJob\RetentionPurgeJob;
use OCA\VaultCheck\Controller\CollectionController;
use OCA\VaultCheck\Controller\DirectoryController;
use OCA\VaultCheck\Controller\ItemController;
use OCA\VaultCheck\Controller\PageController;
use OCA\VaultCheck\Controller\VaultController;
use OCA\VaultCheck\Db\AuditMapper;
use OCA\VaultCheck\Db\CollectionMapper;
use OCA\VaultCheck\Db\CollGroupMapper;
use OCA\VaultCheck\Db\CollMemberMapper;
use OCA\VaultCheck\Db\ItemRevMapper;
use OCA\VaultCheck\Db\ItemMapper;
use OCA\VaultCheck\Db\UnlockMapper;
use OCA\VaultCheck\Db\VaultMapper;
use OCA\VaultCheck\Listener\GroupMembershipListener;
use OCA\VaultCheck\Listener\UserDeletedListener;
use OCA\VaultCheck\Repair\EnsureVaultCheckDefaults;
use OCA\VaultCheck\Repair\EnsureVaultCheckSchema;
use OCA\VaultCheck\Repair\UninstallDropTables;
use OCA\VaultCheck\Service\AuditService;
use OCA\VaultCheck\Service\CollectionService;
use OCA\VaultCheck\Service\CursorService;
use OCA\VaultCheck\Service\ItemService;
use OCA\VaultCheck\Service\VaultKeyService;
use OCP\AppFramework\App;
use OCP\AppFramework\Bootstrap\IBootContext;
use OCP\AppFramework\Bootstrap\IBootstrap;
use OCP\AppFramework\Bootstrap\IRegistrationContext;
use OCP\AppFramework\Utility\ITimeFactory;
use OCP\IConfig;
use OCP\IDBConnection;
use OCP\IRequest;
use OCP\ISession;
use OCP\IURLGenerator;
use OCP\IUserSession;
use OCP\Group\Events\GroupDeletedEvent;
use OCP\Group\Events\UserAddedEvent;
use OCP\Group\Events\UserRemovedEvent;
use OCP\IGroupManager;
use OCP\IUserManager;
use OCP\User\Events\UserDeletedEvent;
use Psr\Log\LoggerInterface;

class Application extends App implements IBootstrap
{
	public const APP_ID = 'vaultcheck';

	public function __construct()
	{
		parent::__construct(self::APP_ID);
	}

	public function register(IRegistrationContext $context): void
	{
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
			);
		});
		$context->registerService(UninstallDropTables::class, function ($c): UninstallDropTables {
			return new UninstallDropTables(
				$c->get(IDBConnection::class),
				$c->get(IConfig::class),
			);
		});

		// Core services (explicit factories so ISession/IConfig wiring is
		// deterministic in every container path).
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
				$c->get(LoggerInterface::class),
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
				$c->get(LoggerInterface::class),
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
		$context->registerService(DirectoryController::class, function ($c): DirectoryController {
			return new DirectoryController(
				self::APP_ID,
				$c->get(IRequest::class),
				$c->get(IUserManager::class),
				$c->get(IGroupManager::class),
			);
		});
		$context->registerService(PageController::class, function ($c): PageController {
			return new PageController(
				self::APP_ID,
				$c->get(IRequest::class),
				$c->get(IUserSession::class),
				$c->get(IURLGenerator::class),
			);
		});

		$context->registerEventListener(UserDeletedEvent::class, UserDeletedListener::class);
		$context->registerEventListener(UserAddedEvent::class, GroupMembershipListener::class);
		$context->registerEventListener(UserRemovedEvent::class, GroupMembershipListener::class);
		$context->registerEventListener(GroupDeletedEvent::class, GroupMembershipListener::class);
	}

	public function boot(IBootContext $context): void
	{
		// Slice 1: no navigation registration here — info.xml carries no
		// static navigation and the web UI slice owns the menu entry.
	}
}
