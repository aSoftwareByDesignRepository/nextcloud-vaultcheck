<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Alexander Mäule <info@software-by-design.de>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Drops every table the vaultcheck app creates, its migration rows, and
 * app config — on explicit app removal only. Nextcloud runs this step on
 * disable too ({@see \OC\App\AppManager::disableApp}); that path preserves
 * all data. Removal is detected from the call stack (Installer::removeApp /
 * App Remove command / AppSettingsController::uninstallApp), mirroring the
 * whistlecheck pattern.
 */
namespace OCA\VaultCheck\Repair;

use OCP\IConfig;
use OCP\IDBConnection;
use OCP\Migration\IOutput;
use OCP\Migration\IRepairStep;

final class UninstallDropTables implements IRepairStep
{
	public const APP_ID = 'vaultcheck';

	/** Every table this app has ever created across all migrations. */
	public const TABLES = [
		'vc_item_rev',
		'vc_coll_member',
		'vc_coll_group',
		'vc_collection',
		'vc_audit',
		'vc_item',
		'vc_unlock',
		'vc_vault',
	];

	public function __construct(
		private readonly IDBConnection $connection,
		private readonly IConfig $config,
	) {
	}

	public function getName(): string
	{
		return 'Drop vaultcheck tables and install metadata on uninstall';
	}

	public function run(IOutput $output): void
	{
		if (self::isRemovalContext()) {
			$this->dropAllTablesAndMetadata($output);
			return;
		}
		$output->info(
			'vaultcheck: preserving data on disable. '
			. 'Tables, migration history, and settings are kept until the app is fully removed.'
		);
	}

	private function dropAllTablesAndMetadata(IOutput $output): void
	{
		$provider = $this->connection->getDatabaseProvider();
		$fkChecksDisabled = false;
		if ($provider === IDBConnection::PLATFORM_MYSQL) {
			$this->connection->executeStatement('SET FOREIGN_KEY_CHECKS=0');
			$fkChecksDisabled = true;
		}

		$dropped = 0;
		foreach (self::TABLES as $table) {
			if ($this->dropLogicalTableIfExists($table)) {
				$dropped++;
			}
		}

		if ($fkChecksDisabled) {
			$this->connection->executeStatement('SET FOREIGN_KEY_CHECKS=1');
		}

		$qb = $this->connection->getQueryBuilder();
		$qb->delete('migrations')
			->where($qb->expr()->eq('app', $qb->createNamedParameter(self::APP_ID)));
		$migrationsRemoved = $qb->executeStatement();

		$this->config->deleteAppValues(self::APP_ID);

		$output->info(sprintf(
			'vaultcheck: dropped %d of %d table(s); removed %d migration row(s) and app config.',
			$dropped,
			count(self::TABLES),
			$migrationsRemoved,
		));
	}

	private function dropLogicalTableIfExists(string $logicalTable): bool
	{
		if (!$this->connection->tableExists($logicalTable)) {
			return false;
		}
		$prefix = (string)$this->config->getSystemValue('dbtableprefix', 'oc_');
		$physical = $prefix . $logicalTable;
		$provider = $this->connection->getDatabaseProvider();

		if ($provider === IDBConnection::PLATFORM_MYSQL) {
			$this->connection->executeStatement(sprintf('DROP TABLE IF EXISTS `%s`', $physical));
		} elseif ($provider === IDBConnection::PLATFORM_POSTGRES) {
			$this->connection->executeStatement(sprintf('DROP TABLE IF EXISTS "%s" CASCADE', $physical));
		} elseif ($provider === IDBConnection::PLATFORM_ORACLE) {
			$this->connection->executeStatement(sprintf('DROP TABLE %s CASCADE CONSTRAINTS', $physical));
		} elseif ($provider === IDBConnection::PLATFORM_SQLITE) {
			$this->connection->executeStatement(sprintf('DROP TABLE IF EXISTS "%s"', $physical));
		}
		return true;
	}

	/** @param list<array{class?:string,function?:string}>|null $backtrace */
	private static function isRemovalContext(?array $backtrace = null): bool
	{
		$frames = $backtrace ?? debug_backtrace(DEBUG_BACKTRACE_IGNORE_ARGS, 24);
		foreach ($frames as $frame) {
			$class = $frame['class'] ?? '';
			$function = $frame['function'] ?? '';
			if ($class === 'OC\\Installer' && $function === 'removeApp') {
				return true;
			}
			if ($class === 'OC\\Core\\Command\\App\\Remove' && $function === 'execute') {
				return true;
			}
			if ($class === 'OCA\\Settings\\Controller\\AppSettingsController' && $function === 'uninstallApp') {
				return true;
			}
		}
		return false;
	}
}
