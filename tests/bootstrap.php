<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Alexander Mäule <info@software-by-design.de>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Host unit runs: OCP stubs only (no Nextcloud DB), PSR-4 autoloader for
 * OCA\VaultCheck registered manually (this app ships no composer vendor
 * autoload of its own in slice 1).
 * Docker integration: load lib/base.php when under /var/www/html or
 * VAULTCHECK_INTEGRATION=1.
 */

if (!defined('PHPUNIT_RUN')) {
	define('PHPUNIT_RUN', 1);
}
if (!defined('PHPUNIT_RUNNING')) {
	define('PHPUNIT_RUNNING', true);
}

$inDockerTree = str_starts_with(__DIR__, '/var/www/html/');
$loadNc = $inDockerTree || getenv('VAULTCHECK_INTEGRATION') === '1';

$base = null;
if ($loadNc) {
	$candidates = [];
	$nextcloudRoot = getenv('NEXTCLOUD_ROOT') ?: '';
	if ($nextcloudRoot !== '') {
		$candidates[] = rtrim($nextcloudRoot, '/\\') . '/lib/base.php';
	}
	$candidates[] = __DIR__ . '/../../../lib/base.php';
	$candidates[] = '/var/www/html/lib/base.php';
	foreach ($candidates as $candidate) {
		if (is_file($candidate)) {
			$base = $candidate;
			break;
		}
	}
}

if ($base !== null) {
	require_once $base;
	$integrationBootstrap = dirname(__DIR__, 3) . '/scripts/phpunit-integration-bootstrap.php';
	if (is_file($integrationBootstrap)) {
		require_once $integrationBootstrap;
	}
}

// App autoloader (works with or without an enabled app / composer vendor).
spl_autoload_register(static function (string $class): void {
	$map = [
		'OCA\\VaultCheck\\Tests\\' => __DIR__ . '/',
		'OCA\\VaultCheck\\' => dirname(__DIR__) . '/lib/',
	];
	foreach ($map as $prefix => $baseDir) {
		if (str_starts_with($class, $prefix)) {
			$file = $baseDir . str_replace('\\', '/', substr($class, strlen($prefix))) . '.php';
			if (is_file($file)) {
				require_once $file;
			}
			return;
		}
	}
});

// Composer vendor when present; on the host fall back to the sibling
// whistlecheck vendor tree, which carries the OCP stubs + PHPUnit deps.
$vendorCandidates = [
	__DIR__ . '/../vendor/autoload.php',
	dirname(__DIR__, 2) . '/whistlecheck/vendor/autoload.php',
];
foreach ($vendorCandidates as $vendorAutoload) {
	if (is_file($vendorAutoload)) {
		require_once $vendorAutoload;
		break;
	}
}

// Docker: sibling-vendor composer loaders prepend over NC's own, so stale
// nextcloud/ocp stubs (e.g. whistlecheck's snapshot) bind OCP interfaces
// before the real ones. Core classes with new #[\Override] methods then
// fatal at class-compile (NC35: FilesMetadata::getStorageId, hit via
// createUser → DAV CardDAV listener → avatar → AppData → MetadataQuery).
// Preload the real interface so the stub never gets to bind it.
if ($base !== null && !interface_exists(\OCP\FilesMetadata\Model\IFilesMetadata::class, false)) {
	$real = dirname($base) . '/public/FilesMetadata/Model/IFilesMetadata.php';
	if (is_file($real)) {
		require_once $real;
	}
}

if (!class_exists(\Test\TestCase::class)) {
	eval('namespace Test; class TestCase extends \\PHPUnit\\Framework\\TestCase {}');
}

if ($base === null && !class_exists(\Symfony\Component\Console\Command\Command::class, false)) {
	eval('namespace Symfony\Component\Console\Command; class Command {}');
}

if ($base === null && !interface_exists(\OC\Hooks\Emitter::class, false)) {
	eval('namespace OC\\Hooks; interface Emitter {}');
}

$ocpStubs = dirname(__DIR__, 3) . '/scripts/phpunit-ocp-doctrine-stubs.php';
if ($base === null && is_file($ocpStubs)) {
	require_once $ocpStubs;
} elseif ($base === null) {
	if (!class_exists(\Doctrine\DBAL\ParameterType::class)) {
		eval('namespace Doctrine\\DBAL; final class ParameterType { public const NULL = 0; public const INTEGER = 1; public const STRING = 2; public const LARGE_OBJECT = 3; }');
	}
	if (!class_exists(\Doctrine\DBAL\ArrayParameterType::class)) {
		eval('namespace Doctrine\\DBAL; final class ArrayParameterType { public const INTEGER = 1; public const STRING = 2; public const ASCII = 3; public const BINARY = 4; }');
	}
	if (!class_exists(\Doctrine\DBAL\Connection::class)) {
		eval('namespace Doctrine\\DBAL; class Connection {}');
	}
	if (!class_exists(\Doctrine\DBAL\Types\Types::class)) {
		eval("namespace Doctrine\\DBAL\\Types; final class Types { public const BOOLEAN = 'boolean'; public const DATETIME_MUTABLE = 'datetime'; public const TIME_MUTABLE = 'time'; public const DATE_MUTABLE = 'date'; public const DATE_IMMUTABLE = 'date_immutable'; public const DATETIME_IMMUTABLE = 'datetime_immutable'; public const DATETIMETZ_MUTABLE = 'datetimetz'; public const DATETIMETZ_IMMUTABLE = 'datetimetz_immutable'; public const BIGINT = 'bigint'; public const BINARY = 'binary'; public const BLOB = 'blob'; public const DATEINTERVAL = 'dateinterval'; public const DECIMAL = 'decimal'; public const FLOAT = 'float'; public const GUID = 'guid'; public const JSON = 'json'; public const SIMPLE_ARRAY = 'simple_array'; public const SMALLFLOAT = 'smallfloat'; public const SMALLINT = 'smallint'; public const STRING = 'string'; public const TEXT = 'text'; }");
	}
	if (!class_exists(\Doctrine\DBAL\Query\Expression\ExpressionBuilder::class)) {
		eval('namespace Doctrine\\DBAL\\Query\\Expression; final class ExpressionBuilder { public const EQ = \'=\'; public const NEQ = \'<>\'; public const LT = \'<\'; public const LTE = \'<=\'; public const GT = \'>\'; public const GTE = \'>=\'; }');
	}
}
