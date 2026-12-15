<?php

declare(strict_types=1);

namespace OCA\VaultCheck\Tests\Unit\Service;

use PHPUnit\Framework\TestCase;

/**
 * MOMOS 2026-12-15 finding 3: 'key_rotated' sat in the AuditService
 * whitelist with zero call sites — the most destructive collection op
 * left no audit row. This gate mechanically asserts every whitelisted
 * action name has at least one `audit->record(...)` call site in lib/.
 */
final class AuditActionCoverageTest extends TestCase
{
	public function testEveryWhitelistedActionHasACallSite(): void
	{
		$root = dirname(__DIR__, 3);
		$auditSrc = file_get_contents($root . '/lib/Service/AuditService.php');
		$this->assertIsString($auditSrc);
		$this->assertMatchesRegularExpression(
			'/public const ACTIONS = \[(.*?)\];/s',
			$auditSrc,
			'AuditService::ACTIONS whitelist must exist',
		);
		preg_match('/public const ACTIONS = \[(.*?)\];/s', $auditSrc, $m);
		preg_match_all("/'([a-z_]+)'/", $m[1], $am);
		$actions = $am[1];
		$this->assertNotEmpty($actions);

		$lib = '';
		foreach (new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($root . '/lib')) as $f) {
			if ($f->isFile() && $f->getExtension() === 'php') {
				$lib .= file_get_contents($f->getPathname());
			}
		}
		foreach ($actions as $action) {
			// record($uid, 'action', ...) — the action string follows within
			// the call's argument span; a bounded window, not [^)]*, because
			// arguments themselves contain parens ($row->getId()).
			$this->assertMatchesRegularExpression(
				'/->record\(.{0,200}?\'' . preg_quote($action, '/') . '\'/s',
				$lib,
				"audit action '{$action}' is whitelisted but has no record() call site",
			);
		}
	}
}
