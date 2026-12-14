<?php

declare(strict_types=1);

namespace OCA\VaultCheck\Tests\Unit\Service;

use PHPUnit\Framework\TestCase;

/**
 * L5-01 contract: every API error code the server can throw must map
 * to a client `errors.<code>` sentence in templates/main.php
 * ($vcErrorSentences), and unknown codes fall back to
 * errors.generic_fallback. A new code added without a sentence fails
 * this test — raw codes must never reach the user.
 */
final class ErrorCodeCatalogContractTest extends TestCase
{
	private const APP_DIR = __DIR__ . '/../../..';

	/** @return list<string> */
	private static function serverErrorCodes(): array
	{
		$codes = [];
		foreach (glob(self::APP_DIR . '/lib/{Service,Controller,Db,Listener,BackgroundJob}/*.php', GLOB_BRACE) as $file) {
			$src = (string)file_get_contents($file);
			if (preg_match_all("/new \\\\?VaultException\\(\\s*'([a-z_]+)'/", $src, $m)) {
				foreach ($m[1] as $c) {
					$codes[$c] = true;
				}
			}
		}
		return array_keys($codes);
	}

	/** @return array<string,string> */
	private function catalogCodes(): array
	{
		$src = (string)file_get_contents(self::APP_DIR . '/templates/main.php');
		preg_match('/\$vcErrorSentences\s*=\s*\[(.*?)\];/s', $src, $m);
		$this->assertNotEmpty($m, 'vcErrorSentences block not found in main.php');
		preg_match_all("/'([a-z_]+)'\\s*=>/", $m[1], $mm);
		return array_fill_keys($mm[1], true);
	}

	public function testEveryServerCodeHasClientSentence(): void
	{
		$server = self::serverErrorCodes();
		$catalog = $this->catalogCodes();
		$this->assertNotEmpty($server, 'no VaultException codes found — grep pattern broke?');
		$missing = array_diff($server, array_keys($catalog));
		$this->assertSame([], array_values($missing),
			'Server error codes missing a client errors.<code> sentence: ' . implode(', ', $missing));
	}

	public function testGenericFallbackExists(): void
	{
		$catalog = $this->catalogCodes();
		$this->assertArrayHasKey('generic_fallback', $catalog);
	}

	public function testClientFallbackUsesGenericForUnknownCodes(): void
	{
		$src = (string)file_get_contents(self::APP_DIR . '/js/vaultcheck-main.js');
		$this->assertStringContainsString("S('errors.generic_fallback')", $src);
		$this->assertStringContainsString("S('errors.' + key)", $src);
	}

	public function testClaimIslandLiteralsAllWhitelisted(): void
	{
		// The public claim island is locale-resolved server-side (L5-05):
		// every S('literal') the JS can show must be in claim.php's
		// msgid whitelist or it renders as a raw untranslated string.
		$tpl = (string)file_get_contents(self::APP_DIR . '/templates/claim.php');
		preg_match_all("/'((?:[^'\\\\]|\\\\.)*)'/", $tpl, $m);
		$whitelist = array_fill_keys($m[1], true);

		$js = (string)file_get_contents(self::APP_DIR . '/js/vaultcheck-claim-page.js');
		preg_match_all("/S\('((?:[^'\\\\]|\\\\.)*)'\)/", $js, $m);
		$missing = array_diff(array_unique($m[1]), array_keys($whitelist));
		$this->assertSame([], array_values($missing),
			'Claim JS literals missing from claim.php whitelist: ' . implode(' | ', $missing));
	}
}
