<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Alexander Mäule <info@software-by-design.de>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\VaultCheck\Tests\Unit\License;

use OCA\VaultCheck\Config\VendorPublicKey;
use OCA\VaultCheck\License\Vck2Codec;
use PHPUnit\Framework\TestCase;

final class Vck2CodecTest extends TestCase
{
	private string $secretKey;

	protected function setUp(): void
	{
		parent::setUp();
		// Shared Check-family test seed → VendorPublicKey::TEST_PUBLIC_KEY_B64
		$seed = hash('sha256', 'projectcheck-pc2-test-signing-v1', true);
		$kp = sodium_crypto_sign_seed_keypair($seed);
		$this->secretKey = sodium_crypto_sign_secretkey($kp);
		$pub = sodium_crypto_sign_publickey($kp);
		putenv('VCK_VENDOR_PUBLIC_KEY_B64=' . VendorPublicKey::base64urlEncode($pub));
		putenv('VCK_ALLOW_VENDOR_KEY_OVERRIDE=1');
		if (!defined('PHPUNIT_RUNNING')) {
			define('PHPUNIT_RUNNING', true);
		}
	}

	protected function tearDown(): void
	{
		putenv('VCK_VENDOR_PUBLIC_KEY_B64');
		putenv('VCK_ALLOW_VENDOR_KEY_OVERRIDE');
		parent::tearDown();
	}

	public function testValidKeyRoundTrip(): void
	{
		$wire = $this->mint(40, 6, '2099-12-31');
		self::assertSame('', Vck2Codec::classifyError($wire));
		$parsed = Vck2Codec::parseAndVerify($wire);
		self::assertNotNull($parsed);
		self::assertSame('vaultcheck', $parsed['payload']['product']);
		self::assertSame(40, $parsed['payload']['mobileSeats']);
		self::assertSame(6, $parsed['payload']['agentTokens']);
	}

	public function testAgentTokenOnlyLicenseIsValid(): void
	{
		$wire = $this->mint(0, 5, '2099-12-31');
		self::assertSame('', Vck2Codec::classifyError($wire));
	}

	public function testEmptyCountersRejected(): void
	{
		$payload = [
			'v' => 2, 'product' => 'vaultcheck', 'customerId' => 'acme-corp',
			'issuedAt' => '2026-01-01', 'validUntil' => '2099-01-01',
			'mobileSeats' => 0, 'agentTokens' => 0,
		];
		self::assertFalse(Vck2Codec::validatePayloadFields($payload));
	}

	public function testTamperedPayloadFailsSignature(): void
	{
		$wire = $this->mint(10, 2, '2099-01-01');
		$parts = explode('.', $wire);
		$payload = json_decode(VendorPublicKey::base64urlDecode($parts[1]), true);
		$payload['mobileSeats'] = 9999;
		$parts[1] = VendorPublicKey::base64urlEncode(Vck2Codec::canonicalJson($payload));
		$tampered = implode('.', $parts);
		self::assertSame(Vck2Codec::ERROR_INVALID_SIGNATURE, Vck2Codec::classifyError($tampered));
	}

	public function testWrongProductRejected(): void
	{
		$payload = [
			'v' => 2, 'product' => 'dutycheck', 'customerId' => 'acme-corp',
			'issuedAt' => '2026-01-01', 'validUntil' => '2099-01-01',
			'mobileSeats' => 5, 'agentTokens' => 0,
		];
		$bytes = Vck2Codec::canonicalJson($payload);
		$sig = sodium_crypto_sign_detached($bytes, $this->secretKey);
		$wire = 'VCK2.' . VendorPublicKey::base64urlEncode($bytes) . '.' . VendorPublicKey::base64urlEncode($sig);
		self::assertSame(Vck2Codec::ERROR_INVALID_PAYLOAD, Vck2Codec::classifyError($wire));
	}

	public function testForeignPrefixRejected(): void
	{
		$wire = $this->mint(10, 2, '2099-01-01');
		$dty = 'DTY2' . substr($wire, 4);
		self::assertSame(Vck2Codec::ERROR_INVALID_FORMAT, Vck2Codec::classifyError($dty));
	}

	public function testIsValidOnInclusive(): void
	{
		self::assertTrue(Vck2Codec::isValidOn('2026-07-26', '2026-07-26'));
		self::assertFalse(Vck2Codec::isValidOn('2026-07-25', '2026-07-26'));
	}

	private function mint(int $seats, int $agents, string $until): string
	{
		$payload = [
			'v' => 2,
			'product' => 'vaultcheck',
			'customerId' => 'acme-corp',
			'issuedAt' => '2026-01-01',
			'validUntil' => $until,
			'mobileSeats' => $seats,
			'agentTokens' => $agents,
		];
		$bytes = Vck2Codec::canonicalJson($payload);
		$sig = sodium_crypto_sign_detached($bytes, $this->secretKey);
		return 'VCK2.' . VendorPublicKey::base64urlEncode($bytes) . '.' . VendorPublicKey::base64urlEncode($sig);
	}
}
