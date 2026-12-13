<?php

declare(strict_types=1);

namespace OCA\VaultCheck\Tests\Unit\Service;

use OCA\VaultCheck\Service\CursorService;
use OCP\IConfig;
use PHPUnit\Framework\TestCase;

final class CursorServiceTest extends TestCase
{
	private CursorService $svc;

	protected function setUp(): void
	{
		$config = $this->createMock(IConfig::class);
		$config->method('getSystemValueString')->willReturnCallback(
			static fn (string $key, string $default = ''): string => $key === 'secret' ? 'test-secret' : $default,
		);
		$this->svc = new CursorService($config);
	}

	public function testRoundTrip(): void
	{
		$ts = new \DateTime('2026-12-13 10:11:12', new \DateTimeZone('UTC'));
		$token = $this->svc->encode('alice', $ts, 42);
		$this->assertSame(1, substr_count($token, '.'));
		$decoded = $this->svc->decode($token, 'alice');
		$this->assertSame(['ts' => '2026-12-13 10:11:12', 'id' => 42], $decoded);
	}

	public function testForgedSignatureRejected(): void
	{
		$token = $this->svc->encode('alice', new \DateTime('now', new \DateTimeZone('UTC')), 1);
		[$payload, $sig] = explode('.', $token);
		// Tamper with the signature.
		$badSig = ($sig[0] === 'A' ? 'B' : 'A') . substr($sig, 1);
		$this->assertNull($this->svc->decode($payload . '.' . $badSig, 'alice'));
		// Tamper with the payload (points at another row, old signature).
		$otherPayload = CursorService::b64urlEncode(
			(string)json_encode(['ts' => '2026-01-01 00:00:00', 'id' => 999, 'uid' => 'alice']),
		);
		$this->assertNull($this->svc->decode($otherPayload . '.' . $sig, 'alice'));
	}

	public function testForeignCursorRejected(): void
	{
		$token = $this->svc->encode('alice', new \DateTime('now', new \DateTimeZone('UTC')), 5);
		$this->assertNull($this->svc->decode($token, 'bob'));
	}

	public function testMalformedTokensRejected(): void
	{
		$this->assertNull($this->svc->decode('', 'alice'));
		$this->assertNull($this->svc->decode('no-dot-here', 'alice'));
		$this->assertNull($this->svc->decode('a.b.c', 'alice'));
		$this->assertNull($this->svc->decode('!!!.@@@', 'alice'));
	}
}
