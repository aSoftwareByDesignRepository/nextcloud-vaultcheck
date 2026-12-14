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
		$token = $this->svc->encode('alice', 42);
		$this->assertSame(1, substr_count($token, '.'));
		$decoded = $this->svc->decode($token, 'alice');
		$this->assertSame(['seq' => 42], $decoded);
	}

	public function testLegacyTsIdPayloadRejected(): void
	{
		// Atlas Lens 1: pre-seq (ts,id) payloads must decode to null even
		// with a VALID signature — the caller answers sync_reset and the
		// client self-heals with a full pull. The test knows the secret
		// ('test-secret' in setUp), so it can mint a correctly-signed
		// legacy token exactly as an old-version client would hold.
		$key = hash('sha256', 'vaultcheck-cursor-v1|test-secret');
		$payloadB64 = CursorService::b64urlEncode(
			(string)json_encode(['ts' => '2026-12-13 10:11:12', 'id' => 42, 'uid' => 'alice']),
		);
		$legacy = $payloadB64 . '.' . CursorService::b64urlEncode(hash_hmac('sha256', $payloadB64, $key, true));
		$this->assertNull($this->svc->decode($legacy, 'alice'));
		// A correctly-signed seq token for alice must not decode as the
		// legacy shape either (shape regression guard).
		$seqToken = $this->svc->encode('alice', 7);
		$this->assertSame(['seq' => 7], $this->svc->decode($seqToken, 'alice'));
	}

	public function testForgedSignatureRejected(): void
	{
		$token = $this->svc->encode('alice', 1);
		[$payload, $sig] = explode('.', $token);
		// Tamper with the signature.
		$badSig = ($sig[0] === 'A' ? 'B' : 'A') . substr($sig, 1);
		$this->assertNull($this->svc->decode($payload . '.' . $badSig, 'alice'));
		// Tamper with the payload (points at another seq, old signature).
		$otherPayload = CursorService::b64urlEncode(
			(string)json_encode(['seq' => 999, 'uid' => 'alice']),
		);
		$this->assertNull($this->svc->decode($otherPayload . '.' . $sig, 'alice'));
	}

	public function testForeignCursorRejected(): void
	{
		$token = $this->svc->encode('alice', 5);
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
