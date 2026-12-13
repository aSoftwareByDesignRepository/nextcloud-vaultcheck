<?php

declare(strict_types=1);

namespace OCA\VaultCheck\Tests\Unit\Service;

use OCA\VaultCheck\Db\AuditEntity;
use OCA\VaultCheck\Db\AuditMapper;
use OCA\VaultCheck\Service\AuditService;
use OCP\IConfig;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;

final class AuditServiceTest extends TestCase
{
	private AuditMapper&MockObject $mapper;
	private AuditService $svc;
	/** @var list<AuditEntity> */
	private array $captured = [];

	protected function setUp(): void
	{
		$this->mapper = $this->createMock(AuditMapper::class);
		$this->captured = [];
		$this->mapper->method('insert')->willReturnCallback(function (AuditEntity $e) {
			$this->captured[] = $e;
			return $e;
		});
		$config = $this->createMock(IConfig::class);
		$config->method('getSystemValueString')->willReturnCallback(
			static fn (string $key, string $default = ''): string => match ($key) {
				'vaultcheck_audit_pepper' => 'test-pepper-value',
				'secret' => 'test-secret',
				default => $default,
			},
		);
		$this->svc = new AuditService($this->mapper, $config);
	}

	public function testSaltUniquenessSameIpDifferentHashes(): void
	{
		$this->svc->record('alice', 'item_create', '11111111-2222-4333-8444-555555555555', '203.0.113.7');
		$this->svc->record('alice', 'item_update', '11111111-2222-4333-8444-555555555555', '203.0.113.7');
		$this->assertCount(2, $this->captured);
		[$a, $b] = $this->captured;
		// Per-row 16-byte salt, hex-encoded (32 chars).
		$this->assertSame(32, strlen($a->getSalt()));
		$this->assertNotSame($a->getSalt(), $b->getSalt());
		// Same IP, different salts → different peppered hashes (SEC-B02).
		$this->assertNotSame($a->getIpHash(), $b->getIpHash());
		$this->assertSame(64, strlen((string)$a->getIpHash()));
		$this->assertTrue(ctype_xdigit((string)$a->getIpHash()));
		// Hash is exactly HMAC(pepper, salt|ip).
		$this->assertSame(
			hash_hmac('sha256', $a->getSalt() . '|203.0.113.7', 'test-pepper-value'),
			$a->getIpHash(),
		);
	}

	public function testNullIpProducesNullHash(): void
	{
		$this->svc->record('alice', 'vault_init', null, null);
		$this->assertNull($this->captured[0]->getIpHash());
		$this->assertSame('vault_init', $this->captured[0]->getAction());
	}

	public function testUnknownActionRejected(): void
	{
		$this->expectException(\InvalidArgumentException::class);
		$this->svc->record('alice', 'item_exfiltrated', null, null);
	}

	public function testPepperFallbackIsDerivableNotStored(): void
	{
		$config = $this->createMock(IConfig::class);
		$config->method('getSystemValueString')->willReturnCallback(
			static fn (string $key, string $default = ''): string => $key === 'secret' ? 's3cr3t' : $default,
		);
		$svc = new AuditService($this->mapper, $config);
		$this->assertSame(hash('sha256', 'vaultcheck-audit-pepper-v1|s3cr3t'), $svc->pepper());
	}
}
