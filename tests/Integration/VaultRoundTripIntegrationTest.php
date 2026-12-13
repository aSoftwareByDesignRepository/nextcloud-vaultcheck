<?php

declare(strict_types=1);

namespace OCA\VaultCheck\Tests\Integration;

use OCA\VaultCheck\Db\AuditMapper;
use OCA\VaultCheck\Db\ItemMapper;
use OCA\VaultCheck\Db\UnlockMapper;
use OCA\VaultCheck\Db\VaultMapper;
use OCA\VaultCheck\Service\ItemService;
use OCA\VaultCheck\Service\VaultKeyService;
use OCP\IDBConnection;
use Test\TestCase;

/**
 * Docker integration round-trip (skips gracefully on the host):
 *   docker compose exec nextcloud php occ app:disable vaultcheck || true
 *   docker compose exec nextcloud php occ app:enable vaultcheck   (runs migrations)
 *   docker compose exec nextcloud php vendor/bin/phpunit -c apps/vaultcheck/phpunit.xml --testsuite integration
 * (inside the container, from /var/www/html)
 *
 * Exercises init → GET → lockdown → unlock-challenge (real seal/unseal) →
 * unlock → rotate (proof_of_current) → pubkey put, plus a DB column assert,
 * then cleans up its own rows.
 */
final class VaultRoundTripIntegrationTest extends TestCase
{
	private string $uid = '';

	protected function setUp(): void
	{
		parent::setUp();
		$inDocker = str_starts_with(__DIR__, '/var/www/html/');
		if (!$inDocker && getenv('VAULTCHECK_INTEGRATION') !== '1') {
			$this->markTestSkipped('Run inside Docker with VAULTCHECK_INTEGRATION=1 (host unit run).');
		}
		if (!class_exists(\OC::class) || !isset(\OC::$server)) {
			$this->markTestSkipped('Nextcloud is not bootstrapped.');
		}
		$this->uid = 'vc_it_' . bin2hex(random_bytes(4));
	}

	private function envelope(string $plain): string
	{
		// Pad to a 32-byte plaintext so the decoded ciphertext is exactly
		// 48 B (32 B key + 16 B tag) — ADV-07 exact-length for wrapped_*.
		return (string)json_encode([
			'v' => 1,
			'alg' => 'xchacha20poly1305-ietf',
			'n' => base64_encode(random_bytes(24)),
			'c' => base64_encode(str_pad($plain, 32, "\0") . random_bytes(16)),
		]);
	}

	public function testVaultLifecycleRoundTripAndDbColumns(): void
	{
		/** @var VaultKeyService $svc */
		$svc = \OC::$server->get(VaultKeyService::class);
		/** @var ItemService $items */
		$items = \OC::$server->get(ItemService::class);
		/** @var IDBConnection $db */
		$db = \OC::$server->get(IDBConnection::class);

		$kp = sodium_crypto_box_keypair();
		$pubkeyRaw = sodium_crypto_box_publickey($kp);
		$secretRaw = sodium_crypto_box_secretkey($kp);

		try {
			// init
			$vault = $svc->init($this->uid, [
				'salt' => base64_encode(random_bytes(32)),
				'salt2' => base64_encode(random_bytes(32)),
				'pubkey' => base64_encode($pubkeyRaw),
				'wrapped_vmk_pass' => $this->envelope('vmk'),
				'wrapped_vmk_recovery' => $this->envelope('vmk'),
				'wrapped_sk' => $this->envelope('sk'),
				'kdf' => ['algo' => 'argon2id', 'm' => 65536, 't' => 3, 'p' => 1, 'outLen' => 32],
			], '127.0.0.1');
			$this->assertSame(1, $vault->getVersion());

			// DB ground truth: columns exist, salts distinct, no derivable value.
			$prefix = (string)\OC::$server->get(\OCP\IConfig::class)->getSystemValue('dbtableprefix', 'oc_');
			$q = $db->getDatabaseProvider() === IDBConnection::PLATFORM_POSTGRES ? '"' : '`';
			$row = $db->executeQuery(
				'SELECT ' . $q . 'salt' . $q . ', ' . $q . 'salt2' . $q . ', ' . $q . 'pubkey' . $q
				. ', ' . $q . 'wrapped_vmk_pass' . $q . ', ' . $q . 'wrapped_sk' . $q . ', ' . $q . 'kdf_m' . $q
				. ', ' . $q . 'lockdown_at' . $q . ' FROM ' . $q . $prefix . 'vc_vault' . $q . ' WHERE ' . $q . 'uid' . $q . ' = ?',
				[$this->uid],
			)->fetch();
			$this->assertNotFalse($row);
			$this->assertNotSame($row['salt'], $row['salt2']);
			$this->assertSame(65536, (int)$row['kdf_m']);

			// item create + idempotent replay
			$params = [
				'item_id' => '11111111-2222-4333-8444-555555555555',
				'ciphertext' => $this->envelope('ct'),
				'wrapped_cek' => $this->envelope('cek'),
			];
			$created = $items->create($this->uid, $params, null);
			$replay = $items->create($this->uid, $params, null);
			$this->assertFalse($created['replayed']);
			$this->assertTrue($replay['replayed']);

			// lockdown → challenge → unseal → unlock
			$svc->lockdown($this->uid, null);
			$locked = $svc->getVault($this->uid);
			$this->assertNotNull($locked?->getLockdownAt());
			$baseVersion = (int)$locked->getVersion();

			$challenge = $svc->issueUnlockChallenge($this->uid, 'integration-session');
			$env = json_decode($challenge['sealed'], true);
			$plain = sodium_crypto_box_seal_open(base64_decode($env['c']), $kp);
			$this->assertNotFalse($plain);
			$payload = json_decode((string)$plain, true);
			$this->assertSame('unlock', $payload['op']);

			$unlocked = $svc->verifyUnlock($this->uid, 'integration-session', $payload['op'], $payload['nonce'], null);
			$this->assertTrue($unlocked['ok']);
			$this->assertFalse($unlocked['locked_down']);

			// rotate with proof_of_current = the consumed unlock nonce
			$afterUnlock = $svc->getVault($this->uid);
			$rotated = $svc->rotate($this->uid, [
				'base_version' => (int)$afterUnlock->getVersion(),
				'proof_of_current' => $payload['nonce'],
				'wrapped_vmk_pass' => $this->envelope('vmk2'),
			], 'integration-session', null);
			$this->assertSame((int)$afterUnlock->getVersion() + 1, $rotated->getVersion());
			$this->assertGreaterThan($baseVersion, $rotated->getVersion());

			// pubkey put in the key-verified session
			$kp2 = sodium_crypto_box_keypair();
			$pubkey2 = base64_encode(sodium_crypto_box_publickey($kp2));
			$updated = $svc->updatePubkey($this->uid, ['pubkey' => $pubkey2], 'integration-session', null);
			$this->assertSame($pubkey2, $updated->getPubkey());
		} finally {
			$db2 = \OC::$server->get(IDBConnection::class);
			(new UnlockMapper($db2))->deleteByUid($this->uid);
			(new ItemMapper($db2))->deleteByUid($this->uid);
			(new AuditMapper($db2))->deleteByUid($this->uid);
			(new VaultMapper($db2))->deleteByUid($this->uid);
		}
	}
}
