<?php

declare(strict_types=1);

namespace OCA\VaultCheck\Tests\Integration;

use OCA\VaultCheck\Db\AuditMapper;
use OCA\VaultCheck\Db\ItemMapper;
use OCA\VaultCheck\Db\UnlockMapper;
use OCA\VaultCheck\Db\VaultMapper;
use OCA\VaultCheck\Service\CursorService;
use OCA\VaultCheck\Service\ItemService;
use OCA\VaultCheck\Service\VaultKeyService;
use OCP\IDBConnection;
use Test\TestCase;

/**
 * Atlas Lens 1 live proof (Docker only): the seq cursor delivers a
 * same-second update to a LOWER-id row that committed after the cursor
 * was minted — the exact interleaving the old (ts,id) cursor skipped
 * forever — and a correctly-signed legacy (ts,id) token self-heals via
 * sync_reset instead of silently truncating the stream.
 *
 *   docker compose exec nextcloud php custom_apps/arbeitszeitcheck/vendor/bin/phpunit \
 *     -c custom_apps/vaultcheck/phpunit.xml --testsuite integration
 */
final class CursorSeqIntegrationTest extends TestCase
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
		$this->uid = 'vc_seq_' . bin2hex(random_bytes(4));
	}

	private function envelope(string $plain): string
	{
		return (string)json_encode([
			'v' => 1,
			'alg' => 'xchacha20poly1305-ietf',
			'n' => base64_encode(random_bytes(24)),
			'c' => base64_encode(str_pad($plain, 32, "\0") . random_bytes(16)),
		]);
	}

	public function testSeqCursorDeliversLateLowerIdUpdateAndLegacyTokenResets(): void
	{
		/** @var VaultKeyService $svc */
		$svc = \OC::$server->get(VaultKeyService::class);
		/** @var ItemService $items */
		$items = \OC::$server->get(ItemService::class);
		/** @var IDBConnection $db */
		$db = \OC::$server->get(IDBConnection::class);

		$kp = sodium_crypto_box_keypair();
		$idA = '11111111-2222-4333-8444-5555555555aa';
		$idB = '11111111-2222-4333-8444-5555555555bb';

		try {
			$svc->init($this->uid, [
				'salt' => base64_encode(random_bytes(32)),
				'salt2' => base64_encode(random_bytes(32)),
				'pubkey' => base64_encode(sodium_crypto_box_publickey($kp)),
				'wrapped_vmk_pass' => $this->envelope('vmk'),
				'wrapped_vmk_recovery' => $this->envelope('vmk'),
				'wrapped_sk' => $this->envelope('sk'),
				'kdf' => ['algo' => 'argon2id', 'm' => 65536, 't' => 3, 'p' => 1, 'outLen' => 32],
			], '127.0.0.1');

			$items->create($this->uid, [
				'item_id' => $idA,
				'ciphertext' => $this->envelope('ct-a'),
				'wrapped_cek' => $this->envelope('cek'),
			], null);
			$items->create($this->uid, [
				'item_id' => $idB,
				'ciphertext' => $this->envelope('ct-b'),
				'wrapped_cek' => $this->envelope('cek'),
			], null);

			// Full sync mints the cursor at max(seen seq).
			$full = $items->list($this->uid, null);
			$this->assertFalse($full['sync_reset']);
			$this->assertCount(2, $full['items']);
			$this->assertNotNull($full['next_cursor']);
			$cursor = (string)$full['next_cursor'];

			// The former skip: A (lower id than B) updates AFTER the
			// cursor was minted, typically within the same second.
			$items->update($this->uid, $idA, [
				'base_version' => 1,
				'ciphertext' => $this->envelope('ct-a2'),
			], null);

			$delta = $items->list($this->uid, $cursor);
			$this->assertFalse($delta['sync_reset']);
			$this->assertCount(1, $delta['items'], 'late lower-id update must be delivered exactly once');
			$this->assertSame($idA, $delta['items'][0]->getItemId());
			$this->assertSame(2, (int)$delta['items'][0]->getVersion());

			// DB ground truth: A.sync_seq > cursor anchor (B's seq), and
			// the singleton counter has advanced past both.
			$seqs = [];
			foreach ([$idA, $idB] as $itemId) {
				$row = $db->executeQuery(
					'SELECT sync_seq FROM oc_vc_item WHERE uid = ? AND item_id = ?',
					[$this->uid, $itemId],
				)->fetch();
				$this->assertNotFalse($row);
				$seqs[$itemId] = (int)$row['sync_seq'];
			}
			$this->assertGreaterThan(0, $seqs[$idB]);
			$this->assertGreaterThan($seqs[$idB], $seqs[$idA]);

			// Correctly-signed legacy (ts,id) token → sync_reset full pull.
			$secret = (string)\OC::$server->get(\OCP\IConfig::class)->getSystemValueString('secret', '');
			$key = hash('sha256', 'vaultcheck-cursor-v1|' . $secret);
			$payloadB64 = CursorService::b64urlEncode(
				(string)json_encode(['ts' => '2026-12-13 10:11:12', 'id' => 42, 'uid' => $this->uid]),
			);
			$legacy = $payloadB64 . '.' . CursorService::b64urlEncode(hash_hmac('sha256', $payloadB64, $key, true));
			$reset = $items->list($this->uid, $legacy);
			$this->assertTrue($reset['sync_reset']);
			$this->assertCount(2, $reset['items']);
		} finally {
			(new UnlockMapper($db))->deleteByUid($this->uid);
			(new ItemMapper($db))->deleteByUid($this->uid);
			(new AuditMapper($db))->deleteByUid($this->uid);
			(new VaultMapper($db))->deleteByUid($this->uid);
		}
	}
}
