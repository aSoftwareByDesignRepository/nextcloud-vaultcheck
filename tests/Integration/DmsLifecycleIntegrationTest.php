<?php

declare(strict_types=1);

namespace OCA\VaultCheck\Tests\Integration;

use OCA\VaultCheck\Db\AuditMapper;
use OCA\VaultCheck\Db\DmsMapper;
use OCA\VaultCheck\Db\HandoverEntity;
use OCA\VaultCheck\Db\HandoverMapper;
use OCA\VaultCheck\Db\ItemMapper;
use OCA\VaultCheck\Db\UnlockMapper;
use OCA\VaultCheck\Db\VaultMapper;
use OCA\VaultCheck\Exception\VaultException;
use OCA\VaultCheck\Service\DmsService;
use OCA\VaultCheck\Service\ItemService;
use OCA\VaultCheck\Service\VaultKeyService;
use OCP\IDBConnection;
use OCP\IUserManager;
use Test\TestCase;

/**
 * VC-19 dead man's switch lifecycle against the real DB + services.
 * Covers: config arm, ambient-traffic-no-refresh, alive proof refresh
 * (and SEC-A02 both-direction op rejection against the real unlock
 * table), armed → pending_release → released transitions on a fixed
 * clock, veto re-arm, trustee claim + handover-read fetch, two-trustee
 * isolation, revoked-package uniform 404, and the rotation rekey flag.
 *
 *   docker exec nextcloud-app php vendor/bin/phpunit \
 *     -c custom_apps/vaultcheck/phpunit.xml --testsuite integration
 */
final class DmsLifecycleIntegrationTest extends TestCase
{
	private string $owner = '';
	private string $trustee = '';
	private string $trustee2 = '';
	private string $session = 'vc-dms-it';
	/** @var list<string> real NC users created for this run */
	private array $createdUsers = [];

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
		$sfx = bin2hex(random_bytes(4));
		$this->owner = 'vcdms_o_' . $sfx;
		$this->trustee = 'vcdms_t1_' . $sfx;
		$this->trustee2 = 'vcdms_t2_' . $sfx;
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

	private function sealedBox(string $plain, string $pubkeyRaw): string
	{
		return (string)json_encode([
			'v' => 1,
			'alg' => 'x25519-seal',
			'c' => base64_encode(sodium_crypto_box_seal($plain, $pubkeyRaw)),
		]);
	}

	private function initVault(VaultKeyService $svc, string $uid, string $pubkeyB64): void
	{
		$svc->init($uid, [
			'salt' => base64_encode(random_bytes(32)),
			'salt2' => base64_encode(random_bytes(32)),
			'pubkey' => $pubkeyB64,
			'wrapped_vmk_pass' => $this->envelope('vmk'),
			'wrapped_vmk_recovery' => $this->envelope('vmk'),
			'wrapped_sk' => $this->envelope('sk'),
			'kdf' => ['algo' => 'argon2id', 'm' => 65536, 't' => 3, 'p' => 1, 'outLen' => 32],
		], '127.0.0.1');
	}

	/** Issue + unseal + verify a challenge, returning the payload. */
	private function prove(VaultKeyService $svc, string $uid, string $op, string $pubkeyRaw, string $keypair): array
	{
		$challenge = $op === 'unlock'
			? $svc->issueUnlockChallenge($uid, $this->session)
			: $svc->issueAliveChallenge($uid, $this->session);
		$env = json_decode($challenge['sealed'], true);
		$plain = sodium_crypto_box_seal_open(base64_decode($env['c']), $keypair);
		$this->assertNotFalse($plain);
		$payload = json_decode((string)$plain, true);
		$this->assertSame($op, $payload['op']);
		return $payload;
	}

	private function makeUser(string $uid): void
	{
		// Direct oc_users insert, NOT IUserManager::createUser — the
		// UserCreatedEvent cascade (DAV CardDAV → avatar → appdata →
		// FilesMetadata) fatals in this dev container: core's
		// OC\FilesMetadata\Model\FilesMetadata::getStorageId carries
		// #[\Override] while a stale vendored nextcloud/ocp stub
		// (whistlecheck) shadows the real interface and binds first.
		// userExists() only needs the row; the event cascade is not
		// part of what this test proves.
		$db = \OC::$server->get(IDBConnection::class);
		$qb = $db->getQueryBuilder();
		$qb->insert('users')
			->values([
				'uid' => $qb->createNamedParameter($uid),
				'uid_lower' => $qb->createNamedParameter(strtolower($uid)),
				'password' => $qb->createNamedParameter('|' . bin2hex(random_bytes(8))),
			])
			->executeStatement();
		$this->createdUsers[] = $uid;
	}

	public function testDmsLifecycleEndToEnd(): void
	{
		/** @var VaultKeyService $svc */
		$svc = \OC::$server->get(VaultKeyService::class);
		/** @var DmsService $dms */
		$dms = \OC::$server->get(DmsService::class);
		/** @var ItemService $items */
		$items = \OC::$server->get(ItemService::class);
		/** @var IDBConnection $db */
		$db = \OC::$server->get(IDBConnection::class);

		$ownerKp = sodium_crypto_box_keypair();
		$ownerPub = sodium_crypto_box_publickey($ownerKp);
		$trusteeKp = sodium_crypto_box_keypair();
		$trusteePub = sodium_crypto_box_publickey($trusteeKp);

		$this->makeUser($this->trustee);
		$this->makeUser($this->trustee2);

		try {
			$this->initVault($svc, $this->owner, base64_encode($ownerPub));
			$this->initVault($svc, $this->trustee, base64_encode($trusteePub));
			$this->initVault($svc, $this->trustee2, base64_encode(sodium_crypto_box_publickey(sodium_crypto_box_keypair())));

			// Key-verified session for the owner (unlock leg marks it).
			$p = $this->prove($svc, $this->owner, 'unlock', $ownerPub, $ownerKp);
			$svc->verifyUnlock($this->owner, $this->session, $p['op'], $p['nonce'], '127.0.0.1');
			$this->assertTrue($svc->isKeyVerified($this->owner, $this->session));

			// ── configure + arm ────────────────────────────────────────
			$dms->putConfig($this->owner, [
				'checkin_days' => 7,
				'warn_days' => '3,1',
				'veto_window_days' => 2,
			], $this->session, '127.0.0.1');
			$state = $dms->stateFor($this->owner);
			$this->assertTrue($state['configured']);
			$this->assertSame('armed', $state['state']);
			$aliveAt = $state['last_alive_at'];
			$this->assertNotNull($aliveAt);

			// Backdate the timer deterministically so ambient/refresh legs
			// are checked at far-from-now timestamps, not second precision.
			$dmsMapper = new DmsMapper($db);
			$row = $dmsMapper->findByOwner($this->owner);
			$this->assertNotNull($row);
			$stale = (new \DateTime('now', new \DateTimeZone('UTC')))->modify('-6 days');
			$row->setLastAliveAt($stale);
			$row->setUpdatedAt(new \DateTime('now', new \DateTimeZone('UTC')));
			$dmsMapper->update($row);
			$aliveAt = $dms->stateFor($this->owner)['last_alive_at'];

			// ── ambient traffic must NOT refresh the timer ─────────────
			$items->create($this->owner, [
				'item_id' => 'aaaaaaaa-1111-4333-8444-555555555555',
				'ciphertext' => $this->envelope('ct1'),
				'wrapped_cek' => $this->envelope('cek1'),
			], null);
			$this->assertSame($aliveAt, $dms->stateFor($this->owner)['last_alive_at']);

			// ── SEC-A02: both-direction op rejection ───────────────────
			$unlockP = $this->prove($svc, $this->owner, 'unlock', $ownerPub, $ownerKp);
			try {
				$svc->verifyAlive($this->owner, $this->session, $unlockP['op'], $unlockP['nonce'], '127.0.0.1');
				$this->fail('unlock-minted response must not satisfy /alive');
			} catch (VaultException $e) {
				$this->assertSame('unlock_challenge_invalid', $e->getErrorCode());
			}
			$aliveP = $this->prove($svc, $this->owner, 'alive', $ownerPub, $ownerKp);
			try {
				$svc->verifyUnlock($this->owner, $this->session, $aliveP['op'], $aliveP['nonce'], '127.0.0.1');
				$this->fail('alive-minted response must not satisfy /unlock');
			} catch (VaultException $e) {
				$this->assertSame('unlock_challenge_invalid', $e->getErrorCode());
			}

			// ── alive check-in refreshes the timer ─────────────────────
			$aliveP2 = $this->prove($svc, $this->owner, 'alive', $ownerPub, $ownerKp);
			$svc->verifyAlive($this->owner, $this->session, $aliveP2['op'], $aliveP2['nonce'], '127.0.0.1');
			$aliveAt2 = $dms->stateFor($this->owner)['last_alive_at'];
			$this->assertGreaterThan(strtotime((string)$aliveAt), strtotime((string)$aliveAt2));

			// ── trustee package ────────────────────────────────────────
			$dms->addTrustee($this->owner, [
				'trustee_uid' => $this->trustee,
				'sealed_package' => $this->sealedBox('{"vmk":"x"}', $trusteePub),
				'collections' => [],
			], $this->session, '127.0.0.1');
			$dms->addTrustee($this->owner, [
				'trustee_uid' => $this->trustee2,
				'sealed_package' => $this->sealedBox('{"vmk":"x"}', sodium_crypto_box_publickey(sodium_crypto_box_keypair())),
				'collections' => [],
			], $this->session, '127.0.0.1');
			$state = $dms->stateFor($this->owner);
			$this->assertCount(2, $state['trustees']);
			$hId = '';
			$hId2 = '';
			foreach ($state['trustees'] as $t) {
				if ($t['trustee_uid'] === $this->trustee) {
					$hId = $t['handover_id'];
					$this->assertSame('sealed', $t['state']);
				}
				if ($t['trustee_uid'] === $this->trustee2) {
					$hId2 = $t['handover_id'];
				}
			}
			$this->assertNotSame('', $hId);
			$this->assertNotSame('', $hId2);

			// ── deadline hit → pending_release → veto → armed ─────────
			$missedAt = (new \DateTime('now', new \DateTimeZone('UTC')))->modify('+8 days');
			$dms->runTransitions($missedAt);
			$this->assertSame('pending_release', $dms->stateFor($this->owner)['state']);

			$dms->veto($this->owner, $this->session, '127.0.0.1');
			$this->assertSame('armed', $dms->stateFor($this->owner)['state']);

			// ── re-drive to release ────────────────────────────────────
			$dms->runTransitions((new \DateTime('now', new \DateTimeZone('UTC')))->modify('+8 days'));
			$this->assertSame('pending_release', $dms->stateFor($this->owner)['state']);
			$dms->runTransitions((new \DateTime('now', new \DateTimeZone('UTC')))->modify('+11 days'));
			$this->assertSame('released', $dms->stateFor($this->owner)['state']);
			$releasedStates = array_column($dms->stateFor($this->owner)['trustees'], 'state', 'trustee_uid');
			$this->assertSame('released', $releasedStates[$this->trustee]);

			// ── two-trustee isolation: t2 cannot claim t1's package ────
			try {
				$dms->claimPackage($this->trustee2, $hId, '127.0.0.1');
				$this->fail('trustee2 must not see trustee1 package');
			} catch (VaultException $e) {
				$this->assertSame(404, $e->getStatus());
			}
			$this->assertSame(404, $this->statusOf(fn () => $dms->handoverItems($this->trustee2, $hId, '127.0.0.1')));

			// ── claim + handover-read ──────────────────────────────────
			$claimed = $dms->claimPackage($this->trustee, $hId, '127.0.0.1');
			$this->assertSame('claimed', $claimed['state']);
			$this->assertNotEmpty($claimed['sealed_package']);
			$grant = $dms->handoverItems($this->trustee, $hId, '127.0.0.1');
			$this->assertCount(1, $grant['items']);
			$this->assertSame('aaaaaaaa-1111-4333-8444-555555555555', $grant['items'][0]['item_id']);

			// ── revoke → uniform 404 for the trustee ───────────────────
			$dms->removeTrustee($this->owner, $hId2, $this->session, '127.0.0.1');
			$this->assertSame(404, $this->statusOf(fn () => $dms->claimPackage($this->trustee2, $hId2, '127.0.0.1')));

			// ── rekey flag on CK rotation ──────────────────────────────
			$pkg = new HandoverEntity();
			$pkg->setHandoverId(bin2hex(random_bytes(16)));
			$pkg->setOwnerUid($this->owner);
			$pkg->setTrusteeUid('vcdms_t3_' . bin2hex(random_bytes(4)));
			$pkg->setScopeJson('{"collections":[4242]}');
			$pkg->setSealedBlob($this->sealedBox('{}', $trusteePub));
			$pkg->setState('sealed');
			$pkg->setRekeyRequired(0);
			$pkg->setCreatedAt(new \DateTime('now', new \DateTimeZone('UTC')));
			$pkg->setUpdatedAt(new \DateTime('now', new \DateTimeZone('UTC')));
			(new HandoverMapper($db))->insert($pkg);
			$dms->flagRekeyRequired(4242);
			$flagged = (new HandoverMapper($db))->findByHandoverId($pkg->getHandoverId());
			$this->assertSame(1, (int)$flagged->getRekeyRequired());
		} finally {
			$db2 = \OC::$server->get(IDBConnection::class);
			foreach ([$this->owner, $this->trustee, $this->trustee2] as $uid) {
				(new UnlockMapper($db2))->deleteByUid($uid);
				(new ItemMapper($db2))->deleteByUid($uid);
				(new AuditMapper($db2))->deleteByUid($uid);
				(new VaultMapper($db2))->deleteByUid($uid);
				(new DmsMapper($db2))->deleteByOwner($uid);
				(new HandoverMapper($db2))->deleteByOwner($uid);
				(new HandoverMapper($db2))->deleteByTrustee($uid);
			}
			foreach ($this->createdUsers as $uid) {
				$qb = $db2->getQueryBuilder();
				$qb->delete('users')
					->where($qb->expr()->eq('uid', $qb->createNamedParameter($uid)))
					->executeStatement();
			}
		}
	}

	/** @return int HTTP-ish status captured from a VaultException, or 0 when none */
	private function statusOf(callable $fn): int
	{
		try {
			$fn();
			return 0;
		} catch (VaultException $e) {
			return $e->getStatus();
		}
	}
}
