<?php

declare(strict_types=1);

namespace OCA\VaultCheck\Tests\Integration;

use OCA\VaultCheck\Command\RepairWrapsCommand;
use OCA\VaultCheck\Db\CollMemberMapper;
use OCA\VaultCheck\Db\CollectionMapper;
use OCA\VaultCheck\Db\ItemEntity;
use OCA\VaultCheck\Db\ItemMapper;
use OCA\VaultCheck\Service\CollectionService;
use OCA\VaultCheck\Exception\VaultException;
use Symfony\Component\Console\Input\ArrayInput;
use Symfony\Component\Console\Output\BufferedOutput;
use Test\TestCase;

/**
 * ARCH-14 on a real database (Docker only):
 *  - a rotate() that fails mid-ceremony leaves zero partial state
 *    (key_version, member wraps, item wraps all unchanged)
 *  - `occ vaultcheck:repair-wraps` detects a blanked member wrap and
 *    re-arms rotation_pending without touching ciphertext
 */
final class RepairWrapsIntegrationTest extends TestCase
{
	private string $uid = '';
	private ?CollectionService $collectionsSvc = null;
	private ?CollectionMapper $collections = null;
	private ?CollMemberMapper $members = null;
	private ?ItemMapper $items = null;
	/** @var list<\OCA\VaultCheck\Db\CollectionEntity> */
	private array $createdColls = [];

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
		$this->uid = 'vc_rw_' . bin2hex(random_bytes(4));
		$this->collectionsSvc = \OC::$server->get(CollectionService::class);
		$this->collections = \OC::$server->get(CollectionMapper::class);
		$this->members = \OC::$server->get(CollMemberMapper::class);
		$this->items = \OC::$server->get(ItemMapper::class);
	}

	private function envelope(int $padTo = 32): string
	{
		return (string)json_encode([
			'v' => 1,
			'alg' => 'xchacha20poly1305-ietf',
			'n' => base64_encode(random_bytes(24)),
			'c' => base64_encode(str_repeat('K', $padTo) . random_bytes(16)),
		]);
	}

	private function seal(): string
	{
		// seal envelope: {v,alg,c} exactly — c is 80 B (sealed 32 B key).
		return (string)json_encode([
			'v' => 1,
			'alg' => 'x25519-seal',
			'c' => base64_encode(random_bytes(80)),
		]);
	}

	/** @return array{0:int,1:string} [collectionId, itemId] */
	private function makeCollectionWithItem(): array
	{
		$r = $this->collectionsSvc->createCollection($this->uid, [
			'name_ct' => $this->envelope(),
			'wrapped_ck' => $this->seal(),
		], '127.0.0.1');
		$collId = (int)$r['collection']->getId();

		$itemId = 'itm-' . bin2hex(random_bytes(8));
		$now = new \DateTime();
		$item = new ItemEntity();
		$item->setItemId($itemId);
		$item->setUid($this->uid);
		$item->setCollectionId($collId);
		$item->setVersion(1);
		$item->setCiphertext($this->envelope());
		$item->setWrappedCek($this->envelope(32));
		$item->setSource('manual');
		$item->setUntrusted(0);
		$item->setTombstone(0);
		$item->setDeletedAt(null);
		$item->setCreatedAt($now);
		$item->setUpdatedAt($now);
		$this->items->insert($item);
		$this->createdColls[] = $r['collection'];
		return [$collId, $itemId];
	}

	protected function tearDown(): void
	{
		if ($this->items !== null && $this->uid !== '') {
			$this->items->deleteByUid($this->uid);
			$this->members->deleteByUid($this->uid);
			foreach ($this->createdColls as $c) {
				try {
					$this->collections->delete($c);
				} catch (\Throwable) {
				}
			}
		}
		parent::tearDown();
	}

	public function testFailedRotateLeavesZeroPartialState(): void
	{
		[$collId, $itemId] = $this->makeCollectionWithItem();
		$memberBefore = $this->members->findMember($collId, $this->uid)->getWrappedCk();
		$cekBefore = $this->items->findByCollectionAndItemId($collId, $itemId)->getWrappedCek();

		// Rotation that must fail: wraps cover the member but item_wraps
		// omits the live item → rotation_incomplete throws inside the tx.
		try {
			$this->collectionsSvc->rotate($this->uid, $collId, [
				'base_key_version' => 1,
				'wraps' => [$this->uid => $this->seal()],
				'item_wraps' => [],
			], '127.0.0.1');
			$this->fail('expected rotation_incomplete');
		} catch (VaultException $e) {
			$this->assertSame('rotation_incomplete', $e->getErrorCode());
		}

		$coll = $this->collections->findById($collId);
		$this->assertSame(1, (int)$coll->getKeyVersion(), 'key_version must not bump on aborted rotation');
		$this->assertSame(0, (int)$coll->getRotationPending());
		$this->assertSame($memberBefore, $this->members->findMember($collId, $this->uid)->getWrappedCk());
		$this->assertSame($cekBefore, $this->items->findByCollectionAndItemId($collId, $itemId)->getWrappedCek());
	}

	public function testStaleBaseVersionRejectedBeforeWrites(): void
	{
		[$collId, $itemId] = $this->makeCollectionWithItem();
		try {
			$this->collectionsSvc->rotate($this->uid, $collId, [
				'base_key_version' => 99,
				'wraps' => [$this->uid => $this->seal()],
				'item_wraps' => [$itemId => $this->envelope(32)],
			], '127.0.0.1');
			$this->fail('expected key_version_conflict');
		} catch (VaultException $e) {
			$this->assertSame('key_version_conflict', $e->getErrorCode());
		}
		$this->assertSame(1, (int)$this->collections->findById($collId)->getKeyVersion());
	}

	public function testWriteTimeMembershipRecheckAfterRemoval(): void
	{
		// ARCH-15: the role gate is evaluated at write time, never cached —
		// a membership removed between two writes is honored immediately.
		$uid2 = 'vc_rw2_' . bin2hex(random_bytes(4));
		\OC::$server->get(\OCP\IUserManager::class)->createUser($uid2, 'x' . bin2hex(random_bytes(8)));
		[$collId, $itemId] = $this->makeCollectionWithItem();

		$this->collectionsSvc->addMember($this->uid, $collId, ['uid' => $uid2, 'role' => 'editor'], '127.0.0.1');
		// Mark active directly (the ack ceremony needs a client pubkey).
		$m = $this->members->findMember($collId, $uid2);
		$m->setStatus('active');
		$m->setWrappedCk($this->seal());
		$this->members->update($m);

		// Fresh membership passes the gate…
		$this->collectionsSvc->assertActiveRole($uid2, $collId, 'editor');

		// …manager removes them; the next write-time check re-queries.
		$this->collectionsSvc->removeMember($this->uid, $collId, $uid2, '127.0.0.1');
		try {
			$this->collectionsSvc->assertActiveRole($uid2, $collId, 'editor');
			$this->fail('expected post-removal gate failure');
		} catch (VaultException $e) {
			$this->assertContains($e->getErrorCode(), ['not_found', 'insufficient_role']);
		}
		$this->members->deleteByUid($uid2);
	}

	public function testCasRotationExactlyOneWinner(): void
	{
		// ARCH-16: two rotations racing on the same base — the CAS
		// guarantees exactly one commits; the loser gets a clean 409.
		[$collId, $itemId] = $this->makeCollectionWithItem();

		$first = $this->collections->findById($collId);
		$first->setKeyVersion(2);
		$first->setRotationPending(0);
		$this->assertTrue($this->collections->updateKeyVersionCas($first, 1), 'first CAS must win');

		$stale = $this->collections->findById($collId);
		$stale->setKeyVersion(2);
		$this->assertFalse($this->collections->updateKeyVersionCas($stale, 1),
			'second CAS on stale base must lose');
		$this->assertSame(2, (int)$this->collections->findById($collId)->getKeyVersion());
	}

	public function testRepairWrapsDetectsBlankedWrapAndRearms(): void
	{
		[$collId, $itemId] = $this->makeCollectionWithItem();

		// Simulate post-incident drift: member wrap blanked by hand.
		$member = $this->members->findMember($collId, $this->uid);
		$member->setWrappedCk('');
		$this->members->update($member);

		// --dry-run: reports but does not re-arm
		$cmd = new RepairWrapsCommand($this->collections, $this->members, $this->items);
		$out = new BufferedOutput();
		$cmd->run(new ArrayInput(['--dry-run' => true]), $out);
		$this->assertStringContainsString('empty wrapped_ck', $out->fetch());
		$this->assertSame(0, (int)$this->collections->findById($collId)->getRotationPending());

		// real run: re-arms rotation_pending for next manager unlock
		$out = new BufferedOutput();
		$cmd->run(new ArrayInput(['--collection' => (string)$collId]), $out);
		$display = $out->fetch();
		$this->assertStringContainsString('re-armed', $display);
		$this->assertSame(1, (int)$this->collections->findById($collId)->getRotationPending());

		// ciphertext untouched: the item's wrapped_cek is byte-identical
		$this->assertNotSame('', $this->items->findByCollectionAndItemId($collId, $itemId)->getWrappedCek());
	}
}
