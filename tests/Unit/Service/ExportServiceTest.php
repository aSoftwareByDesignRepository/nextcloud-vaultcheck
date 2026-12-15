<?php

declare(strict_types=1);

namespace OCA\VaultCheck\Tests\Unit\Service;

use OCA\VaultCheck\Db\CollMemberEntity;
use OCA\VaultCheck\Db\CollMemberMapper;
use OCA\VaultCheck\Db\CollectionEntity;
use OCA\VaultCheck\Db\CollectionMapper;
use OCA\VaultCheck\Db\ItemEntity;
use OCA\VaultCheck\Db\ItemMapper;
use OCA\VaultCheck\Db\VaultEntity;
use OCA\VaultCheck\Exception\VaultException;
use OCA\VaultCheck\Service\AuditService;
use OCA\VaultCheck\Service\CollectionService;
use OCA\VaultCheck\Service\ExportService;
use OCA\VaultCheck\Service\VaultKeyService;
use OCP\Files\Folder;
use OCP\Files\IRootFolder;
use OCP\Files\File;
use OCP\IConfig;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;

final class ExportServiceTest extends TestCase
{
	private const UID = 'alice';

	private VaultKeyService&MockObject $vaultKeys;
	private ItemMapper&MockObject $items;
	private CollectionMapper&MockObject $collections;
	private CollMemberMapper&MockObject $members;
	private CollectionService&MockObject $collSvc;
	private AuditService&MockObject $audit;
	private IRootFolder&MockObject $root;
	private ExportService $svc;

	protected function setUp(): void
	{
		$this->vaultKeys = $this->createMock(VaultKeyService::class);
		$this->items = $this->createMock(ItemMapper::class);
		$this->collections = $this->createMock(CollectionMapper::class);
		$this->members = $this->createMock(CollMemberMapper::class);
		$this->collSvc = $this->createMock(CollectionService::class);
		$this->audit = $this->createMock(AuditService::class);
		$this->root = $this->createMock(IRootFolder::class);
		$this->svc = new ExportService(
			$this->vaultKeys, $this->items, $this->collections,
			$this->members, $this->collSvc, $this->audit, $this->root,
		);
	}

	private function vault(): VaultEntity
	{
		$v = new VaultEntity();
		$v->setId(1);
		$v->setUid(self::UID);
		$v->setVersion(2);
		return $v;
	}

	private function item(string $id, int $tombstone = 0): ItemEntity
	{
		$i = new ItemEntity();
		$i->setId(5);
		$i->setUid(self::UID);
		$i->setItemId($id);
		$i->setVersion(1);
		$i->setCiphertext('{"v":1,"alg":"xchacha20poly1305-ietf","n":"x","c":"y"}');
		$i->setTombstone($tombstone);
		return $i;
	}

	public function testBuildExportShapeAndTombstoneSkip(): void
	{
		$this->vaultKeys->method('requireVault')->willReturn($this->vault());
		$this->collSvc->method('activeCollectionIds')->willReturn([]);
		$this->items->method('findAuthoredByUid')->willReturn([
			$this->item('a'), $this->item('gone', 1),
		]);
		$this->members->method('findForUser')->willReturn([]);

		$out = $this->svc->buildExport(self::UID);
		$this->assertSame(ExportService::FORMAT, $out['format']);
		$this->assertSame(ExportService::FORMAT_VERSION, $out['format_version']);
		$this->assertSame(2, $out['vault_version']);
		$this->assertCount(1, $out['items']); // tombstone skipped
		$this->assertSame('a', $out['items'][0]['item_id']);
		$this->assertSame([], $out['collections']);
	}

	public function testBuildExportSkipsInactiveExpiredMembers(): void
	{
		$this->vaultKeys->method('requireVault')->willReturn($this->vault());
		$this->collSvc->method('activeCollectionIds')->willReturn([7]);
		$this->items->method('findAuthoredByUid')->willReturn([]);

		$coll = new CollectionEntity();
		$coll->setId(7);
		$coll->setNameCt('{"v":1}');
		$coll->setKeyVersion(1);
		$coll->setCreatedBy(self::UID);
		$coll->setRotationPending(0);
		$coll->setTombstone(0);
		$coll->setCreatedAt(new \DateTime());
		$coll->setUpdatedAt(new \DateTime());
		$this->collections->method('findById')->willReturn($coll);

		$mkMember = static function (string $status, ?string $ck, ?\DateTime $exp): CollMemberEntity {
			$m = new CollMemberEntity();
			$m->setCollectionId(7);
			$m->setUid(self::UID);
			$m->setRole('manager');
			$m->setStatus($status);
			$m->setSource('invite');
			$m->setWrappedCk($ck);
			$m->setExpiresAt($exp);
			return $m;
		};
		$this->members->method('findForUser')->willReturn([
			$mkMember('active', 'wrapped', null),
			$mkMember('pending', 'wrapped', null),
			$mkMember('active', 'wrapped', new \DateTime('-1 day')),
		]);

		$out = $this->svc->buildExport(self::UID);
		$this->assertCount(1, $out['collections']); // only the live member row
	}

	public function testSaveBackupRejectsOversized(): void
	{
		$this->expectException(VaultException::class);
		$this->svc->saveBackup(self::UID, str_repeat('x', ExportService::MAX_BACKUP_BYTES + 1), null);
	}

	public function testSaveBackupRejectsNonArchive(): void
	{
		$this->expectException(VaultException::class);
		$this->svc->saveBackup(self::UID, '{"format":"other"}', null);
	}

	public function testSaveBackupRejectsMissingMac(): void
	{
		$this->expectException(VaultException::class);
		$this->svc->saveBackup(self::UID,
			json_encode(['format' => ExportService::FORMAT]), null);
	}

	public function testSaveBackupWritesUnderVaultBackups(): void
	{
		$vcx = json_encode(['format' => ExportService::FORMAT, 'mac' => str_repeat('ab', 32)]);

		$file = $this->createMock(File::class);
		$file->method('getPath')->willReturn('/alice/files/Vault backups/x.vcx');
		$folder = $this->createMock(Folder::class);
		$folder->method('get')->willThrowException(new \OCP\Files\NotFoundException('free name'));
		$folder->expects($this->once())->method('newFile')
			->with($this->stringContains('.vcx'), $vcx)
			->willReturn($file);
		$userFolder = $this->createMock(Folder::class);
		$userFolder->method('get')->willThrowException(new \OCP\Files\NotFoundException('no folder'));
		$userFolder->method('newFolder')->willReturn($folder);
		$this->root->method('getUserFolder')->willReturn($userFolder);

		$out = $this->svc->saveBackup(self::UID, $vcx, '10.0.0.1');
		$this->assertSame('alice/files/Vault backups/x.vcx', $out['path']);
		$this->assertSame(strlen($vcx), $out['bytes']);
	}

	private function svcWithBackupPath(string $jsonSettings): ExportService
	{
		$config = $this->createMock(IConfig::class);
		$config->method('getUserValue')->willReturn($jsonSettings);
		return new ExportService(
			$this->vaultKeys, $this->items, $this->collections,
			$this->members, $this->collSvc, $this->audit, $this->root,
			null, $config,
		);
	}

	public function testSaveBackupHonorsConfiguredBackupPath(): void
	{
		$vcx = json_encode(['format' => ExportService::FORMAT, 'mac' => str_repeat('ab', 32)]);

		$file = $this->createMock(File::class);
		$file->method('getPath')->willReturn('/alice/files/My Backups/x.vcx');
		$folder = $this->createMock(Folder::class);
		$folder->method('get')->willThrowException(new \OCP\Files\NotFoundException('free name'));
		$folder->expects($this->once())->method('newFile')->willReturn($file);
		$userFolder = $this->createMock(Folder::class);
		$userFolder->expects($this->once())->method('get')
			->with('My Backups')
			->willThrowException(new \OCP\Files\NotFoundException('no folder'));
		$userFolder->expects($this->once())->method('newFolder')
			->with('My Backups')->willReturn($folder);
		$this->root->method('getUserFolder')->willReturn($userFolder);

		$svc = $this->svcWithBackupPath(json_encode(['backup_path' => 'My Backups']));
		$out = $svc->saveBackup(self::UID, $vcx, null);
		$this->assertSame('alice/files/My Backups/x.vcx', $out['path']);
	}

	public function testSaveBackupTraversalPathFallsBackToDefault(): void
	{
		$vcx = json_encode(['format' => ExportService::FORMAT, 'mac' => str_repeat('ab', 32)]);

		$file = $this->createMock(File::class);
		$file->method('getPath')->willReturn('/alice/files/Vault backups/x.vcx');
		$folder = $this->createMock(Folder::class);
		$folder->method('get')->willThrowException(new \OCP\Files\NotFoundException('free name'));
		$folder->method('newFile')->willReturn($file);
		$userFolder = $this->createMock(Folder::class);
		$userFolder->expects($this->once())->method('get')
			->with(ExportService::BACKUP_FOLDER)
			->willThrowException(new \OCP\Files\NotFoundException('no folder'));
		$userFolder->method('newFolder')->willReturn($folder);
		$this->root->method('getUserFolder')->willReturn($userFolder);

		$svc = $this->svcWithBackupPath(json_encode(['backup_path' => '../evil']));
		$out = $svc->saveBackup(self::UID, $vcx, null);
		$this->assertSame('alice/files/Vault backups/x.vcx', $out['path']);
	}
}
