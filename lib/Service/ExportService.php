<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Alexander Mäule <info@software-by-design.de>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\VaultCheck\Service;

use OCA\VaultCheck\Db\CollectionMapper;
use OCA\VaultCheck\Db\CollMemberMapper;
use OCA\VaultCheck\Db\ItemMapper;
use OCA\VaultCheck\Exception\VaultException;
use OCP\Files\IRootFolder;
use OCP\Files\NotFoundException;
use OCP\IConfig;

/**
 * Encrypted export (VC-17, freeze F16).
 *
 * GET /export returns the unsigned payload (vault metadata blob, own
 * ciphertext rows, own wrapped_ck blobs + collection metadata); the
 * client computes the VMK-keyed manifest MAC locally and assembles
 * the signed `.vcx` archive — the server cannot forge the MAC
 * because it never holds the VMK (SEC-A06). "Own" is strict: rows
 * authored by the caller (personal zone + active-member collections).
 * Other members' items are not exportable, by construction.
 *
 * The Files backup sink stores the client-signed archive verbatim
 * under /Vault backups/ — redundancy rides the user's existing sync.
 */
class ExportService
{
	public const FORMAT = 'vaultcheck-export';
	public const FORMAT_VERSION = 1;
	public const MAX_BACKUP_BYTES = 8 * 1024 * 1024;
	public const BACKUP_FOLDER = 'Vault backups';

	public function __construct(
		private readonly VaultKeyService $vaultKeys,
		private readonly ItemMapper $items,
		private readonly CollectionMapper $collections,
		private readonly CollMemberMapper $members,
		private readonly CollectionService $collectionService,
		private readonly AuditService $audit,
		private readonly IRootFolder $rootFolder,
		private readonly ?CollectionSeatGate $seatGate = null,
		private readonly ?IConfig $config = null,
	) {
	}

	/**
	 * Files-backup folder for $uid: the `backup_path` web setting
	 * (SettingsController validates on write; re-sanitized here —
	 * defense in depth against a tampered config value), falling
	 * back to BACKUP_FOLDER on anything unusable.
	 */
	private function backupFolderName(string $uid): string
	{
		if ($this->config === null) {
			return self::BACKUP_FOLDER;
		}
		$raw = $this->config->getUserValue($uid, 'vaultcheck', 'webui_settings', '');
		if (!is_string($raw) || $raw === '') {
			return self::BACKUP_FOLDER;
		}
		$decoded = json_decode($raw, true);
		$path = is_array($decoded) ? ($decoded['backup_path'] ?? null) : null;
		if (!is_string($path)) {
			return self::BACKUP_FOLDER;
		}
		$path = trim(trim($path), '/');
		if ($path === '' || mb_strlen($path) > 512
			|| str_contains($path, '..') || str_contains($path, "\0")) {
			return self::BACKUP_FOLDER;
		}
		return $path;
	}

	/**
	 * @return array<string,mixed> unsigned export payload (client signs)
	 */
	public function buildExport(string $uid): array
	{
		$vault = $this->vaultKeys->requireVault($uid);
		$collIds = $this->collectionService->activeCollectionIds($uid);

		// VC-20.1 seat gate: authored collection rows leave the server only
		// for a user allowed to read team data — the export is a read.
		$allowed = $this->seatGate?->access($uid)['allowed'] ?? true;
		$items = [];
		$withheld = 0;
		foreach ($this->items->findAuthoredByUid($uid, $collIds) as $item) {
			if ((int)$item->getTombstone() === 1) {
				continue;
			}
			if (!$allowed && $item->getCollectionId() !== null) {
				$withheld++;
				continue;
			}
			$items[] = ItemService::serialize($item);
		}

		$now = new \DateTime('now', new \DateTimeZone('UTC'));
		$collections = [];
		foreach ($this->members->findForUser($uid) as $member) {
			if ($member->getStatus() !== 'active' || $member->getWrappedCk() === null) {
				continue;
			}
			if ($member->getExpiresAt() !== null && $member->getExpiresAt() <= $now) {
				continue;
			}
			$coll = $this->collections->findById((int)$member->getCollectionId());
			if ($coll === null || (int)$coll->getTombstone() === 1) {
				continue;
			}
			$fmt = static fn (?\DateTime $dt): ?string => $dt?->format(DATE_ATOM);
			$collections[] = [
				'collection_id' => (int)$coll->getId(),
				'name_ct' => $coll->getNameCt(),
				'key_version' => (int)$coll->getKeyVersion(),
				'rotation_pending' => (int)$coll->getRotationPending() === 1,
				'role' => $member->getRole(),
				'status' => $member->getStatus(),
				'source' => $member->getSource(),
				'wrapped_ck' => $member->getWrappedCk(),
				'expires_at' => $fmt($member->getExpiresAt()),
				'created_by' => $coll->getCreatedBy(),
			];
		}

		return [
			'format' => self::FORMAT,
			'format_version' => self::FORMAT_VERSION,
			'exported_at' => $now->format(DATE_ATOM),
			'vault_version' => (int)$vault->getVersion(),
			'vault' => VaultKeyService::serialize($vault),
			'items' => $items,
			'collections' => $collections,
			'seat' => $this->seatGate?->seatBlock($uid, $collIds, $withheld),
		];
	}

	/**
	 * Store a client-signed .vcx archive in the user's Files under
	 * their configured backup folder (default /Vault backups/).
	 *
	 * @return array{path:string,bytes:int}
	 */
	public function saveBackup(string $uid, string $vcx, ?string $ip): array
	{
		if (strlen($vcx) > self::MAX_BACKUP_BYTES) {
			throw new VaultException('export_too_large', 'Export is too large to save as a backup', 413);
		}
		$decoded = json_decode($vcx, true);
		if (!is_array($decoded) || ($decoded['format'] ?? null) !== self::FORMAT
			|| !isset($decoded['mac']) || !is_string($decoded['mac'])) {
			throw new VaultException('validation_failed', 'Invalid export archive', 422);
		}

		$folderName = $this->backupFolderName($uid);
		$userFolder = $this->rootFolder->getUserFolder($uid);
		try {
			$folder = $userFolder->get($folderName);
		} catch (NotFoundException) {
			$folder = $userFolder->newFolder($folderName);
		}
		$name = 'vaultcheck-export-' . (new \DateTime('now', new \DateTimeZone('UTC')))->format('Ymd-His') . '.vcx';
		try {
			$folder->get($name);
			$name = 'vaultcheck-export-' . bin2hex(random_bytes(4)) . '.vcx';
		} catch (NotFoundException) {
			// name is free — expected path
		}
		$file = $folder->newFile($name, $vcx);
		$path = trim((string)$file->getPath(), '/');
		$this->audit->record($uid, 'export_backup', $name, $ip);
		return [
			'path' => $path,
			'bytes' => strlen($vcx),
		];
	}
}
