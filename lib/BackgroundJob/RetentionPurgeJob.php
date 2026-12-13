<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Alexander Mäule <info@software-by-design.de>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\VaultCheck\BackgroundJob;

use OCA\VaultCheck\Db\AuditMapper;
use OCA\VaultCheck\Db\CollectionMapper;
use OCA\VaultCheck\Db\CollGroupMapper;
use OCA\VaultCheck\Db\CollMemberMapper;
use OCA\VaultCheck\Db\ItemMapper;
use OCA\VaultCheck\Db\ItemRevMapper;
use OCA\VaultCheck\Db\UnlockMapper;
use OCA\VaultCheck\Service\CollectionService;
use OCP\AppFramework\Utility\ITimeFactory;
use OCP\BackgroundJob\TimedJob;
use Psr\Log\LoggerInterface;

/**
 * Daily retention sweep (VC-02 / SEC-B02 / VC-08 ceilings): audit rows
 * >90 d, tombstoned items >90 d (revisions purged with the parent),
 * unlock challenges expired >1 d, expired memberships flipped,
 * removed member rows >90 d, tombstoned collections >30 d (children
 * purged first).
 */
class RetentionPurgeJob extends TimedJob
{
	public function __construct(
		ITimeFactory $time,
		private readonly AuditMapper $audit,
		private readonly ItemMapper $items,
		private readonly UnlockMapper $unlocks,
		private readonly CollMemberMapper $members,
		private readonly CollectionMapper $collections,
		private readonly CollGroupMapper $groups,
		private readonly ItemRevMapper $revisions,
		private readonly CollectionService $collectionService,
		private readonly LoggerInterface $logger,
	) {
		parent::__construct($time);
		$this->setInterval(86400);
	}

	protected function run($argument): void
	{
		try {
			$now = new \DateTime('now', new \DateTimeZone('UTC'));
			$auditCutoff = (clone $now)->modify('-90 days');
			$tombstoneCutoff = (clone $now)->modify('-90 days');
			$challengeCutoff = (clone $now)->modify('-1 day');
			$collectionCutoff = (clone $now)->modify('-30 days');

			$auditDeleted = $this->audit->deleteOlderThan($auditCutoff);
			// Revisions purge with the parent item (no orphan ciphertext).
			foreach ($this->items->findTombstonesBefore($tombstoneCutoff) as $row) {
				$this->revisions->deleteForItem($row['collection_id'], $row['item_id']);
			}
			$itemsDeleted = $this->items->deleteTombstonesBefore($tombstoneCutoff);
			$unlocksDeleted = $this->unlocks->deleteExpiredBefore($challengeCutoff);

			$expiredMemberships = $this->collectionService->expireDueMemberships();
			$membersDeleted = $this->members->deleteRemovedBefore($auditCutoff);

			$collectionsDeleted = 0;
			foreach ($this->collections->findTombstonedBefore($collectionCutoff) as $coll) {
				$collId = (int)$coll->getId();
				$this->revisions->deleteByCollection($collId);
				$this->items->deleteByCollection($collId);
				$this->members->deleteByCollection($collId);
				$this->groups->deleteByCollection($collId);
			}
			$collectionsDeleted = $this->collections->deleteTombstonedBefore($collectionCutoff);

			$this->logger->info('VaultCheck retention purge: audit={audit} items={items} unlocks={unlocks} expired_members={members} removed_members_purged={removed} collections={collections}', [
				'audit' => $auditDeleted,
				'items' => $itemsDeleted,
				'unlocks' => $unlocksDeleted,
				'members' => $expiredMemberships,
				'removed' => $membersDeleted,
				'collections' => $collectionsDeleted,
			]);
		} catch (\Throwable $e) {
			$this->logger->error('VaultCheck retention purge failed: ' . $e->getMessage(), ['exception' => $e]);
		}
	}
}
