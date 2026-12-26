<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Alexander Mäule <info@software-by-design.de>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\VaultCheck\BackgroundJob;

use OCA\VaultCheck\Db\AuditMapper;
use OCA\VaultCheck\Db\ClaimMapper;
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
		private readonly ClaimMapper $claims,
		private readonly \OCA\VaultCheck\Service\AgentService $agents,
		private readonly \OCA\VaultCheck\Service\DmsNotificationService $dmsNotify,
		private readonly LoggerInterface $logger,
		private readonly ?\OCA\VaultCheck\Db\HandoverMapper $handovers = null,
	) {
		parent::__construct($time);
		$this->setInterval(86400);
	}

	protected function run($argument): void
	{
		$now = new \DateTime('now', new \DateTimeZone('UTC'));
		$auditCutoff = (clone $now)->modify('-90 days');
		$tombstoneCutoff = (clone $now)->modify('-90 days');
		$challengeCutoff = (clone $now)->modify('-1 day');
		$collectionCutoff = (clone $now)->modify('-30 days');
		// VC-12: never-claimed (and claimed) entries purge at ttl+30 d.
		$claimCutoff = (clone $now)->modify('-30 days');

		$failures = [];

		// VC-02 / SEC-B02: audit rows >90 d.
		try {
			$auditDeleted = $this->audit->deleteOlderThan($auditCutoff);
		} catch (\Throwable $e) {
			$this->logger->warning('VaultCheck retention purge: audit purge leg failed', ['exception' => $e]);
			$failures[] = 'audit';
			$auditDeleted = 0;
		}

		// Revisions purge with the parent item (no orphan ciphertext).
		try {
			foreach ($this->items->findTombstonesBefore($tombstoneCutoff) as $row) {
				$this->revisions->deleteForItem($row['collection_id'], $row['item_id']);
			}
		} catch (\Throwable $e) {
			$this->logger->warning('VaultCheck retention purge: item-revisions purge leg failed', ['exception' => $e]);
			$failures[] = 'item-revisions';
		}
		try {
			$itemsDeleted = $this->items->deleteTombstonesBefore($tombstoneCutoff);
		} catch (\Throwable $e) {
			$this->logger->warning('VaultCheck retention purge: item purge leg failed', ['exception' => $e]);
			$failures[] = 'items';
			$itemsDeleted = 0;
		}

		try {
			$unlocksDeleted = $this->unlocks->deleteExpiredBefore($challengeCutoff);
		} catch (\Throwable $e) {
			$this->logger->warning('VaultCheck retention purge: unlock-challenge purge leg failed', ['exception' => $e]);
			$failures[] = 'unlocks';
			$unlocksDeleted = 0;
		}

		// Expired memberships flipped; removed member rows >90 d purged.
		try {
			$expiredMemberships = $this->collectionService->expireDueMemberships();
		} catch (\Throwable $e) {
			$this->logger->warning('VaultCheck retention purge: membership-expiry leg failed', ['exception' => $e]);
			$failures[] = 'expired-memberships';
			$expiredMemberships = 0;
		}
		try {
			$membersDeleted = $this->members->deleteRemovedBefore($auditCutoff);
		} catch (\Throwable $e) {
			$this->logger->warning('VaultCheck retention purge: removed-member purge leg failed', ['exception' => $e]);
			$failures[] = 'removed-members';
			$membersDeleted = 0;
		}

		// Tombstoned collections >30 d (children purged first).
		try {
			foreach ($this->collections->findTombstonedBefore($collectionCutoff) as $coll) {
				$collId = (int)$coll->getId();
				$this->revisions->deleteByCollection($collId);
				$this->items->deleteByCollection($collId);
				$this->members->deleteByCollection($collId);
				$this->groups->deleteByCollection($collId);
			}
		} catch (\Throwable $e) {
			$this->logger->warning('VaultCheck retention purge: collection-child purge leg failed', ['exception' => $e]);
			$failures[] = 'collection-children';
		}
		try {
			$collectionsDeleted = $this->collections->deleteTombstonedBefore($collectionCutoff);
		} catch (\Throwable $e) {
			$this->logger->warning('VaultCheck retention purge: collection purge leg failed', ['exception' => $e]);
			$failures[] = 'collections';
			$collectionsDeleted = 0;
		}

		try {
			$claimsDeleted = $this->claims->deleteExpiredBefore($claimCutoff);
		} catch (\Throwable $e) {
			$this->logger->warning('VaultCheck retention purge: claim purge leg failed', ['exception' => $e]);
			$failures[] = 'claims';
			$claimsDeleted = 0;
		}

		// VC-11: grants expire at ttl+30 d; orphan view rows die with them.
		try {
			$agentsDeleted = $this->agents->purgeExpired();
		} catch (\Throwable $e) {
			$this->logger->warning('VaultCheck retention purge: agent grant purge leg failed', ['exception' => $e]);
			$failures[] = 'agents';
			$agentsDeleted = 0;
		}

		// VC-19: terminal trustee packages (revoked/claimed) purge at 90 d.
		try {
			$handoversDeleted = $this->handovers?->deleteTerminalBefore($auditCutoff) ?? 0;
		} catch (\Throwable $e) {
			$this->logger->warning('VaultCheck retention purge: handover purge leg failed', ['exception' => $e]);
			$failures[] = 'handovers';
			$handoversDeleted = 0;
		}

		// DMS mail churn/budget keys are dead after their window.
		try {
			$mailKeysDeleted = $this->dmsNotify->purgeChurnState();
		} catch (\Throwable $e) {
			$this->logger->warning('VaultCheck retention purge: DMS mail-key purge leg failed', ['exception' => $e]);
			$failures[] = 'mail-keys';
			$mailKeysDeleted = 0;
		}

		if ($failures !== []) {
			$this->logger->error('VaultCheck retention purge: partial sweep — aborted legs: ' . implode(',', $failures), [
				'audit' => $auditDeleted,
				'items' => $itemsDeleted,
				'unlocks' => $unlocksDeleted,
				'expired_members' => $expiredMemberships,
				'removed_members_purged' => $membersDeleted,
				'collections' => $collectionsDeleted,
				'claims' => $claimsDeleted,
				'agents' => $agentsDeleted,
				'handovers' => $handoversDeleted,
				'mail_keys' => $mailKeysDeleted,
				'failed_legs' => $failures,
			]);
			return;
		}

		$this->logger->info('VaultCheck retention purge: audit={audit} items={items} unlocks={unlocks} expired_members={members} removed_members_purged={removed} collections={collections} claims={claims} agents={agents} handovers={handovers} mail_keys={mail_keys}', [
			'audit' => $auditDeleted,
			'items' => $itemsDeleted,
			'unlocks' => $unlocksDeleted,
			'members' => $expiredMemberships,
			'removed' => $membersDeleted,
			'collections' => $collectionsDeleted,
			'claims' => $claimsDeleted,
			'agents' => $agentsDeleted,
			'handovers' => $handoversDeleted,
			'mail_keys' => $mailKeysDeleted,
		]);
	}
}
