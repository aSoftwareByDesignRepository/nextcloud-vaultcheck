<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Alexander Mäule <info@software-by-design.de>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\VaultCheck\BackgroundJob;

use OCA\VaultCheck\Db\AuditMapper;
use OCA\VaultCheck\Db\ItemMapper;
use OCA\VaultCheck\Db\UnlockMapper;
use OCP\AppFramework\Utility\ITimeFactory;
use OCP\BackgroundJob\TimedJob;
use Psr\Log\LoggerInterface;

/**
 * Daily retention sweep (VC-02 / SEC-B02): audit rows >90 d, tombstoned
 * items >90 d after deletion, and unlock challenges expired >1 d ago.
 */
class RetentionPurgeJob extends TimedJob
{
	public function __construct(
		ITimeFactory $time,
		private readonly AuditMapper $audit,
		private readonly ItemMapper $items,
		private readonly UnlockMapper $unlocks,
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

			$auditDeleted = $this->audit->deleteOlderThan($auditCutoff);
			$itemsDeleted = $this->items->deleteTombstonesBefore($tombstoneCutoff);
			$unlocksDeleted = $this->unlocks->deleteExpiredBefore($challengeCutoff);

			$this->logger->info('VaultCheck retention purge: audit={audit} items={items} unlocks={unlocks}', [
				'audit' => $auditDeleted,
				'items' => $itemsDeleted,
				'unlocks' => $unlocksDeleted,
			]);
		} catch (\Throwable $e) {
			$this->logger->error('VaultCheck retention purge failed: ' . $e->getMessage(), ['exception' => $e]);
		}
	}
}
