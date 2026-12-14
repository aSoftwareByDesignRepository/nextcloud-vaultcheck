<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Alexander Mäule <info@software-by-design.de>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\VaultCheck\Repair;

use OCA\VaultCheck\BackgroundJob\RetentionPurgeJob;
use OCP\BackgroundJob\IJobList;
use OCP\IConfig;
use OCP\Migration\IOutput;
use OCP\Migration\IRepairStep;

/**
 * Install-time defaults: generate the audit pepper system value on first
 * install when the operator has not set one (SEC-B02). When unset, the
 * AuditService falls back to a secret-derived value — generating a real
 * random pepper here makes the primary path the norm. Idempotent: an
 * existing value is never overwritten. The pepper lives in system config
 * (config.php), NEVER in the database.
 */
class EnsureVaultCheckDefaults implements IRepairStep
{
	public function __construct(
		private readonly IConfig $config,
		private readonly IJobList $jobs,
	) {
	}

	public function getName(): string
	{
		return 'Ensure VaultCheck defaults (audit pepper)';
	}

	public function run(IOutput $output): void
	{
		$existing = '';
		try {
			$existing = $this->config->getSystemValueString('vaultcheck_audit_pepper', '');
		} catch (\Throwable) {
			$existing = '';
		}
		if ($existing === '') {
			$this->config->setSystemValue('vaultcheck_audit_pepper', bin2hex(random_bytes(32)));
			$output->info('VaultCheck: generated vaultcheck_audit_pepper system value');
		} else {
			$output->info('VaultCheck: audit pepper already configured');
		}

		// Schedule the daily retention purge (VC-02/SEC-B02). NC does
		// not auto-schedule TimedJob services; without this row the
		// 90-day sweeps never run. JobList::add() is idempotent.
		$this->jobs->add(RetentionPurgeJob::class);
		$output->info('VaultCheck: retention purge job scheduled');
		// VC-19: hourly dead man's switch transitions (warn → pending → release).
		$this->jobs->add(\OCA\VaultCheck\BackgroundJob\DmsTransitionJob::class);
		$output->info('VaultCheck: DMS transition job scheduled');
	}
}
