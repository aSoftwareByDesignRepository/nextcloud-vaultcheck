<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Alexander Mäule <info@software-by-design.de>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\VaultCheck\BackgroundJob;

use OCA\VaultCheck\Service\DmsService;
use OCP\AppFramework\Utility\ITimeFactory;
use OCP\BackgroundJob\TimedJob;
use Psr\Log\LoggerInterface;

/**
 * VC-19 release state machine leg: hourly scan of armed/pending
 * switches — fires warn-threshold mails, opens the veto window at the
 * check-in deadline, releases trustee packages when it elapses.
 */
class DmsTransitionJob extends TimedJob
{
	public function __construct(
		ITimeFactory $time,
		private readonly DmsService $dms,
		private readonly LoggerInterface $logger,
	) {
		parent::__construct($time);
		$this->setInterval(3600);
	}

	protected function run($argument): void
	{
		$this->dms->runTransitions();
	}
}
