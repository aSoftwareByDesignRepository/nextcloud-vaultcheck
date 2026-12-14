<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Alexander Mäule <info@software-by-design.de>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\VaultCheck\Service;

use OCA\VaultCheck\Db\CompanionToken;
use OCA\VaultCheck\Db\CompanionTokenMapper;
use OCP\AppFramework\Utility\ITimeFactory;

/**
 * SEC-B06 server half: 90 d TTL for companion app-password credentials.
 *
 * Nextcloud authtokens carry no `created` column, so age is tracked per
 * token hash in `vc_comp_token` from the first companion request that
 * presented it (deviation logged in the VC-06 matrix — mechanism
 * equivalent: a rotated credential is a new hash → fresh window; a
 * revoked/deleted credential never reaches here because token login
 * fails earlier).
 */
class CompanionTokenService
{
	public const TTL_SECONDS = 90 * 24 * 3600;
	/** Rows older than TTL + slack are dead weight — sweep opportunity. */
	private const PURGE_AFTER_SECONDS = 120 * 24 * 3600;

	public function __construct(
		private readonly CompanionTokenMapper $tokens,
		private readonly ITimeFactory $timeFactory,
	) {
	}

	public static function hashSecret(string $secret): string
	{
		return hash('sha256', $secret);
	}

	/**
	 * True when the presented credential exceeds the TTL. Records the
	 * first sighting on first use — never throws.
	 */
	public function isExpired(string $tokenSecret, string $uid): bool
	{
		$now = $this->timeFactory->getTime();
		$hash = self::hashSecret($tokenSecret);
		$row = $this->tokens->findByTokenHash($hash);
		if ($row === null) {
			$row = new CompanionToken();
			$row->setTokenHash($hash);
			$row->setUid($uid);
			$row->setFirstSeenAt($now);
			try {
				$this->tokens->insert($row);
			} catch (\Throwable) {
				// Concurrent first use — the loser re-reads the winner's row.
				$row = $this->tokens->findByTokenHash($hash);
				if ($row === null) {
					return false;
				}
			}
			if ($now - $row->getFirstSeenAt() > self::PURGE_AFTER_SECONDS) {
				$this->tokens->purgeOlderThan($now - self::PURGE_AFTER_SECONDS);
			}
			return false;
		}
		return ($now - $row->getFirstSeenAt()) > self::TTL_SECONDS;
	}

	/** GDPR/hygiene: drop tracking rows when the account goes away. */
	public function eraseUser(string $uid): void
	{
		$this->tokens->deleteByUid($uid);
	}
}
