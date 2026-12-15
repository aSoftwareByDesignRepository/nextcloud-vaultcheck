<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Alexander Mäule <info@software-by-design.de>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\VaultCheck\Service;

use OCA\VaultCheck\Exception\VaultException;
use OCP\AppFramework\Utility\ITimeFactory;
use OCP\IConfig;

/**
 * VC-20.1 team-data seat gate: reading or writing items that belong to a
 * collection (collection_id IS NOT NULL) requires a licensed seat — on
 * every client class. Personal-vault items are never gated.
 *
 * Design notes:
 * - There is no reliable client-class distinction at the HTTP boundary
 *   (extension and web share the cookie-session contract), so the gate is
 *   per-USER, not per-client. Enforcement lives entirely server-side.
 * - The seat check reuses the companion-gate semantics verbatim
 *   (LicenseService::assertMobileAccess): assigned seat within the
 *   licensed limit on a live plan, or a self-assigned gratis seat. One
 *   seat model — no parallel licensing stack.
 * - A one-time grace window (app config `coll_gate_grace_until`, set by
 *   EnsureVaultCheckDefaults at activation when collections already
 *   exist) keeps unseated members reading for 90 days after upgrade.
 * - Gate failure fails CLOSED on collections and never touches personal
 *   rows or the E2E crypto path — withholding is delivery-layer only.
 * - `flipToAllowed` tracks the last delivered entitlement per user so the
 *   items endpoint can force one sync_reset on a 0→1 transition
 *   (watermark deltas alone would never re-deliver withheld rows).
 */
class CollectionSeatGate
{
	public const GRACE_SECONDS = 7776000; // 90 days
	private const APP_ID = 'vaultcheck';
	private const KEY_GRACE_UNTIL = 'coll_gate_grace_until';
	private const KEY_LAST_ALLOWED = 'coll_gate_allowed';

	public function __construct(
		private readonly LicenseService $license,
		private readonly IConfig $config,
		private readonly ITimeFactory $timeFactory,
	) {
	}

	/**
	 * Does this user hold a working seat right now? Reuses the companion
	 * seat ladder (incl. gratis self-assign). Any failure answers false —
	 * the gate fails closed on team data.
	 */
	public function hasSeat(string $uid): bool
	{
		try {
			$this->license->assertMobileAccess($uid);
			return true;
		} catch (\Throwable) {
			return false;
		}
	}

	/** Epoch the grace window ends; 0 when no grace was activated. */
	public function graceUntil(): int
	{
		return (int)$this->config->getAppValue(self::APP_ID, self::KEY_GRACE_UNTIL, '0');
	}

	/**
	 * @return array{has_seat: bool, grace_until: ?int, allowed: bool}
	 */
	public function access(string $uid): array
	{
		$hasSeat = $this->hasSeat($uid);
		$graceUntil = $this->graceUntil();
		$grace = !$hasSeat && $graceUntil > $this->timeFactory->getTime();
		return [
			'has_seat' => $hasSeat,
			'grace_until' => $grace ? $graceUntil : null,
			'allowed' => $hasSeat || $grace,
		];
	}

	/**
	 * Wire-facing seat block for item responses.
	 *
	 * @param list<int> $collectionIds collections the user is a member of
	 * @return array{requires_seat: bool, has_seat: bool, grace_until: ?int, withheld: int}
	 */
	public function seatBlock(string $uid, array $collectionIds, int $withheld): array
	{
		$access = $this->access($uid);
		return [
			'requires_seat' => $collectionIds !== [],
			'has_seat' => $access['has_seat'],
			'grace_until' => $access['grace_until'],
			'withheld' => $withheld,
		];
	}

	/**
	 * Write gate: creating or moving items into a collection needs an
	 * allowed (seated or in-grace) user. Members get 403 seat_required;
	 * non-members never reach this (membership checks run first).
	 *
	 * @throws VaultException
	 */
	public function assertWriteAllowed(string $uid): void
	{
		if (!$this->access($uid)['allowed']) {
			throw new VaultException('seat_required', 'A licence seat is required for shared items.', 403);
		}
	}

	/**
	 * Record the delivered entitlement and report a 0→1 transition.
	 * True means previously withheld rows can now be delivered — callers
	 * force a sync_reset so clients rebuild from a full pull. The
	 * 1→0 direction deliberately does NOT reset: clients keep cached
	 * ciphertext but hide it while has_seat is false.
	 */
	public function flipToAllowed(string $uid, bool $allowed): bool
	{
		$prev = $this->config->getUserValue($uid, self::APP_ID, self::KEY_LAST_ALLOWED, '');
		$this->config->setUserValue($uid, self::APP_ID, self::KEY_LAST_ALLOWED, $allowed ? '1' : '0');
		return $prev === '0' && $allowed;
	}
}
