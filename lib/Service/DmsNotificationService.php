<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Alexander Mäule <info@software-by-design.de>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\VaultCheck\Service;

use OCP\IConfig;
use OCP\IUserManager;
use OCP\L10N\IFactory as L10NFactory;
use OCP\Mail\IMailer;
use OCP\Notification\IManager as INotificationManager;
use OCP\Notification\INotification;
use Psr\Log\LoggerInterface;

/**
 * VC-19 notification leg — NC notifications + email for every release-
 * relevant event. Metadata-only by contract (NFR notifications): the
 * subject kinds below carry day counts and peer names, NEVER item
 * names, ciphertext, keys, or package contents. Strings are localized
 * in the RECIPIENT's language (L5-06 plural rules honored).
 *
 * All sends are best-effort: a notification/mail outage must never
 * break the state machine — failures are logged, never rethrown.
 */
class DmsNotificationService
{
	private const APP = 'vaultcheck';
	/**
	 * Owner-triggered trustee mails dedupe to one per (kind, owner,
	 * trustee) per day. Without this, add/remove/config churn is an
	 * uncapped mail + notification relay against the trustee (MOMOS
	 * 2026-12-15 finding 1). State transitions driven by the check-in
	 * job (warn/pending/released/available/claimed) carry their own
	 * sent-list in the DMS row and are not churn-guarded here.
	 */
	private const CHURN_WINDOW = 86400;
	/**
	 * Per-pair dedupe is keyed on the trustee the attacker chooses, so it
	 * bounds repeat mail to ONE victim but not victim rotation (MOMOS
	 * 2026-12-21: add/remove 20 trustees, repeat with the next 20). This
	 * attacker-uncontrolled dimension caps owner-triggered trustee mail per
	 * day across all victims.
	 */
	public const OWNER_DAILY_MAIL_CAP = 20;
	/** Churn keys older than this are dead weight; swept by RetentionPurgeJob. */
	public const CHURN_KEY_RETENTION_SECONDS = 172800;

	public function __construct(
		private readonly INotificationManager $notifications,
		private readonly IMailer $mailer,
		private readonly L10NFactory $l10nFactory,
		private readonly IConfig $config,
		private readonly IUserManager $userManager,
		private readonly LoggerInterface $logger,
	) {
	}

	/** Deadline approaching — $daysLeft until pending_release opens. */
	public function warnOwner(string $owner, int $daysLeft): void
	{
		$this->send($owner, 'dms_warn', ['days' => $daysLeft], 'warn');
	}

	/** Deadline passed; veto window runs for $vetoDays days. */
	public function pendingOpened(string $owner, int $vetoDays): void
	{
		$this->send($owner, 'dms_pending', ['days' => $vetoDays], 'pending');
	}

	/** Veto window elapsed — trustee packages are now claimable. */
	public function releasedToOwner(string $owner): void
	{
		$this->send($owner, 'dms_released', [], 'released');
	}

	/** Trustee leg: a package addressed to them is claimable. */
	public function availableToTrustee(string $trustee, string $owner): void
	{
		$this->send($trustee, 'dms_available', ['owner' => $this->name($owner)], 'available');
	}

	/** Anti-takeover: trustee learns they were newly named. */
	public function trusteeAdded(string $trustee, string $owner): void
	{
		if ($this->churnGuard('ta_' . sha1($owner . '/' . $trustee), $owner)) {
			return;
		}
		$this->send($trustee, 'dms_trustee_added', ['owner' => $this->name($owner)], 'trustee_added');
	}

	/** Anti-takeover: trustee learns the package was revoked/account lost. */
	public function trusteeRemoved(string $trustee, string $owner): void
	{
		if ($this->churnGuard('tr_' . sha1($owner . '/' . $trustee), $owner)) {
			return;
		}
		$this->send($trustee, 'dms_trustee_removed', ['owner' => $this->name($owner)], 'trustee_removed');
	}

	/** Anti-takeover: trustees learn the owner shortened the interval. */
	public function trusteeConfigChanged(string $trustee, string $owner): void
	{
		if ($this->churnGuard('cc_' . sha1($owner . '/' . $trustee), $owner)) {
			return;
		}
		$this->send($trustee, 'dms_config_changed', ['owner' => $this->name($owner)], 'config_changed');
	}

	/** CK rotated under a scoped collection — owner must re-seal. */
	public function rekeyRequired(string $owner): void
	{
		if ($this->churnGuard('rk_' . sha1($owner), $owner)) {
			return;
		}
		$this->send($owner, 'dms_rekey', [], 'rekey');
	}

	/** Owner learns a trustee claimed the released package. */
	public function claimed(string $owner, string $trustee): void
	{
		$this->send($owner, 'dms_claimed', ['trustee' => $this->name($trustee)], 'claimed');
	}

	// ── plumbing ────────────────────────────────────────────────────────

	/**
	 * True when this key already fired within CHURN_WINDOW or the owner's
	 * daily ceiling is spent. Stamps BEFORE the send attempt: a failing
	 * mailer must not unlock a retry flood.
	 */
	private function churnGuard(string $key, string $owner): bool
	{
		$now = time();
		$stored = 'vc_ntfy_' . $key;
		$last = (int)$this->config->getAppValue(self::APP, $stored, '0');
		if ($now - $last < self::CHURN_WINDOW) {
			return true;
		}
		// The per-pair key above is keyed on the victim, a dimension the
		// attacker chooses. The daily owner budget is not: rotating victims
		// cannot buy more mail than this per day.
		$budgetKey = 'vc_ntfy_cap_' . sha1($owner) . '_' . gmdate('Ymd', $now);
		$spent = (int)$this->config->getAppValue(self::APP, $budgetKey, '0');
		if ($spent >= self::OWNER_DAILY_MAIL_CAP) {
			return true;
		}
		$this->config->setAppValue(self::APP, $budgetKey, (string)($spent + 1));
		$this->config->setAppValue(self::APP, $stored, (string)$now);
		return false;
	}

	/**
	 * Delete churn/budget keys past their retention window (daily job leg).
	 * Every mailed (kind, owner, trustee) pair otherwise leaves a permanent
	 * appconfig row; the budget keys add one per owner per active day.
	 */
	public function purgeChurnState(int $keepSeconds = self::CHURN_KEY_RETENTION_SECONDS): int
	{
		$cutoff = time() - $keepSeconds;
		$deleted = 0;
		foreach ($this->config->getAppKeys(self::APP) as $key) {
			if (!str_starts_with($key, 'vc_ntfy_')) {
				continue;
			}
			$value = (string)$this->config->getAppValue(self::APP, $key, '');
			if (str_starts_with($key, 'vc_ntfy_cap_')) {
				$dt = \DateTimeImmutable::createFromFormat('!Ymd', substr($key, -8), new \DateTimeZone('UTC'));
				$expired = $dt !== false && $dt->getTimestamp() < $cutoff;
			} else {
				$expired = ctype_digit($value) && (int)$value < $cutoff;
			}
			if ($expired) {
				$this->config->deleteAppValue(self::APP, $key);
				$deleted++;
			}
		}
		return $deleted;
	}

	private function name(string $uid): string
	{
		return $this->userManager->get($uid)?->getDisplayName() ?? $uid;
	}

	private function send(string $uid, string $subject, array $params, string $mailKind): void
	{
		$this->sendNotification($uid, $subject, $params);
		$this->sendMail($uid, $subject, $params, $mailKind);
	}

	private function sendNotification(string $uid, string $subject, array $params): void
	{
		try {
			$n = $this->notifications->createNotification();
			$n->setApp(self::APP)
				->setUser($uid)
				->setDateTime(new \DateTime('now', new \DateTimeZone('UTC')))
				->setObject('dms', 'switch')
				->setSubject($subject, $params);
			$this->notifications->notify($n);
		} catch (\Throwable $e) {
			$this->logger->warning('vaultcheck DMS notification failed for ' . $uid . ': ' . $e->getMessage());
		}
	}

	private function sendMail(string $uid, string $subject, array $params, string $kind): void
	{
		// outbound-mail-guard:ok — lifecycle transition kinds are durably edge-deduped
		// in the DMS row sent-state by the owning check-in transition; owner-triggered
		// churn kinds pass through the appconfig-backed per-(kind,owner,trustee) daily
		// churnGuard before reaching this bounded metadata-only send path.
		$user = $this->userManager->get($uid);
		$address = $user?->getEMailAddress();
		if ($address === null || $address === '') {
			return;
		}
		try {
			$lang = $this->config->getUserValue($uid, 'core', 'lang', '');
			$l = $this->l10nFactory->get(self::APP, $lang === '' ? null : $lang);
			$days = is_int($params['days'] ?? null) ? $params['days'] : 0;
			[$subjectLine, $body] = match ($kind) {
				'warn' => [
					$l->t('VaultCheck: check-in due soon'),
					$l->n('Your VaultCheck check-in is due within %n day. Unlock your vault to stay in control.', 'Your VaultCheck check-in is due within %n days. Unlock your vault to stay in control.', $days),
				],
				'pending' => [
					$l->t('VaultCheck: handover pending — veto now'),
					$l->n('You missed your check-in. Your handover will be released to your trustee in %n day unless you open VaultCheck and veto it.', 'You missed your check-in. Your handover will be released to your trustees in %n days unless you open VaultCheck and veto it.', $days),
				],
				'released' => [
					$l->t('VaultCheck: handover released'),
					$l->t('Your check-in deadline and veto window have passed. Your trustee packages can now be claimed. If you are reading this, open VaultCheck to review and revoke trustees.'),
				],
				'available' => [
					$l->t('VaultCheck: a handover is available to you'),
					$l->t('%s has released a trusted handover package to you. Open VaultCheck to claim it.', [$params['owner'] ?? '']),
				],
				'trustee_added' => [
					$l->t('VaultCheck: you were named a trustee'),
					$l->t('%s named you as a trustee for their vault handover. No action is needed unless a handover is released.', [$params['owner'] ?? '']),
				],
				'trustee_removed' => [
					$l->t('VaultCheck: trustee handover withdrawn'),
					$l->t('%s is no longer handing their vault over to you.', [$params['owner'] ?? '']),
				],
				'config_changed' => [
					$l->t('VaultCheck: handover settings changed'),
					$l->t('%s shortened their check-in interval — the handover to you may trigger sooner.', [$params['owner'] ?? '']),
				],
				'rekey' => [
					$l->t('VaultCheck: re-seal a trustee package'),
					$l->t('You rotated a shared vault key that a trustee package covers. Re-seal the package in VaultCheck so the trustee receives the current key.'),
				],
				'claimed' => [
					$l->t('VaultCheck: a trustee claimed the handover'),
					$l->t('%s claimed your handover package.', [$params['trustee'] ?? '']),
				],
				default => throw new \LogicException('unknown dms mail kind'),
			};
			$message = $this->mailer->createMessage();
			$message->setTo([$address => $user->getDisplayName()]);
			$message->setSubject($subjectLine);
			$message->setBody($body, 'text/plain');
			$this->mailer->send($message);
		} catch (\Throwable $e) {
			// Mail is best-effort (instance may not have SMTP configured).
			$this->logger->info('vaultcheck DMS mail to ' . $uid . ' skipped: ' . $e->getMessage());
		}
	}
}
