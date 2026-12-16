<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Alexander Mäule <info@software-by-design.de>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\VaultCheck\Notification;

use OCP\IURLGenerator;
use OCP\L10N\IFactory;
use OCP\Notification\INotification;
use OCP\Notification\INotifier;
use OCP\Notification\UnknownNotificationException;

/**
 * VC-19 notifier — renders DMS notification subjects in the recipient's
 * locale. Metadata-only (NFR notifications): subjects carry day counts
 * and peer display names only, never item names or secrets.
 */
class Notifier implements INotifier
{
	public function __construct(
		private readonly IFactory $l10nFactory,
		private readonly IURLGenerator $url,
	) {
	}

	public function getID(): string
	{
		return 'vaultcheck';
	}

	public function getName(): string
	{
		return 'VaultCheck';
	}

	public function prepare(INotification $notification, string $languageCode): INotification
	{
		if ($notification->getApp() !== 'vaultcheck' || $notification->getObjectType() !== 'dms') {
			throw new UnknownNotificationException('Unknown notification');
		}
		$l = $this->l10nFactory->get('vaultcheck', $languageCode);
		$subjectParams = $notification->getSubjectParameters();
		$days = is_int($subjectParams['days'] ?? null) ? $subjectParams['days'] : 0;
		$owner = is_string($subjectParams['owner'] ?? null) ? $subjectParams['owner'] : '';
		$trustee = is_string($subjectParams['trustee'] ?? null) ? $subjectParams['trustee'] : '';

		$subject = match ($notification->getSubject()) {
			'dms_warn' => $l->n('Your vault check-in is due within %n day', 'Your vault check-in is due within %n days', $days),
			'dms_pending' => $l->n('Check-in missed — handover to your trustees opens in %n day. Veto now.', 'Check-in missed — handover to your trustees opens in %n days. Veto now.', $days),
			'dms_released' => $l->t('Your handover was released — trustee packages can now be claimed'),
			'dms_available' => $l->t('%s released a trusted handover to you — you can claim it now', [$owner]),
			'dms_trustee_added' => $l->t('%s named you as a handover trustee', [$owner]),
			'dms_trustee_removed' => $l->t('%s withdrew the handover to you', [$owner]),
			'dms_config_changed' => $l->t('%s shortened their check-in interval — the handover may trigger sooner', [$owner]),
			'dms_rekey' => $l->t('A shared vault key rotated — re-seal a trustee package in VaultCheck'),
			'dms_claimed' => $l->t('%s claimed your handover package', [$trustee]),
			default => throw new UnknownNotificationException('Unknown subject'),
		};

		$notification->setParsedSubject($subject)
			->setLink($this->url->linkToRouteAbsolute('vaultcheck.page.index'))
			->setIcon($this->url->getAbsoluteURL($this->url->imagePath('vaultcheck', 'app-dark.svg')));
		return $notification;
	}
}
