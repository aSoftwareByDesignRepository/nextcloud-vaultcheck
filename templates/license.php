<?php
declare(strict_types=1);
/**
 * Admin license page (VC-06 VM-01) — app-admin only (enforced in
 * PageController::license). Content is the canonical shared Check-family
 * license page via parts/license-panel.php.
 *
 * @var array $_ @var \OCP\IL10N $l
 */

\OCP\Util::addScript('vaultcheck', 'common/l10n-boot');
\OCP\Util::addTranslations('vaultcheck');
foreach ([
	'common/tokens', 'common/shell-chrome', 'common/app-layout', 'common/navigation',
	'common/mobile-nav', 'common/form-controls', 'common/page-patterns',
	// vaultcheck-main carries the nav-footer (Help popover) styles —
	// page-start renders the footer on every shell page, so omitting it
	// here left Help unstyled (36px) and dead (20261215).
	'common/badges', 'common/surfaces', 'vaultcheck-main', 'common/license-page', 'app',
] as $vcStyle) {
	\OCP\Util::addStyle('vaultcheck', $vcStyle);
}
foreach ([
	'common/app-feedback', 'common/mobile-nav', 'common/license-page',
] as $vcScript) {
	\OCP\Util::addScript('vaultcheck', $vcScript);
}

include __DIR__ . '/common/page-start.php';
include __DIR__ . '/parts/license-panel.php';
require __DIR__ . '/common/page-end.php';
