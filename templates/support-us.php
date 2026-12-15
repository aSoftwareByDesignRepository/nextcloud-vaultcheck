<?php
declare(strict_types=1);
/**
 * Support & us admin page (DESIGN-SYSTEM §13.2 family standard) —
 * Check Partner / invoiceable care beside the License page. App admins
 * only (enforced in PageController::supportUs). Informational CTAs
 * only — never gates AGPL use of the app.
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
	'common/badges', 'common/surfaces', 'vaultcheck-main', 'common/license-page', 'vc', 'app',
] as $vcStyle) {
	\OCP\Util::addStyle('vaultcheck', $vcStyle);
}
foreach ([
	'common/app-feedback', 'common/mobile-nav',
] as $vcScript) {
	\OCP\Util::addScript('vaultcheck', $vcScript);
}

include __DIR__ . '/common/page-start.php';

$supportUsLanguageCode = method_exists($l, 'getLanguageCode') ? (string)$l->getLanguageCode() : 'en';
$supportUsCssPrefix = 'vc';
$supportUsShellPrefix = 'vc';
$supportUsBtnPrimaryClass = 'vc-btn vc-btn--primary';
$supportUsBtnSecondaryClass = 'vc-btn vc-btn--secondary';
$supportUsPresentation = 'page';
$supportUsLinks = new \OCA\VaultCheck\Support\SupportUsLinks(
	'VaultCheck',
	true,
	isset($_['licensePageUrl']) ? (string)$_['licensePageUrl'] : ''
);
include __DIR__ . '/parts/support-us-section.php';

require __DIR__ . '/common/page-end.php';
