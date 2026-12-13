<?php
/**
 * VaultCheck page chrome — design-system Check-family shell.
 * Shared component: apps/_shared/check-shell (synced — do not edit in-app).
 *
 * @var array $_
 * @var \OCP\IL10N $l
 *
 * Expected params:
 *   pageId, pageTitle, pageHelp, pageIcon (IconCatalog name),
 *   roleLabel (scope-strip badge), urls.home (breadcrumb root),
 *   navGroups (list of {label, items}), settingsNav (optional),
 *   clientHints {locale, htmlLang, timezone}, hideScopeStrip (optional)
 */

use OCA\VaultCheck\Service\IconCatalog;

$pageId = (string)($_['pageId'] ?? 'home');
$pageTitle = (string)($_['pageTitle'] ?? $l->t('VaultCheck'));
$pageHelp = (string)($_['pageHelp'] ?? '');
$pageIcon = (string)($_['pageIcon'] ?? 'home');
$roleLabel = (string)($_['roleLabel'] ?? $l->t('Member'));
$appTitle = (string)($_['brandTitle'] ?? $l->t('VaultCheck'));
$urls = $_['urls'] ?? [];
$clientHints = $_['clientHints'] ?? ['locale' => 'en-US', 'htmlLang' => 'en-US', 'timezone' => 'UTC'];
$htmlLang = (string)($clientHints['htmlLang'] ?? 'en-US');
$locale = (string)($clientHints['locale'] ?? $htmlLang);
$timezone = (string)($clientHints['timezone'] ?? 'UTC');
$settingsSection = (string)($_['settingsSection'] ?? '');
$urlsJson = htmlspecialchars(json_encode($urls, JSON_THROW_ON_ERROR | JSON_UNESCAPED_UNICODE), ENT_QUOTES, 'UTF-8');
$glossary = (array)($_['glossary'] ?? []);
$glossaryJson = htmlspecialchars(json_encode($glossary, JSON_THROW_ON_ERROR | JSON_UNESCAPED_UNICODE), ENT_QUOTES, 'UTF-8');
$homeUrl = (string)($urls['home'] ?? '#');

include __DIR__ . '/navigation.php';
?>
<div id="app-content" class="vc-app vc-app--<?php p($pageId); ?>"
	lang="<?php p($htmlLang); ?>"
	data-locale="<?php p($locale); ?>"
	data-vc-page="<?php p($pageId); ?>"
	data-vc-timezone="<?php p($timezone); ?>"
	data-vc-settings-section="<?php p($settingsSection); ?>"
	data-vc-urls="<?php print_unescaped($urlsJson); ?>"
	data-vc-glossary="<?php print_unescaped($glossaryJson); ?>">
	<a class="vc-skip-link" href="#vc-main-content"><?php p($l->t('Skip to main content')); ?></a>
	<div id="vc-live-region" class="vc-sr-only" role="status" aria-live="polite" aria-atomic="true"></div>
	<div id="vc-alert-region" class="vc-sr-only" role="alert" aria-live="assertive" aria-atomic="true"></div>
	<div id="app-content-wrapper" class="vc-shell">
		<!-- div, not header: an unscoped <header> outside sectioning content
		     registers a second banner landmark (duplicate banner with NC
		     #header). -->
		<div class="vc-page-header" aria-labelledby="vc-page-title">
			<div class="vc-page-header__top">
				<?php require __DIR__ . '/nav-toggle.php'; ?>
				<nav class="vc-breadcrumb" aria-label="<?php p($l->t('Breadcrumb')); ?>">
					<ol class="vc-breadcrumb__list">
						<li class="vc-breadcrumb__item">
							<a class="vc-breadcrumb__link" href="<?php p($homeUrl); ?>"><?php p($appTitle); ?></a>
						</li>
						<li class="vc-breadcrumb__item vc-breadcrumb__item--current" aria-current="page">
							<span class="vc-breadcrumb__current"><?php p($pageTitle); ?></span>
						</li>
					</ol>
				</nav>
			</div>
			<div class="vc-page-header__main">
				<div class="vc-page-header__icon" aria-hidden="true">
					<?php print_unescaped(IconCatalog::render($pageIcon, 'vc-page-header__icon-svg')); ?>
				</div>
				<div class="vc-page-header__text">
					<h1 id="vc-page-title" class="vc-page-title"><?php p($pageTitle); ?></h1>
					<?php if ($pageHelp !== ''): ?>
						<p class="vc-page-header__lead"><?php p($pageHelp); ?></p>
					<?php endif; ?>
				</div>
				<div id="vc-page-actions" class="vc-page-header__actions">
					<?php foreach (($_['pageActions'] ?? []) as $action): ?>
						<?php
						$aClass = 'vc-btn ' . (!empty($action['danger']) ? 'vc-btn--danger' : (!empty($action['primary']) ? 'vc-btn--primary' : 'vc-btn--secondary'));
						?>
						<?php if (!empty($action['href'])): ?>
							<a class="<?php p($aClass); ?>" href="<?php p($action['href']); ?>"
								<?php if (!empty($action['id'])): ?>id="<?php p($action['id']); ?>"<?php endif; ?>>
								<?php if (!empty($action['icon'])): ?><?php print_unescaped(IconCatalog::render((string)$action['icon'])); ?><?php endif; ?>
								<?php p($action['label']); ?>
							</a>
						<?php else: ?>
							<button type="button" class="<?php p($aClass); ?>"
								<?php if (!empty($action['id'])): ?>id="<?php p($action['id']); ?>"<?php endif; ?>>
								<?php if (!empty($action['icon'])): ?><?php print_unescaped(IconCatalog::render((string)$action['icon'])); ?><?php endif; ?>
								<?php p($action['label']); ?>
							</button>
						<?php endif; ?>
					<?php endforeach; ?>
				</div>
			</div>
			<?php if (empty($_['hideScopeStrip'])): ?>
			<div class="vc-scope-strip" aria-label="<?php p($l->t('Active session context')); ?>">
				<span class="vc-scope-strip__label"><?php p($l->t('Role')); ?></span>
				<span class="vc-badge vc-badge--neutral vc-scope-strip__badge"><?php p($roleLabel); ?></span>
				<span class="vc-scope-strip__sep" aria-hidden="true">·</span>
				<span class="vc-scope-strip__label"><?php p($l->t('Timezone')); ?></span>
				<span class="vc-scope-strip__value"><?php p($timezone); ?></span>
			</div>
			<?php endif; ?>
		</div>
		<main id="vc-main-content" class="vc-main" tabindex="-1" aria-labelledby="vc-page-title">
