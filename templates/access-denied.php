<?php
/**
 * Rendered by AppAccessMiddleware when the current user fails the access
 * door. No sidebar — no links the user cannot open.
 *
 * @var array $_
 * @var \OCP\IL10N $l
 */

\OCP\Util::addScript('vaultcheck', 'common/l10n-boot');
\OCP\Util::addTranslations('vaultcheck');
foreach ([
	'common/tokens', 'common/shell-chrome', 'common/app-layout',
	'common/form-controls', 'common/page-patterns', 'common/surfaces', 'vaultcheck-main', 'app',
] as $vcStyle) {
	\OCP\Util::addStyle('vaultcheck', $vcStyle);
}

$message = (string)($_['message'] ?? $l->t('You are not allowed to use VaultCheck right now.'));
$hint = (string)($_['hint'] ?? $l->t('If your organisation restricts VaultCheck, ask an administrator to add you to the allowed users or groups.'));
$homeUrl = (string)($_['homeUrl'] ?? '/');
$instanceName = trim((string)($_['instanceName'] ?? '')) !== '' ? (string)$_['instanceName'] : 'Nextcloud';
$homeLabel = (string)($_['homeLabel'] ?? $l->t('Back to %s', [$instanceName]));
$lockIcon = (string)($_['lockIcon'] ?? '');
?>
<div id="app-content" class="vc-app vc-app--access-denied">
	<a class="vc-skip-link" href="#vc-denied-main"><?php p($l->t('Skip to main content')); ?></a>
	<div class="vc-shell">
		<main id="vc-denied-main" class="vc-denied" tabindex="-1">
			<section class="vc-card vc-denied__card" role="alert" aria-labelledby="vc-denied-title">
				<div class="vc-page-header__icon" aria-hidden="true">
					<?php print_unescaped($lockIcon); ?>
				</div>
				<h1 id="vc-denied-title"><?php p($l->t('Access denied')); ?></h1>
				<p><?php p($message); ?></p>
				<p class="vc-denied__hint"><?php p($hint); ?></p>
				<a class="vc-btn vc-btn--primary" href="<?php p($homeUrl); ?>">
					<?php p($homeLabel); ?>
				</a>
			</section>
		</main>
	</div>
</div>
