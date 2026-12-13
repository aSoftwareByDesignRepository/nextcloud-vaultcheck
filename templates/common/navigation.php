<?php
/**
 * VaultCheck sidebar — Check-family chrome (family parity).
 * Shared component: apps/_shared/check-shell (synced — do not edit in-app).
 *
 * @var array $_
 * @var \OCP\IL10N $l
 *
 * Params:
 *   navGroups  list of {label: string, items: list<{id,label,hint?,href,icon,active}>}
 *   settingsNav list of {id,label,hint,href,icon,active} — rendered as its own
 *               group at the end when non-empty
 *   roleLabel, brandIcon (IconCatalog name), brandTitle, brandSubtitle,
 *   footerPartial (optional absolute template path, e.g. app-feedback nav footer)
 */

use OCA\VaultCheck\Service\IconCatalog;

$navGroups = $_['navGroups'] ?? [];
$settingsItems = $_['settingsNav'] ?? [];
$roleLabel = (string)($_['roleLabel'] ?? $l->t('Viewer'));
$brandIcon = (string)($_['brandIcon'] ?? 'shield');
$appTitle = (string)($_['brandTitle'] ?? $l->t('VaultCheck'));
$appSubtitle = (string)($_['brandSubtitle'] ?? '');

$renderItems = static function (array $items) use ($l): void {
	?>
	<ul class="vc-nav__list">
		<?php foreach ($items as $item): ?>
			<li class="vc-nav__item<?php if (!empty($item['active'])): ?> is-active<?php endif; ?>">
				<a class="vc-nav__link<?php if (!empty($item['active'])): ?> is-active<?php endif; ?>"
					href="<?php p($item['href']); ?>"
					<?php if (!empty($item['active'])): ?>aria-current="page"<?php endif; ?>>
					<span class="vc-nav__icon" aria-hidden="true"><?php print_unescaped(IconCatalog::render((string)($item['icon'] ?? 'list'))); ?></span>
					<span class="vc-nav__label">
						<span class="vc-nav__name"><?php p($item['label']); ?></span>
						<?php if (!empty($item['hint'])): ?>
							<span class="vc-nav__hint"><?php p((string)$item['hint']); ?></span>
						<?php endif; ?>
					</span>
				</a>
			</li>
		<?php endforeach; ?>
	</ul>
	<?php
};
?>
<a class="skip-link vc-skip-link--nav" href="#app-navigation"><?php p($l->t('Skip to navigation')); ?></a>
<nav id="app-navigation" class="vc-nav" role="navigation" aria-label="<?php p($appTitle); ?>">
	<div class="vc-brand">
		<span class="vc-brand__icon" aria-hidden="true">
			<?php print_unescaped(IconCatalog::render($brandIcon, 'vc-brand__icon-svg')); ?>
		</span>
		<div class="vc-brand__text">
			<h2 class="vc-brand__title"><?php p($appTitle); ?></h2>
			<?php if ($appSubtitle !== ''): ?>
				<p class="vc-brand__subtitle"><?php p($appSubtitle); ?></p>
			<?php endif; ?>
			<span class="vc-badge vc-badge--neutral"><?php p($roleLabel); ?></span>
		</div>
	</div>
	<style nonce="<?php p($_['cspNonce'] ?? ''); ?>">
	html.vc-nav-scroll-pending #app-navigation .vc-nav__body { visibility: hidden; }
	</style>
	<script nonce="<?php p($_['cspNonce'] ?? ''); ?>">
	(function () {
		try {
			var saved = Number(sessionStorage.getItem('vc-nav-menu-scroll'));
			if (Number.isFinite(saved) && saved > 0) {
				document.documentElement.classList.add('vc-nav-scroll-pending');
			}
		} catch (e) {}
	})();
	</script>
	<div class="vc-nav__body">
		<?php foreach ($navGroups as $i => $group): ?>
			<?php if ($i > 0): ?><hr class="vc-nav__divider" role="separator" /><?php endif; ?>
			<section class="vc-nav__group" aria-labelledby="vc-nav-group-<?php p((string)$i); ?>">
				<h3 class="vc-nav__group-label" id="vc-nav-group-<?php p((string)$i); ?>"><?php p((string)($group['label'] ?? '')); ?></h3>
				<?php $renderItems($group['items'] ?? []); ?>
			</section>
		<?php endforeach; ?>
		<?php if ($settingsItems !== []): ?>
			<hr class="vc-nav__divider" role="separator" />
			<section class="vc-nav__group" aria-labelledby="vc-nav-settings">
				<h3 class="vc-nav__group-label" id="vc-nav-settings"><?php p($l->t('Settings')); ?></h3>
				<?php $renderItems($settingsItems); ?>
			</section>
		<?php endif; ?>
	</div>
	<script nonce="<?php p($_['cspNonce'] ?? ''); ?>">
	(function () {
		var KEY = 'vc-nav-menu-scroll';
		var root = document.getElementById('app-navigation');
		var menu = root && root.querySelector('.vc-nav__body');
		if (root && menu) {
			root.addEventListener('click', function (e) {
				var link = e.target && e.target.closest ? e.target.closest('a') : null;
				if (!link || !link.closest('.vc-nav__body')) {
					return;
				}
				try {
					sessionStorage.setItem(KEY, String(menu.scrollTop || 0));
				} catch (err) {}
			}, true);
		}
		if (!menu) {
			document.documentElement.classList.remove('vc-nav-scroll-pending');
			return;
		}
		var saved = 0;
		try {
			saved = Number(sessionStorage.getItem(KEY));
		} catch (e) {
			saved = 0;
		}
		if (Number.isFinite(saved) && saved > 0) {
			menu.scrollTop = saved;
		}
		// The list has no real height until the shell has finished layout.
		// Measuring here scrolls the highlighted entry the wrong way.
		function reveal() {
			if (menu.dataset.vcNavScrollReady === '1') {
				document.documentElement.classList.remove('vc-nav-scroll-pending');
				return;
			}
			var current = menu.querySelector('a[aria-current="page"]');
			if (current && typeof current.getBoundingClientRect === 'function') {
				var view = menu.getBoundingClientRect();
				var item = current.getBoundingClientRect();
				if (view && item && view.height > 0 && menu.clientHeight > 0) {
					if (item.top < view.top) {
						menu.scrollTop -= (view.top - item.top);
					} else if (item.bottom > view.bottom) {
						menu.scrollTop += (item.bottom - view.bottom);
					}
				}
			}
			menu.dataset.vcNavScrollReady = '1';
			document.documentElement.classList.remove('vc-nav-scroll-pending');
		}
		if (document.readyState === 'loading') {
			document.addEventListener('DOMContentLoaded', reveal);
		} else {
			reveal();
		}
	})();
	</script>
	<?php if (!empty($_['footerPartial'])): ?>
		<?php include $_['footerPartial']; ?>
	<?php endif; ?>
</nav>
