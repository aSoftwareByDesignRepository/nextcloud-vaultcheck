<?php

declare(strict_types=1);

/**
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Single source for the app's shell asset set (Check-family pattern).
 * Shared component: apps/_shared/check-shell (synced — do not edit in-app).
 *
 * The access-denied surface renders via middleware before the controller —
 * it must register the same styles or it renders unstyled.
 */

namespace OCA\VaultCheck\Support;

use OCA\VaultCheck\AppInfo\Application;
use OCP\Util;

final class AssetRegistrar
{
	/**
	 * Full shared stylesheet layer, in dependency order:
	 * tokens → chrome/layout → controls/patterns → surfaces → app overrides.
	 */
	public static function registerStyles(): void
	{
		// l10n-boot defines __vcBootL10n and must precede the l10n/<lang>.js
		// that addTranslations() injects.
		Util::addScript(Application::APP_ID, 'common/l10n-boot');
		// Make l10n/{lang}.json available to OC.L10N.translate() in page JS.
		Util::addTranslations(Application::APP_ID);
		$styles = [
			'common/tokens', 'common/shell-chrome', 'common/app-layout', 'common/navigation',
			'common/mobile-nav', 'common/form-controls', 'common/page-patterns',
			'common/notification-surfaces', 'common/dialogs', 'common/switch-field',
			'common/badges', 'common/field-errors', 'common/surfaces',
		];
		// view-components is an opt-in pack (filter pills, stat strips,
		// pagination, combobox) — present only in apps that synced it.
		// It must precede 'app' so app overrides keep winning.
		if (is_file(__DIR__ . '/../../css/common/view-components.css')) {
			$styles[] = 'common/view-components';
		}
		// table-pager is opt-in too (§3.11 table footer) — same rule.
		if (is_file(__DIR__ . '/../../css/common/table-pager.css')) {
			$styles[] = 'common/table-pager';
		}
		// check-dates ships only in check-dates consumers (sync pack).
		if (is_file(__DIR__ . '/../../css/common/check-dates.css')) {
			$styles[] = 'common/check-dates';
		}
		$styles[] = 'app';
		foreach ($styles as $style) {
			Util::addStyle(Application::APP_ID, $style);
		}
	}

	/**
	 * Shared script layer: toasts → field errors → app feedback →
	 * mobile nav → kernel (VC). Page scripts register separately.
	 */
	public static function registerScripts(): void
	{
		$scripts = ['common/toasts', 'common/field-errors', 'common/app-feedback', 'common/mobile-nav'];
		// focus-preservation ships only in apps that synced that pack —
		// it must load before the kernel, which installs it when present.
		if (is_file(__DIR__ . '/../../js/common/focus-preservation.js')) {
			$scripts[] = 'common/focus-preservation';
		}
		// view-components is an opt-in pack too — filter pills, stat strips,
		// pagination, combobox helpers (CheckViewComponents.*).
		if (is_file(__DIR__ . '/../../js/common/view-components.js')) {
			$scripts[] = 'common/view-components';
		}
		// table-pager (CheckTablePager.*) — same opt-in slot.
		if (is_file(__DIR__ . '/../../js/common/table-pager.js')) {
			$scripts[] = 'common/table-pager';
		}
		// check-dates ships only in consumers; the adapter must follow it.
		if (is_file(__DIR__ . '/../../js/common/check-dates.js')) {
			$scripts[] = 'common/check-dates';
			if (is_file(__DIR__ . '/../../js/common/dates.js')) {
				$scripts[] = 'common/dates';
			}
		}
		// icons is an opt-in pack too — the generated JS twin of the shared
		// IconCatalog (VC.icon). It must load before page/editor modules.
		if (is_file(__DIR__ . '/../../js/common/icons.js')) {
			$scripts[] = 'common/icons';
		}
		$scripts[] = 'app';
		foreach ($scripts as $script) {
			Util::addScript(Application::APP_ID, $script);
		}
	}

	/** Register the shell + a page script (js/pages/<name>.js). */
	public static function register(string $pageScript): void
	{
		self::registerStyles();
		self::registerScripts();
		// The license surface is a separately synced opt-in pack. Register its
		// assets only when both the route and the pack are present.
		if ($pageScript === 'license' && is_file(__DIR__ . '/../../css/common/license-page.css')) {
			Util::addStyle(Application::APP_ID, 'common/license-page');
		}
		if ($pageScript === 'license' && is_file(__DIR__ . '/../../js/common/license-page.js')) {
			Util::addScript(Application::APP_ID, 'common/license-page');
		}
		if ($pageScript === 'settings' && is_file(__DIR__ . '/../../css/common/transfer.css')) {
			Util::addStyle(Application::APP_ID, 'common/transfer');
		}
		if ($pageScript === 'settings' && is_file(__DIR__ . '/../../js/transfer-bridge.js')) {
			Util::addScript(Application::APP_ID, 'transfer-bridge');
		}
		if ($pageScript === 'settings' && is_file(__DIR__ . '/../../js/transfer.js')) {
			Util::addScript(Application::APP_ID, 'transfer');
		}
		if ($pageScript !== '') {
			Util::addScript(Application::APP_ID, 'pages/' . $pageScript);
		}
	}

	/**
	 * Guest-facing pages (PublicTemplateResponse) get no admin shell — but
	 * they still need the token/surface styles and the VC kernel (appBase,
	 * toast) or every public page script silently no-ops.
	 */
	public static function registerPublic(string $pageScript = ''): void
	{
		self::registerStyles();
		foreach (['common/toasts', 'common/field-errors', 'app'] as $script) {
			Util::addScript(Application::APP_ID, $script);
		}
		if ($pageScript === 'settings' && is_file(__DIR__ . '/../../css/common/transfer.css')) {
			Util::addStyle(Application::APP_ID, 'common/transfer');
		}
		if ($pageScript === 'settings' && is_file(__DIR__ . '/../../js/transfer-bridge.js')) {
			Util::addScript(Application::APP_ID, 'transfer-bridge');
		}
		if ($pageScript === 'settings' && is_file(__DIR__ . '/../../js/transfer.js')) {
			Util::addScript(Application::APP_ID, 'transfer');
		}
		if ($pageScript !== '') {
			Util::addScript(Application::APP_ID, 'pages/' . $pageScript);
		}
	}
}
