<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Alexander Mäule <info@software-by-design.de>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\VaultCheck\Controller;

use OCA\VaultCheck\Service\AccessControlService;
use OCP\AppFramework\Controller;
use OCP\AppFramework\Http\Attribute\NoAdminRequired;
use OCP\AppFramework\Http\Attribute\NoCSRFRequired;
use OCP\AppFramework\Http\TemplateResponse;
use OCP\IConfig;
use OCP\IRequest;
use OCP\IURLGenerator;
use OCP\IUserSession;
use OCP\Util;

/**
 * Web vault shell (VC-03 owns the template and assets; this slice only
 * serves the page route so the app mounts).
 */
class PageController extends Controller
{
	public function __construct(
		string $appName,
		IRequest $request,
		private readonly IUserSession $userSession,
		private readonly IURLGenerator $urlGenerator,
		private readonly IConfig $config,
		private readonly AccessControlService $access,
	) {
		parent::__construct($appName, $request);
	}

	#[NoAdminRequired]
	#[NoCSRFRequired]
	public function index(): TemplateResponse
	{
		$l = Util::getL10N('vaultcheck');
		$uid = $this->userSession->getUser()?->getUID() ?? '';
		$isAppAdmin = $this->access->isAppAdmin($uid);
		$home = $this->urlGenerator->linkToRoute('vaultcheck.page.index');
		$navGroups = [
			[
				'label' => $l->t('Workspace'),
				'items' => [[
					'id' => 'vault',
					'label' => $l->t('My Vault'),
					'hint' => $l->t('Passwords, TOTP and notes'),
					'href' => $home,
					'icon' => 'shield',
					'active' => true,
				]],
			],
			[
				'label' => $l->t('Tools'),
				'items' => [
					[
						'id' => 'collections',
						'label' => $l->t('Shared collections'),
						'hint' => $l->t('Share items with people or groups'),
						'href' => '#collections',
						'icon' => 'users',
						'active' => false,
					],
					[
						'id' => 'links',
						'label' => $l->t('One-time links'),
						'hint' => $l->t('Send or request a secret'),
						'href' => '#links',
						'icon' => 'link',
						'active' => false,
					],
					[
						'id' => 'export',
						'label' => $l->t('Export and backups'),
						'hint' => $l->t('Signed .vcx backups'),
						'href' => '#export',
						'icon' => 'download',
						'active' => false,
					],
				],
			],
			[
				'label' => $l->t('Security'),
				'items' => [
					[
						'id' => 'handover',
						'label' => $l->t('Trusted handover'),
						'hint' => $l->t('Dead man\'s switch for your vault'),
						'href' => '#handover',
						'icon' => 'heart-handshake',
						'active' => false,
					],
					[
						'id' => 'passphrase',
						'label' => $l->t('Change passphrase'),
						'hint' => $l->t('Re-wrap your vault key'),
						'href' => '#passphrase',
						'icon' => 'lock',
						'active' => false,
					],
					[
						'id' => 'freeze',
						'label' => $l->t('Freeze vault'),
						'hint' => $l->t('Block agent and claim access'),
						'href' => '#freeze',
						'icon' => 'shield-off',
						'active' => false,
					],
				],
			],
		];
		if ($isAppAdmin) {
			$navGroups[] = [
				'label' => $l->t('Administration'),
				'items' => [[
					'id' => 'access',
					'label' => $l->t('App access'),
					'hint' => $l->t('Who may open VaultCheck'),
					'href' => '#access',
					'icon' => 'settings',
					'active' => false,
				]],
			];
		}
		$res = new TemplateResponse('vaultcheck', 'main', [
			'pageId' => 'vault',
			'pageTitle' => $l->t('My Vault'),
			'pageHelp' => $l->t('Passwords, TOTP codes and notes — encrypted on this device before they reach the server.'),
			'pageIcon' => 'shield',
			'roleLabel' => $l->t('Member'),
			'brandIcon' => 'shield',
			'brandTitle' => $l->t('VaultCheck'),
			'brandSubtitle' => $l->t('Zero-knowledge vault'),
			'navGroups' => $navGroups,
			'isAppAdmin' => $isAppAdmin,
			'footerPartial' => __DIR__ . '/../../templates/parts/feedback-nav-footer.php',
			'urls' => ['home' => $home],
			'clientHints' => $this->clientHints($uid),
			'urlGenerator' => $this->urlGenerator,
			'vc_uid' => $uid,
		]);
		// The vault page decrypts client-side — libsodium needs WASM.
		$csp = $res->getContentSecurityPolicy();
		$csp->addAllowedScriptDomain("'wasm-unsafe-eval'");
		$res->setContentSecurityPolicy($csp);
		return $res;
	}

	/** Real per-user locale/timezone hints — never hardcoded en-US/UTC. */
	private function clientHints(string $uid): array
	{
		$locale = trim($uid !== '' ? (string)$this->config->getUserValue($uid, 'core', 'locale', '') : '');
		$timezone = trim($uid !== '' ? (string)$this->config->getUserValue($uid, 'core', 'timezone', '') : '');
		if ($locale === '') {
			$locale = trim((string)$this->config->getSystemValue('default_locale', 'en'));
		}
		if ($timezone === '') {
			$timezone = trim((string)$this->config->getSystemValue('default_timezone', 'UTC'));
		}
		$locale = str_replace('_', '-', $locale !== '' ? $locale : 'en');
		$lang = strtolower((string)preg_split('/[-_]/', $locale)[0]);
		return ['locale' => $locale, 'htmlLang' => $lang !== '' ? $lang : 'en', 'timezone' => $timezone !== '' ? $timezone : 'UTC'];
	}
}
