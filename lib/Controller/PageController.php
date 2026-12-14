<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Alexander Mäule <info@software-by-design.de>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\VaultCheck\Controller;

use OCA\VaultCheck\Exception\AppAccessDeniedException;
use OCA\VaultCheck\Service\AccessControlService;
use OCA\VaultCheck\Service\LicenseService;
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
		private readonly LicenseService $licenseService,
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
		$navGroups = $this->navGroups($l, $isAppAdmin, 'vault');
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
		// VC-18 HIBP k-anonymity: the opt-in breach check fetches only the
		// 5-char SHA-1 prefix range from this single endpoint.
		$csp->addAllowedConnectDomain('https://api.pwnedpasswords.com');
		$res->setContentSecurityPolicy($csp);
		return $res;
	}

	/**
	 * Admin license page (VC-06 VM-01) — canonical shared Check-family
	 * license UX (apply/remove VCK2 key, mobile-seat picker). App admins
	 * only; anyone else gets the standard access-denied page.
	 */
	#[NoAdminRequired]
	#[NoCSRFRequired]
	public function license(): TemplateResponse
	{
		$l = Util::getL10N('vaultcheck');
		$uid = $this->userSession->getUser()?->getUID() ?? '';
		if ($uid === '' || !$this->access->isAppAdmin($uid)) {
			throw new AppAccessDeniedException('access_denied');
		}
		$licenseApiUrl = $this->urlGenerator->linkToRoute('vaultcheck.license.show');
		$licenseSeatsUrl = $this->urlGenerator->linkToRoute('vaultcheck.license.seats');
		return new TemplateResponse('vaultcheck', 'license', [
			'pageId' => 'license',
			'pageTitle' => $l->t('License'),
			'pageHelp' => $l->t('Apply the organisation license that unlocks mobile seats and extra agent tokens.'),
			'pageIcon' => 'license',
			'roleLabel' => $l->t('App admin'),
			'brandIcon' => 'shield',
			'brandTitle' => $l->t('VaultCheck'),
			'brandSubtitle' => $l->t('Zero-knowledge vault'),
			'navGroups' => $this->navGroups($l, true, 'license'),
			'isAppAdmin' => true,
			'footerPartial' => __DIR__ . '/../../templates/parts/feedback-nav-footer.php',
			'urls' => ['home' => $this->urlGenerator->linkToRoute('vaultcheck.page.index')],
			'clientHints' => $this->clientHints($uid),
			'urlGenerator' => $this->urlGenerator,
			'licenseStatus' => $this->licenseService->status(),
			'licenseSeatsList' => $this->licenseService->listSeats(50, 0),
			'licenseApiUrl' => $licenseApiUrl,
			'licenseClearUrl' => $licenseApiUrl,
			'licenseSeatsUrl' => $licenseSeatsUrl,
			'licenseRemoveSeatBase' => rtrim($licenseSeatsUrl, '/') . '/',
			'licenseSearchUsersUrl' => $this->urlGenerator->linkToRoute('vaultcheck.license.searchUsers'),
			'requesttoken' => Util::callRegister(),
		]);
	}

	/**
	 * Support & us admin page (DESIGN-SYSTEM §13.2 family standard) —
	 * Check Partner / invoiceable care beside the License page. App admins
	 * only; informational CTAs, never gates AGPL use of the app.
	 */
	#[NoAdminRequired]
	#[NoCSRFRequired]
	public function supportUs(): TemplateResponse
	{
		$l = Util::getL10N('vaultcheck');
		$uid = $this->userSession->getUser()?->getUID() ?? '';
		if ($uid === '' || !$this->access->isAppAdmin($uid)) {
			throw new AppAccessDeniedException('access_denied');
		}
		return new TemplateResponse('vaultcheck', 'support-us', [
			'pageId' => 'support-us',
			'pageTitle' => $l->t('Support & us'),
			'pageHelp' => $l->t('Bookable help, care retainers and commissioned work — the app itself stays free under the AGPL.'),
			'pageIcon' => 'handshake',
			'roleLabel' => $l->t('App admin'),
			'brandIcon' => 'shield',
			'brandTitle' => $l->t('VaultCheck'),
			'brandSubtitle' => $l->t('Zero-knowledge vault'),
			'navGroups' => $this->navGroups($l, true, 'support-us'),
			'isAppAdmin' => true,
			'footerPartial' => __DIR__ . '/../../templates/parts/feedback-nav-footer.php',
			'urls' => ['home' => $this->urlGenerator->linkToRoute('vaultcheck.page.index')],
			'clientHints' => $this->clientHints($uid),
			'urlGenerator' => $this->urlGenerator,
			'licensePageUrl' => $this->urlGenerator->linkToRoute('vaultcheck.page.license'),
			'requesttoken' => Util::callRegister(),
		]);
	}

	private function navGroups($l, bool $isAppAdmin, string $activeId): array
	{
		$home = $this->urlGenerator->linkToRoute('vaultcheck.page.index');
		$item = static function (string $id, string $label, string $hint, string $href, string $icon) use ($activeId): array {
			return [
				'id' => $id,
				'label' => $label,
				'hint' => $hint,
				'href' => $href,
				'icon' => $icon,
				'active' => $id === $activeId,
			];
		};
		$navGroups = [
			[
				'label' => $l->t('Workspace'),
				'items' => [
					$item('vault', $l->t('My Vault'), $l->t('Passwords, TOTP and notes'), $home, 'shield'),
				],
			],
			[
				'label' => $l->t('Tools'),
				'items' => [
					$item('collections', $l->t('Shared collections'), $l->t('Share items with people or groups'), $home . '#collections', 'users'),
					$item('links', $l->t('One-time links'), $l->t('Send or request a secret'), $home . '#links', 'link'),
					$item('export', $l->t('Export and backups'), $l->t('Signed .vcx backups'), $home . '#export', 'download'),
				],
			],
			[
				'label' => $l->t('Security'),
				'items' => [
					$item('handover', $l->t('Trusted handover'), $l->t('Dead man\'s switch for your vault'), $home . '#handover', 'heart-handshake'),
					$item('health', $l->t('Vault health'), $l->t('Reused, weak and breached passwords'), $home . '#health', 'activity'),
					$item('passphrase', $l->t('Change passphrase'), $l->t('Re-wrap your vault key'), $home . '#passphrase', 'lock'),
					$item('freeze', $l->t('Freeze vault'), $l->t('Block agent and claim access'), $home . '#freeze', 'shield-off'),
				],
			],
		];
		if ($isAppAdmin) {
			$navGroups[] = [
				'label' => $l->t('Administration'),
				'items' => [
					$item('access', $l->t('App access'), $l->t('Who may open VaultCheck'), $home . '#access', 'settings'),
					$item('license', $l->t('License'), $l->t('Mobile seats and agent tokens'), $this->urlGenerator->linkToRoute('vaultcheck.page.license'), 'license'),
					$item('support-us', $l->t('Support & us'), $l->t('Partner care and invoiceable help'), $this->urlGenerator->linkToRoute('vaultcheck.page.supportUs'), 'handshake'),
				],
			];
		}
		return $navGroups;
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
