<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Alexander Mäule <info@software-by-design.de>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\VaultCheck\Controller;

use OCP\AppFramework\Controller;
use OCP\AppFramework\Http\Attribute\BruteForceProtection;
use OCP\AppFramework\Http\Attribute\NoCSRFRequired;
use OCP\AppFramework\Http\Attribute\PublicPage;
use OCP\AppFramework\Http\Template\PublicTemplateResponse;
use OCP\IRequest;
use OCP\L10N\IFactory;

/**
 * VC-12 guest claim/submit page (VIS-01): standalone public chrome, no
 * app sidebar. Locale resolution ?lang= → Accept-Language (platform) →
 * instance default → en (L5-05). The page itself carries no secret —
 * the unwrapping key is in the URL fragment and never reaches us.
 */
class ClaimPageController extends Controller
{
	public function __construct(
		string $appName,
		IRequest $request,
		private readonly IFactory $l10nFactory,
	) {
		parent::__construct($appName, $request);
	}

	#[PublicPage]
	#[NoCSRFRequired]
	#[BruteForceProtection(action: 'vaultcheck_claim_page')]
	public function show(string $claimId): PublicTemplateResponse
	{
		// L5-05: ?lang= → Accept-Language → platform l10n (instance default → en).
		$l10n = null;
		$langParam = $this->request->getParam('lang');
		if (is_string($langParam) && $langParam !== '') {
			$l10n = $this->l10nFor($langParam);
		}
		if ($l10n === null) {
			foreach (explode(',', (string)$this->request->getHeader('Accept-Language')) as $accepted) {
				$code = trim(explode(';', $accepted)[0]);
				if ($code === '') {
					continue;
				}
				$l10n = $this->l10nFor($code);
				if ($l10n !== null) {
					break;
				}
			}
		}
		$res = new PublicTemplateResponse($this->appName, 'claim', [
			'claimId' => $claimId,
			'l10nOverride' => $l10n,
		]);
		$res->setHeaderTitle('VaultCheck');
		// libsodium WASM needs unsafe-eval in this page's CSP too.
		$csp = $res->getContentSecurityPolicy();
		$csp->addAllowedScriptDomain("'wasm-unsafe-eval'");
		$res->setContentSecurityPolicy($csp);
		return $res;
	}

	private function l10nFor(string $lang): ?\OCP\IL10N
	{
		$lang = str_replace('-', '_', trim($lang));
		if (preg_match('/^[a-z]{2,3}(_[a-zA-Z]{2,8})?$/', $lang) !== 1) {
			return null;
		}
		try {
			return $this->l10nFactory->get($this->appName, $lang);
		} catch (\Throwable) {
			return null;
		}
	}
}
