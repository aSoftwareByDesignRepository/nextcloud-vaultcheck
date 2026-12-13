<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Alexander Mäule <info@software-by-design.de>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\VaultCheck\Controller;

use OCP\AppFramework\Controller;
use OCP\AppFramework\Http\Attribute\NoAdminRequired;
use OCP\AppFramework\Http\Attribute\NoCSRFRequired;
use OCP\AppFramework\Http\TemplateResponse;
use OCP\IRequest;
use OCP\IURLGenerator;
use OCP\IUserSession;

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
	) {
		parent::__construct($appName, $request);
	}

	#[NoAdminRequired]
	#[NoCSRFRequired]
	public function index(): TemplateResponse
	{
		$res = new TemplateResponse('vaultcheck', 'main', [
			'urlGenerator' => $this->urlGenerator,
			'vc_uid' => $this->userSession->getUser()?->getUID() ?? '',
		]);
		// The vault page decrypts client-side — libsodium needs WASM.
		$csp = $res->getContentSecurityPolicy();
		$csp->addAllowedScriptDomain("'wasm-unsafe-eval'");
		$res->setContentSecurityPolicy($csp);
		return $res;
	}
}
