<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Alexander Mäule <info@software-by-design.de>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\VaultCheck\Middleware;

use OCA\VaultCheck\Exception\AppAccessDeniedException;
use OCA\VaultCheck\Service\AccessControlService;
use OCA\VaultCheck\Service\IconCatalog;
use OCA\VaultCheck\Service\InstanceBrandService;
use OCP\AppFramework\Http;
use OCP\AppFramework\Http\JSONResponse;
use OCP\AppFramework\Http\TemplateResponse;
use OCP\AppFramework\Middleware;
use OCP\IRequest;
use OCP\IURLGenerator;
use OCP\IUserSession;
use OCP\L10N\IFactory;

/**
 * Access door: denies every VaultCheck controller call for users outside
 * the allowlist when mode is 'listed'. Public surfaces are exempt:
 * guest claim page/APIs (PublicPage) and the agent bearer surface
 * (token-authenticated, not session-authenticated).
 */
class AppAccessMiddleware extends Middleware
{
	/** PublicPage guest routes — no NC session required by design. */
	private const EXEMPT_METHODS = [
		'OCA\\VaultCheck\\Controller\\ClaimPageController' => ['*'],
		'OCA\\VaultCheck\\Controller\\ClaimController' => ['info', 'fetch', 'submit'],
		// Bearer-token agent surface (/agent/*) authenticates by grant token,
		// not session — a denied NC user must not block a paired agent.
		'OCA\\VaultCheck\\Controller\\AgentController' => ['pending', 'items'],
	];

	public function __construct(
		private readonly IUserSession $userSession,
		private readonly AccessControlService $access,
		private readonly IRequest $request,
		private readonly IURLGenerator $urlGenerator,
		private readonly IFactory $l10nFactory,
		private readonly ?InstanceBrandService $instanceBrand = null,
	) {
	}

	private function brandName(): string
	{
		return $this->instanceBrand?->name() ?? InstanceBrandService::FALLBACK_NAME;
	}

	public function beforeController($controller, $methodName): void
	{
		$class = is_object($controller) ? get_class($controller) : '';
		if (!str_starts_with($class, 'OCA\\VaultCheck\\Controller\\')) {
			return;
		}
		foreach (self::EXEMPT_METHODS as $exemptClass => $methods) {
			if ($class === $exemptClass && (in_array('*', $methods, true) || in_array($methodName, $methods, true))) {
				return;
			}
		}
		$user = $this->userSession->getUser();
		if ($user === null) {
			return; // no session — route is public by its own attributes
		}
		if ($this->access->canAccessApp($user->getUID())) {
			return;
		}
		throw new AppAccessDeniedException('access_denied');
	}

	public function afterException($controller, $methodName, \Exception $exception)
	{
		if (!$exception instanceof AppAccessDeniedException) {
			throw $exception;
		}

		$path = (string)($this->request->getPathInfo() ?? '');
		if (str_contains($path, '/api/') || $this->request->getMethod() !== 'GET') {
			return new JSONResponse(['error' => 'access_denied'], Http::STATUS_FORBIDDEN);
		}

		$l = $this->l10nFactory->get('vaultcheck');
		$response = new TemplateResponse('vaultcheck', 'access-denied', [
			'message' => $l->t('You are not allowed to use VaultCheck right now.'),
			'hint' => $l->t('If your organisation restricts VaultCheck, ask an administrator to add you to the allowed users or groups.'),
			'homeUrl' => $this->urlGenerator->linkToDefaultPageUrl(),
			'homeLabel' => $l->t('Back to %s', [$this->brandName()]),
			'instanceName' => $this->brandName(),
			'lockIcon' => IconCatalog::render('lock', 'vc-page-header__icon-svg'),
		]);
		$response->setStatus(Http::STATUS_FORBIDDEN);
		$response->renderAs(TemplateResponse::RENDER_AS_USER);
		return $response;
	}
}
