<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Alexander Mäule <info@software-by-design.de>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\VaultCheck\Middleware;

use OCA\VaultCheck\Exception\CredentialExpiredException;
use OCA\VaultCheck\Exception\MobileGateException;
use OCA\VaultCheck\Exception\MobileUnauthenticatedException;
use OCA\VaultCheck\Exception\PaymentRequiredException;
use OCA\VaultCheck\Service\CompanionTokenService;
use OCA\VaultCheck\Service\LicenseService;
use OCP\AppFramework\Http;
use OCP\AppFramework\Http\JSONResponse;
use OCP\AppFramework\Middleware;
use OCP\Authentication\Exceptions\InvalidTokenException;
use OCP\Authentication\Token\IProvider;
use OCP\Authentication\Token\IToken;
use OCP\IRequest;
use OCP\ISession;
use OCP\IUserSession;
use Psr\Log\LoggerInterface;

/**
 * Companion gate (VC-06 VM-02). Fires when the request carries the
 * `X-VaultCheck-Companion: 1` marker OR presents token-backed Basic
 * credentials (an app password) — a client must not be able to opt out
 * of the seat gate and the 90 d credential TTL simply by omitting the
 * marker header (Atlas Lens 2, 2026-12-14). Pure browser cookie sessions
 * send neither, so the web UI stays free by construction.
 *
 * Refinement (executed evidence, same day): account-password Basic does
 * NOT fire the unmarked gate. That secret resolves to no NC token, was
 * already verified by Nextcloud's own Basic auth, and is a first-party
 * API client class (claim E2E helpers, scripts) — gating it returned
 * 401 NOT_AUTHENTICATED for legitimate calls. The Lens 2 threat class
 * is the long-lived app-password credential, which always resolves to
 * a PERMANENT_TOKEN; marked requests still fail closed on any forged
 * credential.
 *
 * Order: app-password auth proof → credential TTL (SEC-B06) → seat gate.
 * The bootstrap route is exempt from the seat gate only (the wall needs
 * the state to render) — TTL still applies so stale credentials re-link.
 */
class CompanionLicenseMiddleware extends Middleware
{
	private const MARKER = 'X-VaultCheck-Companion';
	private const BOOTSTRAP_PATH = '/api/v1/companion/bootstrap';
	private const AGENT_BEARER_PREFIX = '/api/v1/agent/';

	public function __construct(
		private readonly IRequest $request,
		private readonly ISession $session,
		private readonly IUserSession $userSession,
		private readonly IProvider $tokenProvider,
		private readonly LicenseService $licenseService,
		private readonly CompanionTokenService $companionTokens,
		private readonly LoggerInterface $logger,
	) {
	}

	public function beforeController($controller, $methodName): void
	{
		$path = $this->normalizeApiPath((string)$this->request->getPathInfo());
		if (!str_starts_with($path, '/api/v1')) {
			return;
		}
		// Agent bearer tokens are a different auth class entirely — untouched.
		if (str_starts_with($path . '/', self::AGENT_BEARER_PREFIX)) {
			return;
		}
		// Gate fires on the companion marker OR on token-backed Basic
		// credentials (app passwords). Either one alone must not be able
		// to dodge the TTL/seat checks; a pure cookie session has neither.
		// Account-password Basic (secret resolves to no NC token) does NOT
		// fire the unmarked gate: Nextcloud's own Basic auth already
		// verified it, and first-party API clients (claim E2E helpers,
		// scripts) authenticate that way — see the class docblock.
		$marked = trim((string)$this->request->getHeader(self::MARKER)) === '1';
		if (!$marked) {
			$credentials = $this->basicCredentials();
			if ($credentials === null) {
				return;
			}
			$probe = $this->lookupToken($credentials[1]);
			if ($probe === null || !$this->isPermanentToken($probe)) {
				return;
			}
		}

		[$secret, $token] = $this->resolveCompanionCredential();
		if ($token === null) {
			throw new MobileUnauthenticatedException();
		}

		if ($this->companionTokens->isExpired($secret, $token->getUID())) {
			throw new CredentialExpiredException();
		}

		if ($path === self::BOOTSTRAP_PATH) {
			return;
		}

		try {
			$this->licenseService->assertMobileAccess($token->getUID());
		} catch (MobileGateException $e) {
			$code = match ($e->getErrorCode()) {
				'license_expired' => 'LICENSE_EXPIRED',
				'seat_required' => 'NO_MOBILE_SEAT',
				'seat_limit_exceeded' => 'SEAT_LIMIT_EXCEEDED',
				default => 'LICENSE_REQUIRED',
			};
			throw new PaymentRequiredException($code);
		}
	}

	public function afterException($controller, $methodName, \Exception $exception)
	{
		if ($exception instanceof CredentialExpiredException) {
			return new JSONResponse([
				'ok' => false,
				'error' => [
					'code' => 'credential_expired',
					'type' => 'auth',
					'message' => 'credential_expired',
				],
			], Http::STATUS_UNAUTHORIZED);
		}

		if ($exception instanceof MobileUnauthenticatedException) {
			return new JSONResponse([
				'ok' => false,
				'error' => [
					'code' => 'NOT_AUTHENTICATED',
					'message' => 'NOT_AUTHENTICATED',
				],
			], Http::STATUS_UNAUTHORIZED);
		}

		if (!$exception instanceof PaymentRequiredException) {
			throw $exception;
		}

		$code = $exception->getErrorCode();
		return new JSONResponse([
			'ok' => false,
			'error' => [
				'code' => $code,
				'type' => 'payment_required',
				'message' => $code,
			],
		], Http::STATUS_PAYMENT_REQUIRED);
	}

	/**
	 * Proof of app-password auth on the companion path:
	 * - well-formed `Authorization: Basic user:pass`
	 * - the presented secret resolves to a real NC auth token
	 * - the session is pinned to that credential (`app_password` marker),
	 *   OR the token's owning uid equals the resolved session user —
	 *   covering the cookie-shadow case where `tryTokenLogin` ran before
	 *   `tryBasicAuthLogin` but both name the same identity.
	 *
	 * A cookie session with a forged Basic header fails closed: the forged
	 * secret resolves to no token → NOT_AUTHENTICATED.
	 *
	 * @return array{0: string, 1: ?IToken} [presented secret, resolved token]
	 */
	private function resolveCompanionCredential(): array
	{
		$credentials = $this->basicCredentials();
		if ($credentials === null) {
			return ['', null];
		}
		[$loginName, $password] = $credentials;
		$token = $this->lookupToken($password);
		if ($token === null || !$this->isPermanentToken($token)) {
			return [$password, null];
		}

		$sessionPinned = is_string($this->session->get('app_password'))
			&& $this->session->get('app_password') !== '';
		if (!$sessionPinned) {
			$sessionUid = $this->userSession->getUser()?->getUID();
			if ($sessionUid === null
				|| mb_strtolower($sessionUid) !== mb_strtolower($token->getUID())) {
				$this->logger->info('VaultCheck companion gate: credential resolves to a different identity than the session', [
					'path' => $this->request->getPathInfo(),
				]);
				return [$password, null];
			}
		}
		return [$password, $token];
	}

	/**
	 * App passwords are PERMANENT_TOKEN. getType() lives on the concrete
	 * token entity (not the IToken interface); wipe/temporary tokens must
	 * not satisfy the companion credential check. A token without getType
	 * (interface-only doubles) counts as permanent, matching prior behavior.
	 */
	private function isPermanentToken(IToken $token): bool
	{
		$type = method_exists($token, 'getType') ? $token->getType() : null;
		return $type !== IToken::TEMPORARY_TOKEN && $type !== IToken::WIPE_TOKEN;
	}

	private function lookupToken(string $secret): ?IToken
	{
		try {
			return $this->tokenProvider->getToken($secret);
		} catch (InvalidTokenException | \Throwable) {
			return null;
		}
	}

	/**
	 * @return array{0: string, 1: string}|null [loginName, password]
	 */
	private function basicCredentials(): ?array
	{
		$auth = trim((string)$this->request->getHeader('Authorization'));
		if (!str_starts_with(strtolower($auth), 'basic ')) {
			return null;
		}
		$encoded = trim(substr($auth, 6));
		if ($encoded === '') {
			return null;
		}
		$decoded = base64_decode($encoded, true);
		if (!is_string($decoded) || !str_contains($decoded, ':')) {
			return null;
		}
		[$user, $password] = explode(':', $decoded, 2);
		if ($user === '' || $password === '') {
			return null;
		}
		return [$user, $password];
	}

	private function normalizeApiPath(string $pathInfo): string
	{
		$path = $pathInfo;
		foreach (['/index.php/apps/vaultcheck', '/apps/vaultcheck'] as $prefix) { // urlgate:ok — path-prefix normalization input, not URL emission
			if ($path === $prefix) {
				return '/';
			}
			if (str_starts_with($path, $prefix . '/')) {
				$rest = substr($path, strlen($prefix));
				return $rest === '' ? '/' : $rest;
			}
		}
		return $path === '' ? '/' : $path;
	}
}
