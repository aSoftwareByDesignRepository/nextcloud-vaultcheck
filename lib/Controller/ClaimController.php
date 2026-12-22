<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Alexander Mäule <info@software-by-design.de>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\VaultCheck\Controller;

use OCA\VaultCheck\Exception\VaultException;
use OCA\VaultCheck\Service\ClaimService;
use OCA\VaultCheck\Service\VaultKeyService;
use OCP\AppFramework\Controller;
use OCP\AppFramework\Http\Attribute\AnonRateLimit;
use OCP\AppFramework\Http\Attribute\BruteForceProtection;
use OCP\AppFramework\Http\Attribute\NoAdminRequired;
use OCP\AppFramework\Http\Attribute\NoCSRFRequired;
use OCP\AppFramework\Http\Attribute\PublicPage;
use OCP\AppFramework\Http\JSONResponse;
use OCP\IRequest;
use OCP\ISession;
use OCP\IUserSession;

/**
 * VC-12 claim links. Issuance/list/inbox/revoke are session-auth;
 * info/fetch/submit are the public guest surface behind NC
 * bruteforce protection + anon rate limits (F17). The fragment
 * secret never arrives here — only sealed envelopes do.
 */
class ClaimController extends Controller
{
	public function __construct(
		string $appName,
		IRequest $request,
		private readonly IUserSession $userSession,
		private readonly ClaimService $claims,
		private readonly ISession $session,
	) {
		parent::__construct($appName, $request);
	}

	#[NoAdminRequired]
	public function create(): JSONResponse
	{
		try {
			$result = $this->claims->createClaim($this->uid(), $this->params(), $this->ip(), $this->sessionId());
			return new JSONResponse([
				'claim_id' => $result['claim_id'],
				'mode' => $result['claim']->getMode(),
				'payload_kind' => $result['claim']->getPayloadKind(),
				'expires_at' => $result['expires_at'],
				'replayed' => $result['replayed'],
			], $result['replayed'] ? 200 : 201);
		} catch (VaultException $e) {
			return new JSONResponse(['error' => $e->getErrorCode()], $e->getStatus());
		}
	}

	#[NoAdminRequired]
	public function listMine(): JSONResponse
	{
		return $this->respond(fn (): array => [
			'claims' => $this->claims->listClaims($this->uid()),
		]);
	}

	#[NoAdminRequired]
	public function inbox(): JSONResponse
	{
		return $this->respond(fn (): array => [
			'inbox' => $this->claims->listInbox($this->uid()),
		]);
	}

	#[NoAdminRequired]
	public function revoke(string $id): JSONResponse
	{
		return $this->respond(fn (): array => $this->claims->revoke($this->uid(), $id, $this->ip()));
	}

	#[NoAdminRequired]
	public function landed(string $id): JSONResponse
	{
		return $this->respond(function () use ($id): array {
			[, $itemId] = VaultKeyService::pickParam($this->request->getParams(), 'item_id', 'itemId');
			return $this->claims->markLanded(
				$this->uid(), (int)$id, is_string($itemId) ? $itemId : null,
			);
		});
	}

	#[PublicPage]
	#[NoAdminRequired]
	#[NoCSRFRequired]
	#[BruteForceProtection('vaultcheck-claim-info')]
	#[AnonRateLimit(30, 60)]
	public function info(string $id): JSONResponse
	{
		return $this->respond(fn (): array => $this->claims->claimInfo($id, $this->passHash()));
	}

	#[PublicPage]
	#[NoAdminRequired]
	#[NoCSRFRequired]
	#[BruteForceProtection('vaultcheck-claim-fetch')]
	#[AnonRateLimit(30, 60)]
	public function fetch(string $id): JSONResponse
	{
		return $this->respond(fn (): array => $this->claims->fetchClaim($id, $this->passHash(), $this->ip()));
	}

	#[PublicPage]
	#[NoAdminRequired]
	#[NoCSRFRequired]
	#[BruteForceProtection('vaultcheck-claim-submit')]
	#[AnonRateLimit(30, 60)]
	public function submit(string $id): JSONResponse
	{
		return $this->respond(fn (): array => $this->claims->submitClaim($id, $this->params(), $this->ip()));
	}

	/**
	 * Pass gate secret: header X-VaultCheck-Claim-Pass carries the
	 * client-computed SHA256(passphrase) hex (F15); the query param
	 * is a CLI fallback. Never a form field (logs/transcripts).
	 */
	private function passHash(): ?string
	{
		$header = $this->request->getHeader('X-VaultCheck-Claim-Pass');
		if (is_string($header) && $header !== '') {
			return $header;
		}
		$query = $this->request->getParam('pass_hash');
		return is_string($query) && $query !== '' ? $query : null;
	}

	/** @return array<string,mixed> */
	private function params(): array
	{
		return $this->request->getParams();
	}

	private function respond(callable $fn, int $okStatus = 200): JSONResponse
	{
		try {
			return new JSONResponse($fn(), $okStatus);
		} catch (VaultException $e) {
			$response = new JSONResponse(['error' => $e->getErrorCode()], $e->getStatus());
			// A failed pass gate must actually feed #[BruteForceProtection]:
			// the middleware only registers an attempt when the response is
			// marked throttled (MOMOS 2026-12-21).
			if ($e->getStatus() === 401) {
				$response->throttle();
			}
			return $response;
		}
	}

	private function uid(): string
	{
		return $this->userSession->getUser()?->getUID() ?? '';
	}

	private function ip(): ?string
	{
		$ip = $this->request->getRemoteAddress();
		return $ip === '' ? null : $ip;
	}

	private function sessionId(): string
	{
		try {
			return $this->session->getId();
		} catch (\Throwable) {
			return '';
		}
	}
}
