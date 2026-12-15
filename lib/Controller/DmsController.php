<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Alexander Mäule <info@software-by-design.de>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\VaultCheck\Controller;

use OCA\VaultCheck\Exception\VaultException;
use OCA\VaultCheck\Service\DmsService;
use OCA\VaultCheck\Service\VaultKeyService;
use OCP\AppFramework\Controller;
use OCP\AppFramework\Http\Attribute\NoAdminRequired;
use OCP\AppFramework\Http\JSONResponse;
use OCP\IRequest;
use OCP\ISession;
use OCP\IUserSession;

/**
 * VC-19 dead man's switch API. All errors are JSON {error:<code>}.
 */
class DmsController extends Controller
{
	public function __construct(
		string $appName,
		IRequest $request,
		private readonly IUserSession $userSession,
		private readonly VaultKeyService $vaultKeys,
		private readonly DmsService $dms,
		private readonly ISession $session,
	) {
		parent::__construct($appName, $request);
	}

	/** SEC-B11 state view: owner config/trustee list + incoming packages. */
	#[NoAdminRequired]
	public function state(): JSONResponse
	{
		return $this->respond(fn (): array => $this->dms->stateFor($this->uid()));
	}

	#[NoAdminRequired]
	public function putConfig(): JSONResponse
	{
		return $this->respond(
			fn (): array => $this->dms->stateFor($this->uid()) + ['saved' => $this->save()],
		);
	}

	private function save(): bool
	{
		$this->dms->putConfig($this->uid(), $this->params(), $this->sessionId(), $this->ip());
		return true;
	}

	#[NoAdminRequired]
	public function veto(): JSONResponse
	{
		return $this->respond(
			fn (): array => $this->dms->stateFor($this->uid()) + ['vetoed' => $this->doVeto()],
		);
	}

	private function doVeto(): bool
	{
		$this->dms->veto($this->uid(), $this->sessionId(), $this->ip());
		return true;
	}

	#[NoAdminRequired]
	public function addTrustee(): JSONResponse
	{
		return $this->respond(
			fn (): array => $this->dms->stateFor($this->uid()) + ['added' => $this->doAddTrustee()],
			201,
		);
	}

	private function doAddTrustee(): bool
	{
		$this->dms->addTrustee($this->uid(), $this->params(), $this->sessionId(), $this->ip());
		return true;
	}

	#[NoAdminRequired]
	public function removeTrustee(string $handoverId): JSONResponse
	{
		return $this->respond(
			function () use ($handoverId): array {
				$this->dms->removeTrustee($this->uid(), $handoverId, $this->sessionId(), $this->ip());
				return $this->dms->stateFor($this->uid());
			},
		);
	}

	/** Trustee list: every non-revoked package addressed to the caller. */
	#[NoAdminRequired]
	public function incoming(): JSONResponse
	{
		return $this->respond(fn (): array => [
			'incoming' => $this->dms->stateFor($this->uid())['incoming'],
		]);
	}

	#[NoAdminRequired]
	public function claim(string $handoverId): JSONResponse
	{
		return $this->respond(fn (): array => $this->dms->claimPackage($this->uid(), $handoverId, $this->ip()));
	}

	#[NoAdminRequired]
	public function items(string $handoverId): JSONResponse
	{
		return $this->respond(fn (): array => $this->dms->handoverItems($this->uid(), $handoverId, $this->ip()));
	}

	/** VC-19 alive check-in challenge (op='alive', distinct from unlock). */
	#[NoAdminRequired]
	public function aliveChallenge(): JSONResponse
	{
		return $this->respond(fn (): array => $this->vaultKeys->issueAliveChallenge($this->uid(), $this->sessionId()));
	}

	#[NoAdminRequired]
	public function alive(): JSONResponse
	{
		return $this->respond(function (): array {
			$params = $this->params();
			// Clients may send the alive proof double-encoded inside a
			// `payload` JSON string (form-transport alias). Cap the alias
			// at 4 KB — a real proof envelope is a few hundred bytes.
			if (isset($params['payload']) && is_string($params['payload'])
				&& strlen($params['payload']) <= 4096) {
				$decoded = json_decode($params['payload'], true);
				if (is_array($decoded)) {
					$params = $decoded;
				}
			}
			$op = isset($params['op']) && is_string($params['op']) ? $params['op'] : '';
			$nonce = '';
			foreach (['nonce', 'nonce_b64', 'nonceB64'] as $key) {
				if (isset($params[$key]) && is_string($params[$key])) {
					$nonce = $params[$key];
					break;
				}
			}
			$this->vaultKeys->verifyAlive($this->uid(), $this->sessionId(), $op, $nonce, $this->ip());
			return $this->dms->stateFor($this->uid());
		});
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
			return new JSONResponse(['error' => $e->getErrorCode()], $e->getStatus());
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
