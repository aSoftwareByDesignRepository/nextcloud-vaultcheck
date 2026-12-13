<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Alexander Mäule <info@software-by-design.de>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\VaultCheck\Controller;

use OCA\VaultCheck\Exception\VaultException;
use OCA\VaultCheck\Service\VaultKeyService;
use OCP\AppFramework\Controller;
use OCP\AppFramework\Http\Attribute\NoAdminRequired;
use OCP\AppFramework\Http\JSONResponse;
use OCP\IRequest;
use OCP\ISession;
use OCP\IUserSession;

/**
 * VC-01 vault lifecycle API. All errors are JSON {error:<code>}.
 * Mutations are CSRF-guarded by the framework default (session auth);
 * app-password (companion) clients ride the platform basic-auth path.
 */
class VaultController extends Controller
{
	public function __construct(
		string $appName,
		IRequest $request,
		private readonly IUserSession $userSession,
		private readonly VaultKeyService $vaultKeys,
		private readonly ISession $session,
	) {
		parent::__construct($appName, $request);
	}

	#[NoAdminRequired]
	public function init(): JSONResponse
	{
		return $this->respond(
			fn (): array => VaultKeyService::serialize(
				$this->vaultKeys->init($this->uid(), $this->params(), $this->ip()),
			),
			201,
		);
	}

	#[NoAdminRequired]
	public function get(): JSONResponse
	{
		return $this->respond(function (): array {
			$vault = $this->vaultKeys->getVault($this->uid());
			if ($vault === null) {
				throw new VaultException('vault_not_found', 'Vault not found', 404);
			}
			return VaultKeyService::serialize($vault);
		});
	}

	#[NoAdminRequired]
	public function rotate(): JSONResponse
	{
		return $this->respond(fn (): array => VaultKeyService::serialize(
			$this->vaultKeys->rotate($this->uid(), $this->params(), $this->sessionId(), $this->ip()),
		));
	}

	/**
	 * VC-01 pubkey discovery for collection ceremonies (VC-08/09). The
	 * 404 reveals init status of a known uid — accepted named oracle.
	 */
	#[NoAdminRequired]
	public function pubkey(string $uid): JSONResponse
	{
		return $this->respond(function () use ($uid): array {
			$pubkey = $this->vaultKeys->pubkeyFor($uid);
			if ($pubkey === null) {
				throw new VaultException('pubkey_not_found', 'Public key not found', 404);
			}
			return ['uid' => $uid, 'pubkey' => $pubkey];
		});
	}

	#[NoAdminRequired]
	public function lockdown(): JSONResponse
	{
		return $this->respond(fn (): array => VaultKeyService::serialize(
			$this->vaultKeys->lockdown($this->uid(), $this->ip()),
		));
	}

	#[NoAdminRequired]
	public function unlockChallenge(): JSONResponse
	{
		return $this->respond(fn (): array => $this->vaultKeys->issueUnlockChallenge($this->uid(), $this->sessionId()));
	}

	#[NoAdminRequired]
	public function unlock(): JSONResponse
	{
		return $this->respond(function (): array {
			$params = $this->params();
			// Accept {op, nonce} or the raw unsealed payload JSON string.
			if (isset($params['payload']) && is_string($params['payload'])) {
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
			return $this->vaultKeys->verifyUnlock($this->uid(), $this->sessionId(), $op, $nonce, $this->ip());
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
