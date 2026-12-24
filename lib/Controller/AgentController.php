<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Alexander Mäule <info@software-by-design.de>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\VaultCheck\Controller;

use OCA\VaultCheck\Exception\VaultException;
use OCA\VaultCheck\Service\AgentService;
use OCP\AppFramework\Controller;
use OCP\AppFramework\Http\Attribute\AnonRateLimit;
use OCP\AppFramework\Http\Attribute\BruteForceProtection;
use OCP\AppFramework\Http\Attribute\NoAdminRequired;
use OCP\AppFramework\Http\Attribute\NoCSRFRequired;
use OCP\AppFramework\Http\Attribute\PublicPage;
use OCP\AppFramework\Http\DataDownloadResponse;
use OCP\AppFramework\Http\JSONResponse;
use OCP\IRequest;
use OCP\ISession;
use OCP\IUserSession;

/**
 * VC-11 agent access profiles.
 *
 * Owner surface (session auth): create/list/revoke/re-scope.
 *
 * Agent surface (bearer only, #[PublicPage]): pending-grant poll
 * (bootstrap credential) and scoped item fetch. The bearer token is
 * accepted on /agent/* routes ONLY — it is not a session and grants
 * nothing elsewhere. The surface is read-only by construction: no
 * write verb exists on an agent route.
 */
class AgentController extends Controller
{
	public function __construct(
		string $appName,
		IRequest $request,
		private readonly IUserSession $userSession,
		private readonly AgentService $agents,
		private readonly ISession $session,
	) {
		parent::__construct($appName, $request);
	}

	// ── owner surface ───────────────────────────────────────────────────────

	#[NoAdminRequired]
	public function create(): JSONResponse
	{
		try {
			$result = $this->agents->createAgent($this->uid(), $this->params(), $this->ip(), $this->sessionId());
			$agent = $this->agents->serializeAgent($result['agent']);
			$agent['replayed'] = $result['replayed'];
			if ($result['unresolved_hosts'] !== []) {
				$agent['unresolved_hosts'] = $result['unresolved_hosts'];
			}
			return new JSONResponse($agent, $result['replayed'] ? 200 : 201);
		} catch (VaultException $e) {
			return new JSONResponse(['error' => $e->getErrorCode()], $e->getStatus());
		}
	}

	#[NoAdminRequired]
	public function listMine(): JSONResponse
	{
		return new JSONResponse(['agents' => $this->agents->listAgents($this->uid())]);
	}

	#[NoAdminRequired]
	public function revoke(string $id): JSONResponse
	{
		return $this->respond(fn () => ['agent' => $this->agents->revoke($this->uid(), $id, $this->ip())]);
	}

	#[NoAdminRequired]
	public function rescore(string $id): JSONResponse
	{
		return $this->respond(fn () => $this->agents->rescoreScope($this->uid(), $id, $this->params(), $this->ip()));
	}

	// ── agent surface (bearer auth) ─────────────────────────────────────────

	/**
	 * Pairing poll: bootstrap credential resolves unclaimed grants and
	 * delivers each sealed package atomically once.
	 */
	#[PublicPage]
	#[NoCSRFRequired]
	#[BruteForceProtection(action: 'vaultcheck-agent-poll')]
	#[AnonRateLimit(limit: 30, period: 300)]
	public function pending(): JSONResponse
	{
		return $this->respond(
			fn () => $this->agents->pendingGrants($this->bearer(), $this->ip()),
		);
	}

	/** Scoped fetch: the only data verb the agent surface exposes. */
	#[PublicPage]
	#[NoCSRFRequired]
	#[BruteForceProtection(action: 'vaultcheck-agent-fetch')]
	#[AnonRateLimit(limit: 60, period: 300)]
	public function items(): JSONResponse
	{
		return $this->respond(
			fn () => $this->agents->fetchAgentItems($this->bearer(), $this->ip()),
		);
	}

	/**
	 * Public download of the bundled vaultcheck-agent CLI. The file ships
	 * inside the signed app tarball (AGPL) and carries no secrets, so no
	 * session is required — the grant dialog hands users a copyable
	 * bootstrap command pointing here.
	 */
	#[PublicPage]
	#[NoCSRFRequired]
	#[AnonRateLimit(limit: 60, period: 3600)]
	public function binary(): DataDownloadResponse
	{
		$data = file_get_contents(dirname(__DIR__, 2) . '/bin/vaultcheck-agent');
		if ($data === false) {
			return new DataDownloadResponse('agent binary not found', 'vaultcheck-agent.txt', 'text/plain', 404);
		}
		return new DataDownloadResponse($data, 'vaultcheck-agent', 'application/octet-stream');
	}

	// ── helpers ─────────────────────────────────────────────────────────────

	/** Bearer credential from the Authorization header (never a body field). */
	private function bearer(): string
	{
		$header = $this->request->getHeader('Authorization');
		if (is_string($header) && str_starts_with($header, 'Bearer ')) {
			return trim(substr($header, 7));
		}
		return '';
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
