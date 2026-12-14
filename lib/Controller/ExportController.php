<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Alexander Mäule <info@software-by-design.de>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\VaultCheck\Controller;

use OCA\VaultCheck\Exception\VaultException;
use OCA\VaultCheck\Service\ExportService;
use OCP\AppFramework\Controller;
use OCP\AppFramework\Http\Attribute\NoAdminRequired;
use OCP\AppFramework\Http\JSONResponse;
use OCP\IRequest;
use OCP\IUserSession;

/**
 * VC-17 encrypted export. GET returns the unsigned payload; the
 * client signs the manifest under a VMK-derived MAC key and
 * assembles the .vcx archive locally (F16 — the server cannot
 * forge the signature). The backup sink stores the client-signed
 * archive in the user's Files (/Vault backups/).
 */
class ExportController extends Controller
{
	public function __construct(
		string $appName,
		IRequest $request,
		private readonly IUserSession $userSession,
		private readonly ExportService $exports,
	) {
		parent::__construct($appName, $request);
	}

	#[NoAdminRequired]
	public function export(): JSONResponse
	{
		return $this->respond(fn (): array => $this->exports->buildExport($this->uid()));
	}

	#[NoAdminRequired]
	public function backup(): JSONResponse
	{
		return $this->respond(function (): array {
			$vcx = $this->request->getParam('vcx');
			if (!is_string($vcx) || $vcx === '') {
				throw new VaultException('validation_failed', 'Invalid export archive', 422);
			}
			return $this->exports->saveBackup($this->uid(), $vcx, $this->ip());
		});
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
}
