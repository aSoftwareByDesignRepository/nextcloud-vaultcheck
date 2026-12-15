<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Alexander Mäule <info@software-by-design.de>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\VaultCheck\Controller;

use OCA\VaultCheck\Exception\VaultException;
use OCA\VaultCheck\Service\AccessControlService;
use OCA\VaultCheck\Service\CollectionSeatGate;
use OCA\VaultCheck\Service\CollectionService;
use OCA\VaultCheck\Service\LicenseService;
use OCP\AppFramework\Controller;
use OCP\AppFramework\Http\Attribute\NoAdminRequired;
use OCP\AppFramework\Http\JSONResponse;
use OCP\IRequest;
use OCP\IURLGenerator;
use OCP\IUserSession;

/**
 * Admin license API for the shared license-page pack (VC-06 VM-01):
 * status, VCK2 apply/remove, seat assign/revoke + user search.
 * Restricted to the VaultCheck app-admin role (or instance admin).
 */
class LicenseController extends Controller
{
	public function __construct(
		string $appName,
		IRequest $request,
		private readonly IUserSession $userSession,
		private readonly LicenseService $license,
		private readonly AccessControlService $access,
		private readonly CollectionSeatGate $seatGate,
		private readonly CollectionService $collections,
		private readonly IURLGenerator $url,
	) {
		parent::__construct($appName, $request);
	}

	#[NoAdminRequired]
	public function show(): JSONResponse
	{
		return $this->respond(fn (): array => $this->license->status());
	}

	/**
	 * VC-20.1 self-service seat state — NOT admin-gated: any authenticated
	 * user may learn whether the team-data gate applies to them and where
	 * the license portal lives (the banner CTA target on every client).
	 */
	#[NoAdminRequired]
	public function seatStatus(): JSONResponse
	{
		try {
			$uid = $this->uid();
			return new JSONResponse([
				'seat' => $this->seatGate->seatBlock($uid, $this->collections->activeCollectionIds($uid), 0),
				'portal_url' => $this->url->linkToRouteAbsolute('vaultcheck.page.license'),
			]);
		} catch (VaultException $e) {
			return new JSONResponse(['error' => $e->getErrorCode()], $e->getStatus());
		}
	}

	#[NoAdminRequired]
	public function apply(): JSONResponse
	{
		return $this->respond(function (): array {
			$key = $this->request->getParam('licenseKey', $this->request->getParam('key', ''));
			if (!is_string($key) || trim($key) === '') {
				throw new VaultException('validation_failed', 'licenseKey is required.', 422);
			}
			return $this->license->apply($this->uid(), $key, $this->ip());
		});
	}

	#[NoAdminRequired]
	public function remove(): JSONResponse
	{
		return $this->respond(fn (): array => $this->license->remove($this->uid(), $this->ip()));
	}

	#[NoAdminRequired]
	public function seats(): JSONResponse
	{
		return $this->respond(function (): array {
			$limit = (int)$this->request->getParam('limit', 50);
			$offset = (int)$this->request->getParam('offset', 0);
			return $this->license->listSeats($limit, $offset);
		});
	}

	#[NoAdminRequired]
	public function assignSeat(): JSONResponse
	{
		return $this->respond(function (): array {
			$userId = $this->request->getParam('userId', $this->request->getParam('uid', ''));
			$result = $this->license->assignSeat($this->uid(), $userId, $this->ip());
			return array_merge(['ok' => true], $result);
		}, 201);
	}

	#[NoAdminRequired]
	public function removeSeat(string $uid): JSONResponse
	{
		return $this->respond(function () use ($uid): array {
			$this->license->removeSeat($uid, $this->uid(), $this->ip());
			return ['ok' => true, 'seats' => $this->license->listSeats()['data']];
		});
	}

	#[NoAdminRequired]
	public function removeSeatPost(): JSONResponse
	{
		return $this->respond(function (): array {
			$userId = (string)$this->request->getParam('userId', $this->request->getParam('uid', ''));
			$this->license->removeSeat($userId, $this->uid(), $this->ip());
			return ['ok' => true, 'seats' => $this->license->listSeats()['data']];
		});
	}

	#[NoAdminRequired]
	public function searchUsers(): JSONResponse
	{
		return $this->respond(function (): array {
			$q = (string)$this->request->getParam('q', '');
			return ['users' => $this->license->searchUsersForSeats($q)];
		});
	}

	private function respond(callable $fn, int $okStatus = 200): JSONResponse
	{
		try {
			$this->assertAdmin();
			return new JSONResponse($fn(), $okStatus);
		} catch (VaultException $e) {
			return new JSONResponse(['error' => $e->getErrorCode()], $e->getStatus());
		}
	}

	private function assertAdmin(): void
	{
		$uid = $this->uid();
		if ($uid === '' || !$this->access->isAppAdmin($uid)) {
			throw new VaultException('access_denied', 'App admin required', 403);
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
