<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Alexander Mäule <info@software-by-design.de>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\VaultCheck\Controller;

use OCA\VaultCheck\Exception\VaultException;
use OCA\VaultCheck\Service\ItemService;
use OCP\AppFramework\Controller;
use OCP\AppFramework\Http\Attribute\NoAdminRequired;
use OCP\AppFramework\Http\JSONResponse;
use OCP\IRequest;
use OCP\ISession;
use OCP\IUserSession;

/**
 * VC-02 personal item API. Foreign/missing ids answer the identical
 * 404 {error:not_found} body (no existence oracle).
 */
class ItemController extends Controller
{
	public function __construct(
		string $appName,
		IRequest $request,
		private readonly IUserSession $userSession,
		private readonly ItemService $items,
		private readonly ISession $session,
	) {
		parent::__construct($appName, $request);
	}

	#[NoAdminRequired]
	public function index(): JSONResponse
	{
		return $this->respond(function (): array {
			$since = $this->request->getParam('since');
			$result = $this->items->list($this->uid(), is_string($since) ? $since : null);
			return [
				'items' => array_map(
					static fn ($item): array => ItemService::serialize($item),
					$result['items'],
				),
				'next_cursor' => $result['next_cursor'],
				'sync_reset' => $result['sync_reset'],
				'seat' => $result['seat'],
			];
		});
	}

	#[NoAdminRequired]
	public function create(): JSONResponse
	{
		try {
			$result = $this->items->create($this->uid(), $this->params(), $this->ip(), $this->sessionId());
			return new JSONResponse([
				'item' => ItemService::serialize($result['item']),
				'replayed' => $result['replayed'],
			], $result['replayed'] ? 200 : 201);
		} catch (VaultException $e) {
			return new JSONResponse(['error' => $e->getErrorCode()], $e->getStatus());
		}
	}

	#[NoAdminRequired]
	public function update(string $id): JSONResponse
	{
		return $this->respond(fn (): array => ItemService::serialize(
			$this->items->update($this->uid(), $id, $this->params(), $this->ip(), $this->sessionId()),
		));
	}

	#[NoAdminRequired]
	public function delete(string $id): JSONResponse
	{
		return $this->respond(fn (): array => ItemService::serialize(
			$this->items->delete($this->uid(), $id, $this->ip(), $this->sessionId()),
		));
	}

	/** VC-12/SEC-13: owner approves a request-sourced item (clears untrusted). */
	#[NoAdminRequired]
	public function trust(string $id): JSONResponse
	{
		return $this->respond(fn (): array => ItemService::serialize(
			$this->items->trust($this->uid(), $id, $this->ip(), $this->sessionId()),
		));
	}

	/** VC-15: prior ciphertext versions, newest first (ciphertext-only). */
	#[NoAdminRequired]
	public function revisions(string $id): JSONResponse
	{
		return $this->respond(fn (): array => [
			'revisions' => $this->items->revisions($this->uid(), $id),
		]);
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
