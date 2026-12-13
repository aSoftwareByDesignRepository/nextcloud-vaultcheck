<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Alexander Mäule <info@software-by-design.de>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\VaultCheck\Controller;

use OCA\VaultCheck\Exception\VaultException;
use OCA\VaultCheck\Service\CollectionService;
use OCP\AppFramework\Controller;
use OCP\AppFramework\Http\Attribute\NoAdminRequired;
use OCP\AppFramework\Http\JSONResponse;
use OCP\IRequest;
use OCP\ISession;
use OCP\IUserSession;

/**
 * VC-08/VC-09 collection API. Uniform 404 for non-members; member
 * role failures are 403 insufficient_role (service-enforced).
 */
class CollectionController extends Controller
{
	public function __construct(
		string $appName,
		IRequest $request,
		private readonly IUserSession $userSession,
		private readonly CollectionService $collections,
		private readonly ISession $session,
	) {
		parent::__construct($appName, $request);
	}

	#[NoAdminRequired]
	public function create(): JSONResponse
	{
		try {
			$result = $this->collections->createCollection($this->uid(), $this->params(), $this->ip());
			return new JSONResponse([
				'collection' => CollectionService::serializeMembership(
					$result['collection'],
					$result['member'],
					$result['member']->getRole(),
				),
				'replayed' => $result['replayed'],
			], $result['replayed'] ? 200 : 201);
		} catch (VaultException $e) {
			return $this->error($e);
		}
	}

	#[NoAdminRequired]
	public function index(): JSONResponse
	{
		return $this->respond(fn (): array => [
			'collections' => $this->collections->listForUser($this->uid()),
		]);
	}

	#[NoAdminRequired]
	public function rename(int $id): JSONResponse
	{
		return $this->respond(function () use ($id): array {
			$coll = $this->collections->rename($this->uid(), $id, $this->params(), $this->ip());
			return ['collection_id' => (int)$coll->getId(), 'name_ct' => $coll->getNameCt()];
		});
	}

	#[NoAdminRequired]
	public function delete(int $id): JSONResponse
	{
		return $this->respond(function () use ($id): array {
			$coll = $this->collections->deleteCollection($this->uid(), $id, $this->ip());
			return ['collection_id' => (int)$coll->getId(), 'tombstone' => true];
		});
	}

	#[NoAdminRequired]
	public function audit(int $id): JSONResponse
	{
		return $this->respond(fn (): array => $this->collections->listAudit($this->uid(), $id));
	}

	#[NoAdminRequired]
	public function members(int $id): JSONResponse
	{
		return $this->respond(fn (): array => $this->collections->listMembers($this->uid(), $id));
	}

	#[NoAdminRequired]
	public function addMember(int $id): JSONResponse
	{
		return $this->respond(fn (): array => $this->collections->addMember($this->uid(), $id, $this->params(), $this->ip()), 201);
	}

	#[NoAdminRequired]
	public function updateMember(int $id, string $uid): JSONResponse
	{
		return $this->respond(function () use ($id, $uid): array {
			$params = $this->params();
			$row = array_key_exists('role', $params)
				? $this->collections->setMemberRole($this->uid(), $id, $uid, $params, $this->ip())
				: $this->collections->setMemberExpiry($this->uid(), $id, $uid, $params, $this->ip());
			return $this->collections->serializeMemberRow($row);
		});
	}

	#[NoAdminRequired]
	public function removeMember(int $id, string $uid): JSONResponse
	{
		return $this->respond(function () use ($id, $uid): array {
			$this->collections->removeMember($this->uid(), $id, $uid, $this->ip());
			return ['collection_id' => $id, 'uid' => $uid, 'status' => 'removed'];
		});
	}

	#[NoAdminRequired]
	public function submitWrap(int $id): JSONResponse
	{
		return $this->respond(function () use ($id): array {
			$row = $this->collections->submitWrap($this->uid(), $id, $this->params(), $this->ip());
			return $this->collections->serializeMemberRow($row);
		});
	}

	#[NoAdminRequired]
	public function ack(int $id): JSONResponse
	{
		return $this->respond(function () use ($id): array {
			$row = $this->collections->ack($this->uid(), $id, $this->ip());
			return $this->collections->serializeMemberRow($row);
		});
	}

	#[NoAdminRequired]
	public function linkGroup(int $id): JSONResponse
	{
		return $this->respond(function () use ($id): array {
			$link = $this->collections->linkGroup($this->uid(), $id, $this->params(), $this->ip());
			return ['gid' => $link->getGid(), 'role' => $link->getRole()];
		}, 201);
	}

	#[NoAdminRequired]
	public function unlinkGroup(int $id, string $gid): JSONResponse
	{
		return $this->respond(function () use ($id, $gid): array {
			$this->collections->unlinkGroup($this->uid(), $id, $gid, $this->ip());
			return ['collection_id' => $id, 'gid' => $gid, 'status' => 'removed'];
		});
	}

	#[NoAdminRequired]
	public function rotate(int $id): JSONResponse
	{
		return $this->respond(function () use ($id): array {
			$coll = $this->collections->rotate($this->uid(), $id, $this->params(), $this->ip());
			return [
				'collection_id' => (int)$coll->getId(),
				'key_version' => (int)$coll->getKeyVersion(),
				'rotation_pending' => false,
			];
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
			return $this->error($e);
		}
	}

	private function error(VaultException $e): JSONResponse
	{
		return new JSONResponse(['error' => $e->getErrorCode()], $e->getStatus());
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
