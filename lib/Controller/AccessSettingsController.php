<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Alexander Mäule <info@software-by-design.de>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\VaultCheck\Controller;

use OCA\VaultCheck\Exception\VaultException;
use OCA\VaultCheck\Service\AccessControlService;
use OCP\AppFramework\Controller;
use OCP\AppFramework\Http\Attribute\NoAdminRequired;
use OCP\AppFramework\Http\JSONResponse;
use OCP\IRequest;
use OCP\IUserSession;

/**
 * Access-door admin API (design-system law): mode + allowed
 * groups/users + app admins. App admins (or NC admins) only.
 */
class AccessSettingsController extends Controller
{
	public function __construct(
		string $appName,
		IRequest $request,
		private readonly IUserSession $userSession,
		private readonly AccessControlService $access,
	) {
		parent::__construct($appName, $request);
	}

	#[NoAdminRequired]
	public function get(): JSONResponse
	{
		try {
			$this->access->assertAppAdmin($this->uid());
		} catch (VaultException $e) {
			return new JSONResponse(['error' => $e->getErrorCode()], $e->getStatus());
		}
		return new JSONResponse(['access' => $this->shape()]);
	}

	#[NoAdminRequired]
	public function put(): JSONResponse
	{
		try {
			$this->access->assertAppAdmin($this->uid());
			$params = $this->request->getParams();
			if (array_key_exists('mode', $params)) {
				$this->access->setAccessMode((string)$params['mode']);
			}
			foreach (['users' => 'setAccessUsers', 'groups' => 'setAccessGroups', 'admins' => 'setAppAdmins'] as $key => $setter) {
				if (array_key_exists($key, $params)) {
					$list = $params[$key];
					if (!is_array($list)) {
						return new JSONResponse(['error' => 'validation_failed'], 422);
					}
					$this->access->{$setter}($list);
				}
			}
		} catch (VaultException $e) {
			return new JSONResponse(['error' => $e->getErrorCode()], $e->getStatus());
		}
		return new JSONResponse(['access' => $this->shape()]);
	}

	/** @return array{mode:string,users:list<array>,groups:list<array>,admins:list<array>,isAdmin:bool} */
	private function shape(): array
	{
		return [
			'mode' => $this->access->getAccessMode(),
			'users' => $this->access->usersWithNames($this->access->getAccessUsers()),
			'groups' => $this->access->groupsWithNames($this->access->getAccessGroups()),
			'admins' => $this->access->usersWithNames($this->access->getAppAdmins()),
			'isAdmin' => $this->access->isAppAdmin($this->uid()),
		];
	}

	private function uid(): string
	{
		return $this->userSession->getUser()?->getUID() ?? '';
	}
}
