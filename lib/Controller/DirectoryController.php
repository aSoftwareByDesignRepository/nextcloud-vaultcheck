<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Alexander Mäule <info@software-by-design.de>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\VaultCheck\Controller;

use OCA\VaultCheck\Exception\VaultException;
use OCP\AppFramework\Controller;
use OCP\AppFramework\Http\Attribute\NoAdminRequired;
use OCP\AppFramework\Http\JSONResponse;
use OCP\IGroupManager;
use OCP\IRequest;
use OCP\IUser;
use OCP\IUserManager;

/**
 * People/group directory for the sharing pickers (VC-10, family
 * people-picker contract): canonical `search=` param with `q`
 * legacy alias dual-read server-side; user search merges uid and
 * display-name matches (IUserManager::search matches uid only on
 * several backends); disabled accounts never offered.
 */
class DirectoryController extends Controller
{
	private const LIMIT = 20;
	private const MEMBERS_LIMIT = 500;

	public function __construct(
		string $appName,
		IRequest $request,
		private readonly IUserManager $userManager,
		private readonly IGroupManager $groupManager,
	) {
		parent::__construct($appName, $request);
	}

	#[NoAdminRequired]
	public function users(): JSONResponse
	{
		$term = $this->searchTerm();
		$byUid = [];
		foreach ($this->userManager->search($term, self::LIMIT * 2) as $user) {
			$byUid[$user->getUID()] = $user;
		}
		foreach ($this->userManager->searchDisplayName($term, self::LIMIT * 2) as $user) {
			$byUid[$user->getUID()] = $user;
		}
		$users = [];
		foreach ($byUid as $user) {
			if (!$user->isEnabled()) {
				continue;
			}
			$users[] = self::userShape($user);
			if (count($users) >= self::LIMIT) {
				break;
			}
		}
		return new JSONResponse(['users' => $users]);
	}

	#[NoAdminRequired]
	public function groups(): JSONResponse
	{
		$term = $this->searchTerm();
		$groups = [];
		foreach ($this->groupManager->search($term, self::LIMIT * 2, 0) as $group) {
			$groups[] = [
				'gid' => $group->getGID(),
				'id' => $group->getGID(),
				'displayname' => $group->getDisplayName(),
			];
			if (count($groups) >= self::LIMIT) {
				break;
			}
		}
		return new JSONResponse(['groups' => $groups]);
	}

	/** Member list of one group (quick-share names-every-gainer, VC-10). */
	#[NoAdminRequired]
	public function groupMembers(string $gid): JSONResponse
	{
		$group = $this->groupManager->get($gid);
		if ($group === null) {
			return new JSONResponse(['error' => 'not_found'], 404);
		}
		// BL-7: bound the payload — a huge group must not serialize every
		// member into one response. Picker surfaces page by search anyway.
		$users = [];
		$truncated = false;
		foreach ($group->getUsers() as $user) {
			if (count($users) >= self::MEMBERS_LIMIT) {
				$truncated = true;
				break;
			}
			if ($user->isEnabled()) {
				$users[] = self::userShape($user);
			}
		}
		return new JSONResponse(['gid' => $gid, 'users' => $users, 'truncated' => $truncated]);
	}

	/** @return array{uid:string,id:string,userId:string,displayname:string} */
	private static function userShape(IUser $user): array
	{
		return [
			'uid' => $user->getUID(),
			'id' => $user->getUID(),
			'userId' => $user->getUID(),
			'displayname' => $user->getDisplayName(),
		];
	}

	private function searchTerm(): string
	{
		$term = $this->request->getParam('search');
		if (!is_string($term) || $term === '') {
			$term = $this->request->getParam('q');
		}
		return is_string($term) ? trim($term) : '';
	}
}
