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
use OCP\IConfig;
use OCP\IGroupManager;
use OCP\IRequest;
use OCP\IUser;
use OCP\IUserManager;
use OCP\IUserSession;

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
	private const MIN_TERM = 2;

	public function __construct(
		string $appName,
		IRequest $request,
		private readonly IUserManager $userManager,
		private readonly IGroupManager $groupManager,
		private readonly IConfig $config,
		private readonly IUserSession $userSession,
	) {
		parent::__construct($appName, $request);
	}

	/**
	 * NC enumeration privacy flags — an admin who disabled user
	 * enumeration (or restricted it to own groups / exact match) must
	 * not have that choice silently re-opened by this app's pickers
	 * (MOMOS 2026-12-15 finding 2).
	 */
	private function enumerationEnabled(): bool
	{
		return $this->config->getSystemValueBool('shareapi_allow_share_dialog_user_enumeration', true);
	}

	private function enumerationRestrictToGroup(): bool
	{
		return $this->config->getSystemValueBool('shareapi_restrict_user_enumeration_to_group', false);
	}

	private function enumerationFullMatch(): bool
	{
		return $this->config->getSystemValueBool('shareapi_restrict_user_enumeration_full_match', false);
	}

	private function callerUser(): ?IUser
	{
		return $this->userSession->getUser();
	}

	/**
	 * @param list<IUser> $users
	 * @return list<IUser>
	 */
	private function restrictToCallerGroups(array $users): array
	{
		$caller = $this->callerUser();
		if ($caller === null) {
			return [];
		}
		$callerGids = array_flip($this->groupManager->getUserGroupIds($caller));
		return array_values(array_filter(
			$users,
			fn (IUser $u): bool => (bool)array_intersect_key($callerGids, array_flip($this->groupManager->getUserGroupIds($u))),
		));
	}

	#[NoAdminRequired]
	public function users(): JSONResponse
	{
		$term = $this->searchTerm();
		if (!$this->enumerationEnabled() || mb_strlen($term) < self::MIN_TERM) {
			return new JSONResponse(['users' => []]);
		}
		$byUid = [];
		foreach ($this->userManager->search($term, self::LIMIT * 2) as $user) {
			$byUid[$user->getUID()] = $user;
		}
		foreach ($this->userManager->searchDisplayName($term, self::LIMIT * 2) as $user) {
			$byUid[$user->getUID()] = $user;
		}
		$found = array_values(array_filter(
			$byUid,
			static fn (IUser $u): bool => $u->isEnabled(),
		));
		if ($this->enumerationRestrictToGroup()) {
			$found = $this->restrictToCallerGroups($found);
		}
		if ($this->enumerationFullMatch()) {
			$found = array_values(array_filter(
				$found,
				static fn (IUser $u): bool => strcasecmp($u->getUID(), $term) === 0
					|| strcasecmp($u->getDisplayName(), $term) === 0,
			));
		}
		$users = [];
		foreach ($found as $user) {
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
		if (!$this->enumerationEnabled() || mb_strlen($term) < self::MIN_TERM) {
			return new JSONResponse(['groups' => []]);
		}
		$callerGids = null;
		if ($this->enumerationRestrictToGroup()) {
			$caller = $this->callerUser();
			if ($caller === null) {
				return new JSONResponse(['groups' => []]);
			}
			$callerGids = array_flip($this->groupManager->getUserGroupIds($caller));
		}
		$groups = [];
		foreach ($this->groupManager->search($term, self::LIMIT * 2, 0) as $group) {
			if ($callerGids !== null && !isset($callerGids[$group->getGID()])) {
				continue;
			}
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
		$group = $this->enumerationEnabled() ? $this->groupManager->get($gid) : null;
		if ($group === null) {
			return new JSONResponse(['error' => 'not_found'], 404);
		}
		// Uniform 404 when the caller may not enumerate foreign groups —
		// never distinguish "no such group" from "not your group". Both
		// enumeration restrictions apply: full-match-only is still an
		// enumeration restriction, and the member roster would bypass it
		// entirely (MOMOS 2026-12-21).
		$caller = $this->callerUser();
		if (($this->enumerationRestrictToGroup() || $this->enumerationFullMatch())
			&& ($caller === null || !$group->inGroup($caller))) {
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
