<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Alexander Mäule <info@software-by-design.de>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\VaultCheck\Service;

use OCA\VaultCheck\Exception\VaultException;
use OCP\IConfig;
use OCP\IGroupManager;
use OCP\IUserManager;

/**
 * Access door (design-system law): Open vs Restricted mode, allowed
 * groups/users, dedicated App Admin role. Settings are app-level
 * (appconfig), edited via the admin access API — never per-user.
 */
class AccessControlService
{
	public const KEY_ACCESS_MODE = 'access_mode'; // open (default) | listed
	public const KEY_ACCESS_USERS = 'access_users_json';
	public const KEY_ACCESS_GROUPS = 'access_groups_json';
	public const KEY_APP_ADMINS = 'app_admins_json';

	private const APP_ID = 'vaultcheck';
	private const MAX_LIST = 500;

	public function __construct(
		private readonly IConfig $config,
		private readonly IGroupManager $groupManager,
		private readonly IUserManager $userManager,
	) {
	}

	// ── Reads ────────────────────────────────────────────────────────

	public function getAccessMode(): string
	{
		$mode = (string)$this->config->getAppValue(self::APP_ID, self::KEY_ACCESS_MODE, 'open');
		return $mode === 'listed' ? 'listed' : 'open';
	}

	/** @return list<string> */
	public function getAccessUsers(): array
	{
		return $this->decodeList(self::KEY_ACCESS_USERS);
	}

	/** @return list<string> */
	public function getAccessGroups(): array
	{
		return $this->decodeList(self::KEY_ACCESS_GROUPS);
	}

	/** @return list<string> */
	public function getAppAdmins(): array
	{
		return $this->decodeList(self::KEY_APP_ADMINS);
	}

	// ── Writes (validated; admin API only) ───────────────────────────

	public function setAccessMode(string $mode): void
	{
		if (!in_array($mode, ['open', 'listed'], true)) {
			throw new VaultException('validation_failed', 'access_mode must be open|listed', 422);
		}
		$this->config->setAppValue(self::APP_ID, self::KEY_ACCESS_MODE, $mode);
	}

	/** @param list<string> $uids */
	public function setAccessUsers(array $uids): void
	{
		$this->encodeList(self::KEY_ACCESS_USERS, $this->validateUsers($uids));
	}

	/** @param list<string> $gids */
	public function setAccessGroups(array $gids): void
	{
		$this->encodeList(self::KEY_ACCESS_GROUPS, $this->validateGroups($gids));
	}

	/** @param list<string> $uids */
	public function setAppAdmins(array $uids): void
	{
		$this->encodeList(self::KEY_APP_ADMINS, $this->validateUsers($uids));
	}

	// ── Gates ────────────────────────────────────────────────────────

	public function isAppAdmin(string $uid): bool
	{
		if ($uid === '') {
			return false;
		}
		if (in_array($uid, $this->getAppAdmins(), true)) {
			return true;
		}
		return $this->groupManager->isAdmin($uid);
	}

	public function canAccessApp(string $uid): bool
	{
		if ($uid === '') {
			return false;
		}
		if ($this->isAppAdmin($uid)) {
			return true;
		}
		if ($this->getAccessMode() === 'open') {
			return true;
		}
		if (in_array($uid, $this->getAccessUsers(), true)) {
			return true;
		}
		foreach ($this->getAccessGroups() as $gid) {
			if ($this->groupManager->isInGroup($uid, $gid)) {
				return true;
			}
		}
		return false;
	}

	public function assertAccess(string $uid): void
	{
		if (!$this->canAccessApp($uid)) {
			throw new VaultException('access_denied', 'Access denied', 403);
		}
	}

	public function assertAppAdmin(string $uid): void
	{
		if (!$this->isAppAdmin($uid)) {
			throw new VaultException('access_denied', 'App admin required', 403);
		}
	}

	// ── Display hydration for the admin UI ───────────────────────────

	/** @return list<array{uid:string,displayname:string}> */
	public function usersWithNames(array $uids): array
	{
		$out = [];
		foreach ($uids as $uid) {
			$user = $this->userManager->get($uid);
			$out[] = ['uid' => $uid, 'displayname' => $user?->getDisplayName() ?? $uid];
		}
		return $out;
	}

	/** @return list<array{gid:string,displayname:string}> */
	public function groupsWithNames(array $gids): array
	{
		$out = [];
		foreach ($gids as $gid) {
			$group = $this->groupManager->get($gid);
			$out[] = ['gid' => $gid, 'displayname' => $group?->getDisplayName() ?? $gid];
		}
		return $out;
	}

	// ── Internals ────────────────────────────────────────────────────

	/** @return list<string> */
	private function decodeList(string $key): array
	{
		$raw = (string)$this->config->getAppValue(self::APP_ID, $key, '');
		if ($raw === '') {
			return [];
		}
		$decoded = json_decode($raw, true);
		if (!is_array($decoded)) {
			return [];
		}
		return array_values(array_filter(array_map(
			static fn ($v): string => is_string($v) ? trim($v) : '',
			$decoded,
		), static fn (string $v): bool => $v !== ''));
	}

	/** @param list<string> $ids */
	private function encodeList(string $key, array $ids): void
	{
		$this->config->setAppValue(self::APP_ID, $key, (string)json_encode(array_values($ids)));
	}

	/**
	 * @param list<string> $uids
	 * @return list<string>
	 */
	private function validateUsers(array $uids): array
	{
		$uids = array_values(array_unique(array_filter(array_map(
			static fn ($v): string => is_string($v) ? trim($v) : '',
			$uids,
		), static fn (string $v): bool => $v !== '')));
		if (count($uids) > self::MAX_LIST) {
			throw new VaultException('validation_failed', 'too many entries', 422);
		}
		foreach ($uids as $uid) {
			if ($this->userManager->get($uid) === null) {
				throw new VaultException('unknown_user', 'Unknown user', 422);
			}
		}
		return $uids;
	}

	/**
	 * @param list<string> $gids
	 * @return list<string>
	 */
	private function validateGroups(array $gids): array
	{
		$gids = array_values(array_unique(array_filter(array_map(
			static fn ($v): string => is_string($v) ? trim($v) : '',
			$gids,
		), static fn (string $v): bool => $v !== '')));
		if (count($gids) > self::MAX_LIST) {
			throw new VaultException('validation_failed', 'too many entries', 422);
		}
		foreach ($gids as $gid) {
			if ($this->groupManager->get($gid) === null) {
				throw new VaultException('unknown_group', 'Unknown group', 422);
			}
		}
		return $gids;
	}
}
