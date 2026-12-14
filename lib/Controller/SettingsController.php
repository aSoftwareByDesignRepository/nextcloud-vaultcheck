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
use OCP\IRequest;
use OCP\IUserSession;

/**
 * Small user-facing settings (VC-17 backup prefs). Server stores only
 * non-secret knobs — no plaintext, no keys. Whitelisted keys only.
 */
class SettingsController extends Controller
{
	private const ALLOWED = ['backup_enabled', 'backup_path', 'backup_interval_h', 'last_backup_at', 'hibp_consent'];
	private const DEFAULTS = [
		'backup_enabled' => false,
		'backup_path' => 'Vault backups',
		'backup_interval_h' => 24,
		'last_backup_at' => null,
		// VC-18: the HIBP breach check is the only third-party call the
		// app makes — opt-in, default off (Art. 6 consent surface).
		'hibp_consent' => false,
	];

	public function __construct(
		string $appName,
		IRequest $request,
		private readonly IUserSession $userSession,
		private readonly IConfig $config,
	) {
		parent::__construct($appName, $request);
	}

	#[NoAdminRequired]
	public function get(): JSONResponse
	{
		$stored = $this->readAll();
		return new JSONResponse(['settings' => $stored]);
	}

	#[NoAdminRequired]
	public function put(): JSONResponse
	{
		$uid = $this->uid();
		$incoming = $this->request->getParams();
		$current = $this->readAll();
		foreach (self::ALLOWED as $key) {
			if (!array_key_exists($key, $incoming)) {
				continue;
			}
			$v = $incoming[$key];
			switch ($key) {
				case 'backup_enabled':
				case 'hibp_consent':
					$current[$key] = $v === true || $v === 'true' || $v === 1 || $v === '1';
					break;
				case 'backup_path':
					if (!is_string($v) || mb_strlen($v) > 512 || str_contains($v, '..')) {
						return new JSONResponse(['error' => 'validation_failed'], 422);
					}
					$current[$key] = trim($v) === '' ? 'Vault backups' : trim($v);
					break;
				case 'backup_interval_h':
					if (!is_int($v) || $v < 1 || $v > 720) {
						return new JSONResponse(['error' => 'validation_failed'], 422);
					}
					$current[$key] = $v;
					break;
				case 'last_backup_at':
					$current[$key] = is_string($v) && $v !== '' ? substr($v, 0, 40) : null;
					break;
			}
		}
		$this->config->setUserValue($uid, 'vaultcheck', 'webui_settings', (string)json_encode($current));
		return new JSONResponse(['settings' => $current]);
	}

	/** @return array<string,mixed> */
	private function readAll(): array
	{
		$raw = $this->config->getUserValue($this->uid(), 'vaultcheck', 'webui_settings', '');
		$out = self::DEFAULTS;
		if ($raw !== '') {
			$decoded = json_decode($raw, true);
			if (is_array($decoded)) {
				foreach (self::ALLOWED as $key) {
					if (array_key_exists($key, $decoded)) {
						$out[$key] = $decoded[$key];
					}
				}
			}
		}
		return $out;
	}

	private function uid(): string
	{
		return $this->userSession->getUser()?->getUID() ?? '';
	}
}
