<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Alexander Mäule <info@software-by-design.de>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\VaultCheck\Service;

use OCA\VaultCheck\Db\AuditEntity;
use OCA\VaultCheck\Db\AuditMapper;
use OCP\IConfig;

/**
 * Peppered audit trail (SEC-B02).
 *
 * ip_hash = HMAC-SHA256(pepper, saltHex|ip) with a fresh per-row 16-byte
 * salt (hex). The pepper comes from the NC system value
 * `vaultcheck_audit_pepper` (config.php, never the DB); when unset it falls
 * back to a value derivable from the system secret — still never stored in
 * the DB, so a DB-only attacker cannot rainbow the hashes.
 */
class AuditService
{
	public const ACTIONS = [
		'vault_init',
		'vault_rotate',
		'vault_pubkey_put',
		'vault_lockdown',
		'vault_unlock',
		'item_create',
		'item_update',
		'item_delete',
		'coll_create',
		'coll_rename',
		'coll_delete',
		'member_add',
		'member_remove',
		'member_ack',
		'member_role',
		'wrap_fulfilled',
		'wrap_revoked',
		'key_rotated',
		'coll_group_link',
		'coll_group_unlink',
		'claim_create',
		'claim_fetch',
		'claim_submit',
		'claim_revoke',
		'item_trust',
		'export_backup',
		'agent_grant',
		'agent_claim',
		'agent_fetch',
		'agent_revoke',
		'agent_rescope',
		'dms_config',
		'dms_alive',
		'dms_veto',
		'dms_trustee_add',
		'dms_trustee_remove',
		'dms_pending',
		'dms_released',
		'dms_claim',
		'dms_handover_fetch',
		'license_apply',
		'license_remove',
		'seat_assign',
		'seat_revoke',
		'dms_rekey',
	];

	public function __construct(
		private readonly AuditMapper $mapper,
		private readonly IConfig $config,
	) {
	}

	public function record(string $uid, string $action, ?string $targetId = null, ?string $ip = null): AuditEntity
	{
		if (!in_array($action, self::ACTIONS, true)) {
			throw new \InvalidArgumentException('Unknown audit action: ' . $action);
		}
		$saltHex = bin2hex(random_bytes(16));
		$entity = new AuditEntity();
		$entity->setUid($uid);
		$entity->setAction($action);
		$entity->setTargetId($targetId);
		$entity->setSalt($saltHex);
		$entity->setIpHash($ip === null || $ip === '' ? null : $this->ipHash($saltHex, $ip));
		$entity->setCreatedAt(new \DateTime('now', new \DateTimeZone('UTC')));
		return $this->mapper->insert($entity);
	}

	/**
	 * Collection-scoped audit rows for the manager audit view (VC-10).
	 *
	 * @return list<AuditEntity>
	 */
	public function forCollection(int $collectionId, int $limit = 100): array
	{
		return $this->mapper->findForCollection($collectionId, $limit);
	}

	public function ipHash(string $saltHex, string $ip): string
	{
		return hash_hmac('sha256', $saltHex . '|' . $ip, $this->pepper());
	}

	/** System-config pepper; derivable fallback from the system secret. */
	public function pepper(): string
	{
		$pepper = '';
		try {
			$pepper = $this->config->getSystemValueString('vaultcheck_audit_pepper', '');
		} catch (\Throwable) {
			$pepper = '';
		}
		if ($pepper !== '') {
			return $pepper;
		}
		$secret = '';
		try {
			$secret = $this->config->getSystemValueString('secret', '');
		} catch (\Throwable) {
			$secret = '';
		}
		return hash('sha256', 'vaultcheck-audit-pepper-v1|' . $secret);
	}

	public function eraseUser(string $uid): void
	{
		$this->mapper->deleteByUid($uid);
	}
}
