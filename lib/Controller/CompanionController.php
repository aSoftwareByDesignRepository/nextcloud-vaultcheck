<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Alexander Mäule <info@software-by-design.de>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\VaultCheck\Controller;

use OCA\VaultCheck\Config\VendorPublicKey;
use OCA\VaultCheck\Db\DmsMapper;
use OCA\VaultCheck\License\Vck2Codec;
use OCA\VaultCheck\Service\LicenseService;
use OCA\VaultCheck\Service\VaultKeyService;
use OCP\App\IAppManager;
use OCP\AppFramework\Controller;
use OCP\AppFramework\Http\Attribute\NoAdminRequired;
use OCP\AppFramework\Http\Attribute\NoCSRFRequired;
use OCP\AppFramework\Http\JSONResponse;
use OCP\IRequest;
use OCP\ISession;
use OCP\IUserSession;

/**
 * Companion bootstrap (VC-06 VM-02): the ONE endpoint the app calls after
 * app-password auth. Never seat-gated (the wall needs this state to
 * render); app-password proof + credential TTL are enforced by
 * CompanionLicenseMiddleware before this code runs.
 */
class CompanionController extends Controller
{
	private const MIN_CLIENT_VERSION = '0.1.0';

	public function __construct(
		string $appName,
		IRequest $request,
		private readonly IUserSession $userSession,
		private readonly ISession $session,
		private readonly LicenseService $license,
		private readonly VaultKeyService $vaults,
		private readonly DmsMapper $dms,
		private readonly IAppManager $appManager,
	) {
		parent::__construct($appName, $request);
	}

	#[NoAdminRequired]
	#[NoCSRFRequired]
	public function bootstrap(): JSONResponse
	{
		$user = $this->userSession->getUser();
		if ($user === null) {
			return new JSONResponse(['error' => 'not_authenticated'], 401);
		}
		$uid = $user->getUID();
		$state = $this->license->gateState($uid);
		if (($state['gratis'] ?? false) && !($state['seatAssigned'] ?? false)) {
			// Gratis first-run (VC-06 BQ-2): bootstrap is the one endpoint
			// the seat gate must not block, and a gratis server has no
			// signed envelope for the companion to verify — so claim the
			// gratis seat here (lock-serialized, audited; a full budget
			// or a concurrently applied licence simply leaves the user
			// unseated and the wall renders). Every other companion API
			// still re-checks the seat server-side before serving.
			$ip = trim((string)$this->request->getRemoteAddress());
			$this->license->trySelfAssignGratisSeat($uid, $ip !== '' ? $ip : null);
			$state = $this->license->gateState($uid);
		}
		$status = $this->license->status();
		$enabledForUser = $state['seatAssigned'] && $state['seatWithinLimit'] && $state['planActive'];
		$expiresAt = is_array($status['state'] ?? null) ? ($status['state']['validUntil'] ?? null) : null;

		// Family-standard licensing block — verifyLicenseEnvelope +
		// resolveOnboardingGate consume this shape unmodified.
		$licensing = [
			'product' => Vck2Codec::PRODUCT,
			'format' => Vck2Codec::FORMAT,
			'mobileSeats' => is_array($status['state'] ?? null) ? (int)($status['state']['mobileSeats'] ?? 0) : 0,
			'mobileSeatsUsed' => (int)($status['seats']['assigned'] ?? 0),
			'agentTokens' => is_array($status['state'] ?? null) ? (int)($status['state']['agentTokens'] ?? 0) : 0,
			'agentTokensUsed' => $state['agentsUsed'],
			'agentsFreeLimit' => LicenseService::FREE_AGENT_SLOTS,
			'enabledForUser' => $enabledForUser,
			'expiresAt' => is_string($expiresAt) ? $expiresAt : null,
			// Gratis claim (VC-06 BQ-2) — strict shape only: the
			// companion honours it solely when no envelope material is
			// present, the key has no licence counters/expiry, and the
			// seat fields below are fully consistent. Counters only;
			// no admin-scope envelope data (BL-5 unchanged).
			'gratis' => (bool)($state['gratis'] ?? false),
			'gratisSeats' => $this->license->gratisSeats(),
		];
		// BL-5: the signed license envelope (customerId, validity, seat
		// counters, vendor pubkey) is admin-scope data — the same fields
		// LicenseController guards behind the app-admin role. Only a
		// companion-authenticated request may receive it: the
		// X-VaultCheck-Companion marker the app always sends, or a session
		// pinned to an app password. A plain browser cookie session gets
		// the user's own gate state, never the raw envelope.
		$companionAuthed = trim((string)$this->request->getHeader('X-VaultCheck-Companion')) === '1'
			|| (is_string($this->session->get('app_password')) && $this->session->get('app_password') !== '');
		if ($companionAuthed && $state['hasLicense'] && $state['payloadB64'] !== null && $state['signatureB64'] !== null) {
			$licensing['payloadB64'] = $state['payloadB64'];
			$licensing['signatureB64'] = $state['signatureB64'];
			$licensing['envelope'] = [
				'format' => Vck2Codec::FORMAT,
				'payloadB64' => $state['payloadB64'],
				'signatureB64' => $state['signatureB64'],
			];
			$licensing['vendorPublicKeyB64'] = VendorPublicKey::publicKeyB64();
		}

		$vault = $this->vaults->getVault($uid);
		$vaultBlock = [
			'initialized' => $vault !== null,
			'kdf' => $vault !== null ? [
				'algo' => $vault->getKdfAlgo(),
				'm' => $vault->getKdfM(),
				't' => $vault->getKdfT(),
				'p' => $vault->getKdfP(),
			] : null,
			'lockdown' => $vault !== null && $vault->getLockdownAt() !== null,
		];

		$dmsRow = $this->dms->findByOwner($uid);
		$dmsBlock = null;
		if ($dmsRow !== null) {
			$next = null;
			$lastAlive = $dmsRow->getLastAliveAt();
			if ($lastAlive !== null) {
				$next = $lastAlive->modify('+' . max(1, (int)$dmsRow->getCheckinDays()) . ' days')
					->format(\DateTimeInterface::ATOM);
			}
			$dmsBlock = [
				'state' => $dmsRow->getState(),
				'nextDeadlineAt' => $next,
			];
		}

		return new JSONResponse([
			'appId' => 'vaultcheck',
			'apiVersion' => 1,
			'serverVersion' => $this->appManager->getAppVersion('vaultcheck'),
			'minClientVersion' => self::MIN_CLIENT_VERSION,
			'user' => [
				'uid' => $uid,
				'userId' => $uid,
				'displayName' => $user->getDisplayName(),
			],
			'capabilities' => [
				'items' => true,
				'collections' => true,
				'wraps' => true,
				'dms' => $dmsRow !== null,
				'agentsFreeLimit' => LicenseService::FREE_AGENT_SLOTS,
				'clipboardSec' => 60,
				'vaultcheck.companion.min' => 1,
			],
			'licensing' => $licensing,
			'seatAssigned' => $state['seatAssigned'],
			'seatWithinLimit' => $state['seatWithinLimit'],
			'licenseAccess' => $enabledForUser ? 'ok' : ($state['hasLicense'] ? 'no_seat' : 'no_license'),
			'mobileAppStatus' => LicenseService::MOBILE_APP_STATUS,
			'vault' => $vaultBlock,
			'dms' => $dmsBlock,
			'agents' => [
				'used' => $state['agentsUsed'],
				'limit' => $state['agentsLimit'],
			],
		]);
	}
}
