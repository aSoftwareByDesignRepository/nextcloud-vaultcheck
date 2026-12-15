<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Alexander Mäule <info@software-by-design.de>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\VaultCheck\Tests\Unit\Controller;

use OCA\VaultCheck\Controller\CompanionController;
use OCA\VaultCheck\Db\DmsMapper;
use OCA\VaultCheck\Service\LicenseService;
use OCA\VaultCheck\Service\VaultKeyService;
use OCP\AppFramework\Http\JSONResponse;
use OCP\App\IAppManager;
use OCP\IRequest;
use OCP\ISession;
use OCP\IUser;
use OCP\IUserSession;
use PHPUnit\Framework\TestCase;

final class CompanionControllerTest extends TestCase
{
	/** @param array<string,mixed> $gate overrides for LicenseService::gateState() */
	private function controller(?string $marker, ?string $appPassword, array $gate = []): CompanionController
	{
		$request = $this->createMock(IRequest::class);
		$request->method('getHeader')->willReturn($marker ?? '');
		$request->method('getRemoteAddress')->willReturn('203.0.113.7');

		$user = $this->createMock(IUser::class);
		$user->method('getUID')->willReturn('alice');
		$user->method('getDisplayName')->willReturn('Alice');
		$userSession = $this->createMock(IUserSession::class);
		$userSession->method('getUser')->willReturn($user);

		$session = $this->createMock(ISession::class);
		$session->method('get')->willReturn($appPassword);

		$license = $this->createMock(LicenseService::class);
		$license->method('gateState')->willReturn(array_merge([
			'hasLicense' => true,
			'seatAssigned' => true,
			'seatWithinLimit' => true,
			'planActive' => true,
			'agentsUsed' => 0,
			'agentsLimit' => LicenseService::FREE_AGENT_SLOTS,
			'payloadB64' => 'PAYLOAD',
			'signatureB64' => 'SIG',
		], $gate));
		$license->method('status')->willReturn([
			'state' => ['validUntil' => '2030-01-01', 'mobileSeats' => 5, 'agentTokens' => 10],
			'seats' => ['assigned' => 1],
		]);

		$vaults = $this->createMock(VaultKeyService::class);
		$vaults->method('getVault')->willReturn(null);

		$dms = $this->createMock(DmsMapper::class);
		$dms->method('findByOwner')->willReturn(null);

		$appManager = $this->createMock(IAppManager::class);
		$appManager->method('getAppVersion')->willReturn('9.9.9');

		return new CompanionController(
			'vaultcheck', $request, $userSession, $session,
			$license, $vaults, $dms, $appManager,
		);
	}

	/** @return array<string,mixed> */
	private function licensing(JSONResponse $response): array
	{
		$data = $response->getData();
		$this->assertIsArray($data['licensing'] ?? null);
		return $data['licensing'];
	}

	public function testCookieSessionGetsGateStateWithoutLicenseEnvelope(): void
	{
		// BL-5: a plain browser cookie session never receives the signed
		// VCK2 envelope (admin-scope fields) — only its own gate state.
		$licensing = $this->licensing($this->controller(null, null)->bootstrap());
		$this->assertArrayNotHasKey('payloadB64', $licensing);
		$this->assertArrayNotHasKey('signatureB64', $licensing);
		$this->assertArrayNotHasKey('envelope', $licensing);
		$this->assertArrayNotHasKey('vendorPublicKeyB64', $licensing);
		$this->assertTrue($licensing['enabledForUser']);
	}

	public function testCompanionMarkerSessionGetsLicenseEnvelope(): void
	{
		$licensing = $this->licensing($this->controller('1', null)->bootstrap());
		$this->assertSame('PAYLOAD', $licensing['payloadB64'] ?? null);
		$this->assertSame('SIG', $licensing['signatureB64'] ?? null);
		$this->assertSame('PAYLOAD', $licensing['envelope']['payloadB64'] ?? null);
		$this->assertArrayHasKey('vendorPublicKeyB64', $licensing);
	}

	public function testAppPasswordSessionGetsLicenseEnvelope(): void
	{
		$licensing = $this->licensing($this->controller(null, 'app-token')->bootstrap());
		$this->assertSame('PAYLOAD', $licensing['payloadB64'] ?? null);
	}

	public function testNoLicenseNeverShipsEnvelopeEvenForCompanion(): void
	{
		$licensing = $this->licensing($this->controller('1', 'app-token', [
			'hasLicense' => false,
			'payloadB64' => null,
			'signatureB64' => null,
		])->bootstrap());
		$this->assertArrayNotHasKey('payloadB64', $licensing);
		$this->assertArrayNotHasKey('envelope', $licensing);
	}

	/** @return array<string,mixed> gratis, unseated gate state */
	private function gratisGate(bool $seated): array
	{
		return [
			'hasLicense' => false,
			'licenseValid' => false,
			'seatAssigned' => $seated,
			'seatWithinLimit' => $seated,
			'planActive' => true,
			'gratis' => true,
			'expiresAt' => null,
			'agentsUsed' => 0,
			'agentsLimit' => LicenseService::FREE_AGENT_SLOTS,
			'payloadB64' => null,
			'signatureB64' => null,
		];
	}

	public function testGratisBootstrapClaimsSeatAndShipsStrictGratisShape(): void
	{
		// First-run gratis (VC-06 BQ-2): bootstrap claims the seat under
		// the lock, then ships gratis=true + budget + consistent seat
		// state and NO envelope material of any kind.
		$request = $this->createMock(IRequest::class);
		$request->method('getHeader')->willReturn('1');
		$request->method('getRemoteAddress')->willReturn('203.0.113.7');

		$user = $this->createMock(IUser::class);
		$user->method('getUID')->willReturn('alice');
		$user->method('getDisplayName')->willReturn('Alice');
		$userSession = $this->createMock(IUserSession::class);
		$userSession->method('getUser')->willReturn($user);

		$session = $this->createMock(ISession::class);
		$session->method('get')->willReturn(null);

		$license = $this->createMock(LicenseService::class);
		$license->method('gateState')->willReturnOnConsecutiveCalls(
			$this->gratisGate(false),
			$this->gratisGate(true),
		);
		$license->method('status')->willReturn([
			'state' => null,
			'seats' => ['assigned' => 1],
		]);
		$license->method('gratisSeats')->willReturn(3);
		$license->expects($this->once())->method('trySelfAssignGratisSeat')
			->with('alice', '203.0.113.7')->willReturn(true);

		$vaults = $this->createMock(VaultKeyService::class);
		$vaults->method('getVault')->willReturn(null);
		$dms = $this->createMock(DmsMapper::class);
		$dms->method('findByOwner')->willReturn(null);
		$appManager = $this->createMock(IAppManager::class);
		$appManager->method('getAppVersion')->willReturn('9.9.9');

		$controller = new CompanionController(
			'vaultcheck', $request, $userSession, $session,
			$license, $vaults, $dms, $appManager,
		);
		$response = $controller->bootstrap();
		$data = $response->getData();
		$licensing = $this->licensing($response);

		$this->assertTrue($licensing['gratis']);
		$this->assertSame(3, $licensing['gratisSeats']);
		$this->assertTrue($licensing['enabledForUser']);
		$this->assertSame(0, $licensing['mobileSeats']);
		$this->assertSame(0, $licensing['agentTokens']);
		$this->assertNull($licensing['expiresAt']);
		$this->assertArrayNotHasKey('payloadB64', $licensing);
		$this->assertArrayNotHasKey('signatureB64', $licensing);
		$this->assertArrayNotHasKey('envelope', $licensing);
		$this->assertArrayNotHasKey('vendorPublicKeyB64', $licensing);
		$this->assertTrue($data['seatAssigned']);
		$this->assertTrue($data['seatWithinLimit']);
		$this->assertSame('ok', $data['licenseAccess']);
	}

	public function testGratisBootstrapWithExhaustedBudgetStaysUnseated(): void
	{
		// Budget full: the claim fails closed (false), bootstrap still
		// renders — unseated, enabledForUser false, no_license.
		$request = $this->createMock(IRequest::class);
		$request->method('getHeader')->willReturn('1');
		$request->method('getRemoteAddress')->willReturn('203.0.113.7');

		$user = $this->createMock(IUser::class);
		$user->method('getUID')->willReturn('alice');
		$user->method('getDisplayName')->willReturn('Alice');
		$userSession = $this->createMock(IUserSession::class);
		$userSession->method('getUser')->willReturn($user);

		$session = $this->createMock(ISession::class);
		$session->method('get')->willReturn(null);

		$license = $this->createMock(LicenseService::class);
		$license->method('gateState')->willReturn($this->gratisGate(false));
		$license->method('status')->willReturn([
			'state' => null,
			'seats' => ['assigned' => 3],
		]);
		$license->method('gratisSeats')->willReturn(3);
		$license->expects($this->once())->method('trySelfAssignGratisSeat')
			->willReturn(false);

		$vaults = $this->createMock(VaultKeyService::class);
		$vaults->method('getVault')->willReturn(null);
		$dms = $this->createMock(DmsMapper::class);
		$dms->method('findByOwner')->willReturn(null);
		$appManager = $this->createMock(IAppManager::class);
		$appManager->method('getAppVersion')->willReturn('9.9.9');

		$controller = new CompanionController(
			'vaultcheck', $request, $userSession, $session,
			$license, $vaults, $dms, $appManager,
		);
		$response = $controller->bootstrap();
		$data = $response->getData();
		$licensing = $this->licensing($response);

		$this->assertTrue($licensing['gratis']);
		$this->assertFalse($licensing['enabledForUser']);
		$this->assertFalse($data['seatAssigned']);
		$this->assertSame('no_license', $data['licenseAccess']);
		$this->assertArrayNotHasKey('envelope', $licensing);
	}
}
