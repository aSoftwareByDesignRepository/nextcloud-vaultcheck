<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Alexander Mäule <info@software-by-design.de>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\VaultCheck\Tests\Unit\Middleware;

use OCA\VaultCheck\Exception\CredentialExpiredException;
use OCA\VaultCheck\Exception\MobileGateException;
use OCA\VaultCheck\Exception\MobileUnauthenticatedException;
use OCA\VaultCheck\Exception\PaymentRequiredException;
use OCA\VaultCheck\Middleware\CompanionLicenseMiddleware;
use OCA\VaultCheck\Service\CompanionTokenService;
use OCA\VaultCheck\Service\LicenseService;
use OCP\AppFramework\Http;
use OCP\Authentication\Token\IProvider;
use OCP\Authentication\Token\IToken;
use OCP\IRequest;
use OCP\ISession;
use OCP\IUser;
use OCP\IUserSession;
use PHPUnit\Framework\TestCase;
use Psr\Log\LoggerInterface;

final class CompanionLicenseMiddlewareTest extends TestCase
{
	private IRequest $request;
	private ISession $session;
	private IUserSession $userSession;
	private IProvider $tokenProvider;
	private LicenseService $license;
	private CompanionTokenService $compTokens;

	protected function setUp(): void
	{
		$this->request = $this->createMock(IRequest::class);
		$this->session = $this->createMock(ISession::class);
		$this->userSession = $this->createMock(IUserSession::class);
		$this->tokenProvider = $this->createMock(IProvider::class);
		$this->license = $this->createMock(LicenseService::class);
		$this->compTokens = $this->createMock(CompanionTokenService::class);
	}

	private function mw(): CompanionLicenseMiddleware
	{
		return new CompanionLicenseMiddleware(
			$this->request,
			$this->session,
			$this->userSession,
			$this->tokenProvider,
			$this->license,
			$this->compTokens,
			$this->createMock(LoggerInterface::class),
		);
	}

	private function markedApiRequest(string $path = '/apps/vaultcheck/api/v1/vault', ?string $basic = 'u:secret'): void
	{
		$this->request->method('getPathInfo')->willReturn($path);
		$this->request->method('getHeader')->willReturnCallback(
			static fn (string $h): string => match (strtolower($h)) {
				'x-vaultcheck-companion' => '1',
				'authorization' => $basic === null ? '' : 'Basic ' . base64_encode($basic),
				default => '',
			}
		);
	}

	private function tokenFor(string $secret = 'secret', string $uid = 'alice'): IToken
	{
		$token = $this->createMock(IToken::class);
		$token->method('getUID')->willReturn($uid);
		if (method_exists($token, 'getType')) {
			$token->method('getType')->willReturn(IToken::PERMANENT_TOKEN);
		}
		$this->tokenProvider->method('getToken')->willReturnCallback(
			static fn (string $s): IToken => $s === $secret ? $token : throw new \OCP\Authentication\Exceptions\InvalidTokenException()
		);
		return $token;
	}

	public function testUnmarkedRequestPassesThrough(): void
	{
		// Pure browser cookie session on an api path: no marker, no Basic
		// credentials — the web UI stays free.
		$this->request->method('getPathInfo')->willReturn('/apps/vaultcheck/api/v1/vault');
		$this->request->method('getHeader')->willReturn('');
		$this->license->expects(self::never())->method('assertMobileAccess');
		$this->mw()->beforeController(new \stdClass(), 'x');
		self::assertTrue(true); // no exception
	}

	/** @param array{x-vaultcheck-companion:string,authorization:string} $headers */
	private function unmarkedApiRequest(array $headers): void
	{
		$this->request->method('getPathInfo')->willReturn('/apps/vaultcheck/api/v1/vault');
		$this->request->method('getHeader')->willReturnCallback(
			static fn (string $h): string => $headers[strtolower($h)] ?? ''
		);
	}

	public function testUnmarkedAppPasswordRequestStillHitsTtlGate(): void
	{
		// Atlas Lens 2: omitting the marker must not dodge the 90 d TTL.
		$this->unmarkedApiRequest([
			'x-vaultcheck-companion' => '',
			'authorization' => 'Basic ' . base64_encode('u:secret'),
		]);
		$this->tokenFor();
		$this->session->method('get')->willReturn('secret');
		$this->compTokens->method('isExpired')->willReturn(true);
		$this->license->expects(self::never())->method('assertMobileAccess');
		$this->expectException(CredentialExpiredException::class);
		$this->mw()->beforeController(new \stdClass(), 'x');
	}

	public function testUnmarkedAppPasswordRequestStillHitsSeatGate(): void
	{
		$this->unmarkedApiRequest([
			'x-vaultcheck-companion' => '',
			'authorization' => 'Basic ' . base64_encode('u:secret'),
		]);
		$this->tokenFor();
		$this->session->method('get')->willReturn('secret');
		$this->compTokens->method('isExpired')->willReturn(false);
		$this->license->method('assertMobileAccess')
			->willThrowException(new MobileGateException('seat_required'));
		try {
			$this->mw()->beforeController(new \stdClass(), 'x');
			self::fail('expected PaymentRequiredException');
		} catch (PaymentRequiredException $e) {
			self::assertSame('NO_MOBILE_SEAT', $e->getErrorCode());
		}
	}

	public function testUnmarkedAccountPasswordBasicPassesThrough(): void
	{
		// Executed-evidence refinement of Lens 2 MF-1: account-password
		// Basic (secret resolves to no NC token) must NOT fire the
		// unmarked gate — Nextcloud's own Basic auth already verified it,
		// and first-party API clients (claim E2E helpers) authenticate
		// that way. Gating it returned 401 NOT_AUTHENTICATED for
		// legitimate calls. The threat class is the app-password
		// credential, which always resolves to a token (covered above).
		// A forged unmarked secret likewise resolves to no token and
		// passes the middleware, where NC auth rejects it before any
		// controller runs; marked requests still fail closed (below).
		$this->unmarkedApiRequest([
			'x-vaultcheck-companion' => '',
			'authorization' => 'Basic ' . base64_encode('u:forged'),
		]);
		$this->tokenProvider->method('getToken')
			->willThrowException(new \OCP\Authentication\Exceptions\InvalidTokenException());
		$this->compTokens->expects(self::never())->method('isExpired');
		$this->license->expects(self::never())->method('assertMobileAccess');
		$this->mw()->beforeController(new \stdClass(), 'x');
		self::assertTrue(true); // no exception
	}

	public function testMarkedWithoutCredentialsFails401(): void
	{
		$this->markedApiRequest(basic: null);
		$this->expectException(MobileUnauthenticatedException::class);
		$this->mw()->beforeController(new \stdClass(), 'x');
	}

	public function testForgedBasicWithoutTokenFailsClosed(): void
	{
		$this->markedApiRequest();
		$this->tokenProvider->method('getToken')->willThrowException(new \OCP\Authentication\Exceptions\InvalidTokenException());
		$this->expectException(MobileUnauthenticatedException::class);
		$this->mw()->beforeController(new \stdClass(), 'x');
	}

	public function testExpiredCredentialFailsBeforeSeatGate(): void
	{
		$this->markedApiRequest();
		$this->tokenFor();
		$this->session->method('get')->willReturn('secret');
		$this->compTokens->method('isExpired')->willReturn(true);
		$this->license->expects(self::never())->method('assertMobileAccess');
		$this->expectException(CredentialExpiredException::class);
		$this->mw()->beforeController(new \stdClass(), 'x');
	}

	public function testSeatedValidRequestPasses(): void
	{
		$this->markedApiRequest();
		$this->tokenFor();
		$this->session->method('get')->willReturn('secret');
		$this->compTokens->method('isExpired')->willReturn(false);
		$this->license->expects(self::once())->method('assertMobileAccess')->with('alice');
		$this->mw()->beforeController(new \stdClass(), 'x');
		self::assertTrue(true);
	}

	public function testBootstrapSkipsSeatGateButNotTtl(): void
	{
		$this->markedApiRequest('/apps/vaultcheck/api/v1/companion/bootstrap');
		$this->tokenFor();
		$this->session->method('get')->willReturn('secret');
		$this->compTokens->method('isExpired')->willReturn(false);
		$this->license->expects(self::never())->method('assertMobileAccess');
		$this->mw()->beforeController(new \stdClass(), 'x');
		self::assertTrue(true);
	}

	public function testAgentBearerSurfaceUntouched(): void
	{
		$this->markedApiRequest('/apps/vaultcheck/api/v1/agent/items', basic: null);
		$this->mw()->beforeController(new \stdClass(), 'x');
		self::assertTrue(true); // no exception despite no Basic header
	}

	public function testSeatErrorsMapToStableCodes(): void
	{
		$this->markedApiRequest();
		$this->tokenFor();
		$this->session->method('get')->willReturn('secret');
		$this->compTokens->method('isExpired')->willReturn(false);
		$this->license->method('assertMobileAccess')->willThrowException(new MobileGateException('seat_limit_exceeded'));
		try {
			$this->mw()->beforeController(new \stdClass(), 'x');
			self::fail('expected PaymentRequiredException');
		} catch (PaymentRequiredException $e) {
			self::assertSame('SEAT_LIMIT_EXCEEDED', $e->getErrorCode());
		}
	}

	public function testCredentialExpiredResponseShape(): void
	{
		$resp = $this->mw()->afterException(new \stdClass(), 'x', new CredentialExpiredException());
		self::assertSame(Http::STATUS_UNAUTHORIZED, $resp->getStatus());
		self::assertSame('credential_expired', $resp->getData()['error']['code']);
	}

	public function testPaymentRequiredResponseShape(): void
	{
		$resp = $this->mw()->afterException(new \stdClass(), 'x', new PaymentRequiredException('NO_MOBILE_SEAT'));
		self::assertSame(Http::STATUS_PAYMENT_REQUIRED, $resp->getStatus());
		self::assertSame('NO_MOBILE_SEAT', $resp->getData()['error']['code']);
		self::assertSame('payment_required', $resp->getData()['error']['type']);
	}
}
