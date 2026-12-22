<?php

declare(strict_types=1);

namespace OCA\VaultCheck\Tests\Unit\Controller;

use OCA\VaultCheck\Controller\ClaimController;
use OCA\VaultCheck\Exception\VaultException;
use OCA\VaultCheck\Service\ClaimService;
use OCP\AppFramework\Http\JSONResponse;
use OCP\IRequest;
use OCP\ISession;
use OCP\IUser;
use OCP\IUserSession;
use PHPUnit\Framework\TestCase;

/**
 * MOMOS 2026-12-21: #[BruteForceProtection] only registers an attempt when
 * the returned response is marked throttled. A failed claim pass gate must
 * feed the throttler, or the declared control is inert.
 *
 * AIM-13 2026-12-22: the claim QR endpoint is owner-only, accepts only the
 * claim id (uniform 404 for token/URL input), never caches and encodes the
 * server-issued claim page URL.
 */
final class ClaimControllerTest extends TestCase
{

	/**
	 * @param array<string,mixed> $params
	 */
	private function controller(
		ClaimService $claims,
		array $params = [],
		string $requestUri = '',
		string $uid = 'alice',
	): ClaimController {
		$request = $this->createStub(IRequest::class);
		$request->method('getHeader')->willReturn('');
		$request->method('getParam')->willReturn(null);
		$request->method('getParams')->willReturn($params);
		$request->method('getRequestUri')->willReturn($requestUri);
		$request->method('getServerProtocol')->willReturn('https');
		$request->method('getServerHost')->willReturn('cloud.example.com');
		$user = $this->createStub(IUser::class);
		$user->method('getUID')->willReturn($uid);
		$userSession = $this->createStub(IUserSession::class);
		$userSession->method('getUser')->willReturn($user);
		return new ClaimController(
			'vaultcheck',
			$request,
			$userSession,
			$claims,
			$this->createStub(ISession::class),
		);
	}

	public function testPassGateFailureMarksResponseThrottled(): void
	{
		$claims = $this->createMock(ClaimService::class);
		$claims->method('claimInfo')->willThrowException(
			new VaultException('claim_pass_required', 'A passphrase is required', 401));
		$res = $this->controller($claims)->info('0123456789abcdef0123456789abcdef');
		$this->assertInstanceOf(JSONResponse::class, $res);
		$this->assertSame(401, $res->getStatus());
		$this->assertTrue($res->isThrottled(), '401 must arm Nextcloud bruteforce protection');
	}

	public function testOrdinaryFailureIsNotThrottled(): void
	{
		$claims = $this->createMock(ClaimService::class);
		$claims->method('claimInfo')->willThrowException(
			new VaultException('not_found', 'Claim not found', 404));
		$res = $this->controller($claims)->info('0123456789abcdef0123456789abcdef');
		$this->assertSame(404, $res->getStatus());
		$this->assertFalse($res->isThrottled(), 'uniform 404 must not feed the throttler');
	}

}
