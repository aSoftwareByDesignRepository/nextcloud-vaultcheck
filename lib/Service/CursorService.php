<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Alexander Mäule <info@software-by-design.de>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\VaultCheck\Service;

use OCP\IConfig;

/**
 * Opaque HMAC-signed sync cursor (F6 / SEC-B05).
 *
 *   token   = b64url(payloadJson) "." b64url(HMAC-SHA256(cursorKey, payloadB64))
 *   payload = {"seq":<commit-order sync sequence>,"uid":"<uid>"}
 *   cursorKey = hash('sha256', 'vaultcheck-cursor-v1|' . systemSecret)
 *
 * The seq is allocated inside each writer's transaction from the
 * vc_sync_counter singleton (Atlas Lens 1): the delta stream orders by
 * commit sequence, so a same-second update to a low-id row can never be
 * skipped by a (ts,id) tie-break again. Pre-seq (ts,id) tokens fail the
 * payload shape check and decode to null → sync_reset full pull.
 *
 * The uid is inside the signed payload: a cursor minted for another user
 * (or a forged/tampered one) decodes to null and the caller answers with
 * sync_reset:true and a full restart stream.
 */
class CursorService
{
	public function __construct(
		private readonly IConfig $config,
	) {
	}

	public function encode(string $uid, int $seq): string
	{
		$payload = json_encode([
			'seq' => $seq,
			'uid' => $uid,
		], JSON_THROW_ON_ERROR);
		$payloadB64 = self::b64urlEncode($payload);
		return $payloadB64 . '.' . self::b64urlEncode($this->sign($payloadB64));
	}

	/**
	 * @return array{seq:int}|null null = forged/foreign/malformed
	 *         → caller must answer sync_reset.
	 */
	public function decode(string $token, string $uid): ?array
	{
		$parts = explode('.', $token);
		if (count($parts) !== 2 || $parts[0] === '' || $parts[1] === '') {
			return null;
		}
		[$payloadB64, $sigB64] = $parts;
		$sig = self::b64urlDecode($sigB64);
		if ($sig === null || !hash_equals($this->sign($payloadB64), $sig)) {
			return null;
		}
		$payloadJson = self::b64urlDecode($payloadB64);
		if ($payloadJson === null) {
			return null;
		}
		$payload = json_decode($payloadJson, true);
		if (!is_array($payload)
			|| !isset($payload['seq'], $payload['uid'])
			|| !is_int($payload['seq']) || $payload['seq'] < 0 || !is_string($payload['uid'])) {
			return null;
		}
		if (!hash_equals($payload['uid'], $uid)) {
			return null; // foreign cursor — membership/owner re-validated at decode
		}
		return ['seq' => $payload['seq']];
	}

	private function sign(string $payloadB64): string
	{
		return hash_hmac('sha256', $payloadB64, $this->cursorKey(), true);
	}

	private function cursorKey(): string
	{
		$secret = '';
		try {
			$secret = $this->config->getSystemValueString('secret', '');
		} catch (\Throwable) {
			$secret = '';
		}
		return hash('sha256', 'vaultcheck-cursor-v1|' . $secret);
	}

	public static function b64urlEncode(string $raw): string
	{
		return rtrim(strtr(base64_encode($raw), '+/', '-_'), '=');
	}

	public static function b64urlDecode(string $b64): ?string
	{
		$b64 = strtr($b64, '-_', '+/');
		$rem = strlen($b64) % 4;
		if ($rem !== 0) {
			$b64 .= str_repeat('=', 4 - $rem);
		}
		$raw = base64_decode($b64, true);
		return $raw === false ? null : $raw;
	}
}
