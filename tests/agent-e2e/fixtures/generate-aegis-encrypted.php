#!/usr/bin/env php
<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2026 Alexander Mäule <info@software-by-design.de>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Generate a format-faithful Aegis encrypted export fixture for the CLI
 * decrypt e2e. Layout follows the Aegis vendor source (VaultFile,
 * PasswordSlot, CryptoUtils): scrypt(n=32768, r=8, p=1) over a 32-byte salt
 * derives the slot key; the master key is sealed in the slot with
 * AES-256-GCM; the database is AES-256-GCM under the master key.
 *
 * This is NOT a capture from the Aegis app: it proves our decrypt path
 * against the documented format, not vendor interop. The vendor interop
 * fixture is tests/agent-e2e/fixtures/aegis-encrypted-vendor.json (Aegis
 * upstream test data, password "test").
 *
 * Encoding follows Aegis docs/vault.md: slot key/nonce/tag and header
 * params are hex strings; db is base64.
 *
 * Usage: php tests/agent-e2e/fixtures/generate-aegis-encrypted.php
 */
$password = 'aegis-export-pass-42!';
$out = __DIR__ . '/aegis-encrypted.json';

$entries = [
	[
		'type' => 'totp', 'uuid' => 'aaaaaaaa-1111-4111-8111-111111111111',
		'name' => 'alice@example.com', 'issuer' => 'AegisTest', 'note' => '',
		'favorite' => false, 'icon' => null,
		'info' => ['secret' => 'JBSWY3DPEHPK3PXP', 'algo' => 'SHA1', 'digits' => 6, 'period' => 30],
	],
	[
		'type' => 'hotp', 'uuid' => 'bbbbbbbb-2222-4222-8222-222222222222',
		'name' => 'bob@example.com', 'issuer' => 'AegisHOTP', 'note' => '',
		'favorite' => false, 'icon' => null,
		'info' => ['secret' => 'GEZDGNBVGY3TQOJQ', 'algo' => 'SHA256', 'digits' => 8, 'counter' => 5],
	],
	[
		'type' => 'steam', 'uuid' => 'cccccccc-3333-4333-8333-333333333333',
		'name' => 'player', 'issuer' => 'SteamTest', 'note' => '',
		'favorite' => false, 'icon' => null,
		'info' => ['secret' => 'MFRGGZDFMZTWQ2LK', 'algo' => 'SHA1', 'digits' => 5, 'period' => 30],
	],
];

$b64 = static fn (string $bin): string => base64_encode($bin);

// Master key + encrypted database (AES-256-GCM, tag kept beside the ciphertext).
$masterKey = random_bytes(32);
$dbPlain = json_encode(['version' => 1, 'header' => ['slots' => null, 'params' => null], 'entries' => $entries], JSON_PRETTY_PRINT);
$dbNonce = random_bytes(12);
$dbTag = '';
$dbCt = openssl_encrypt($dbPlain, 'aes-256-gcm', $masterKey, OPENSSL_RAW_DATA, $dbNonce, $dbTag);

// Password slot: scrypt over a 32-byte salt seals the master key.
$salt = random_bytes(32);
$slotKey = sodium_crypto_pwhash_scryptsalsa208sha256(32, $password, $salt, 1048576, 33554432);
$slotNonce = random_bytes(12);
$slotTag = '';
$slotCt = openssl_encrypt($masterKey, 'aes-256-gcm', $slotKey, OPENSSL_RAW_DATA, $slotNonce, $slotTag);
sodium_memzero($slotKey);
sodium_memzero($masterKey);

$doc = [
	'version' => 1,
	'header' => [
		'slots' => [[
			'type' => 1,
			'uuid' => 'dddddddd-4444-4444-8444-444444444444',
			'key' => bin2hex((string)$slotCt),
			'key_params' => ['nonce' => bin2hex($slotNonce), 'tag' => bin2hex($slotTag)],
			'n' => 32768, 'r' => 8, 'p' => 1,
			'salt' => bin2hex($salt),
			'repaired' => false, 'is_backup' => false,
		]],
		'params' => ['nonce' => bin2hex($dbNonce), 'tag' => bin2hex($dbTag)],
	],
	'db' => $b64((string)$dbCt),
];

file_put_contents($out, json_encode($doc, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . "\n");
fwrite(STDERR, "wrote $out (password: $password)\n");
