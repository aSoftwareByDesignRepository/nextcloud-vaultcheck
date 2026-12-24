#!/usr/bin/env node
/*
 * SPDX-FileCopyrightText: 2026 Alexander Mäule <info@software-by-design.de>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * AIM-02 import leg: provision a throwaway NC user, init a real vault, import
 * an authenticator payload file through bin/vaultcheck-agent, decrypt the
 * created items back and prove:
 *  - AC-13 metadata + codes match the shared vectors at fixed t
 *  - AC-14 answering "no" writes nothing
 *  - AC-15 the server response contains no secret/payload substring
 *  - AC-16 HOTP-only file with --no-hotp imports nothing
 *  - AC-18 Steam metadata is stored as digits 5 + encoding steam
 *  - AC-44/AC-46 Aegis/2FAS/andOTP/FreeOTP/Bitwarden Authenticator JSON map
 *  - AC-17/AC-53 dedupe: re-import creates 0 items and reports duplicates,
 *    --no-dedupe re-imports, same name + different secret only warns
 *  - AC-69 prototype-pollution JSON is ignored cleanly
 *  - AC-70 a JSON export over 5 MiB is rejected as otp_payload_too_large
 *
 * Run from the app dir: node tests/agent-e2e/otp-import-e2e.mjs
 */
import vm from 'vm';
import fs from 'fs';
import os from 'os';
import path from 'path';
import cryptoNode from 'crypto';
import { execFileSync } from 'child_process';
import { fileURLToPath } from 'url';

const dir = path.dirname(fileURLToPath(import.meta.url));
const appDir = path.resolve(dir, '../..');
const composeDir = path.resolve(appDir, '../..');
const sharedDir = path.resolve(appDir, '../_shared/vaultcheck-crypto');
const AGENT = path.join(appDir, 'bin/vaultcheck-agent');
const NC_URL = (process.env.NC_URL || 'http://localhost:8081').replace(/\/$/, '');
const PASS = 'correct horse battery staple';

let pass = 0, failCt = 0;
const ok = (cond, name) => { if (cond) { pass++; console.log('  PASS', name); } else { failCt++; console.log('  FAIL', name); } };

// ── crypto core in a vm ───────────────────────────────────────────────
const sandbox = {
	require: (n) => { if (n === 'crypto') return cryptoNode; throw new Error('Cannot require ' + n); },
	Uint8Array, Uint32Array, Uint16Array, Int8Array, ArrayBuffer, DataView,
	TextEncoder, TextDecoder, Promise, Error, JSON, Math,
};
sandbox.self = sandbox; sandbox.global = sandbox;
const ctx = vm.createContext(sandbox);
for (const f of ['libsodium-sumo.js', 'libsodium-wrappers.js', 'vaultcrypto.js']) {
	vm.runInContext(fs.readFileSync(path.join(appDir, 'js/vendor', f), 'utf8'), ctx, { filename: f });
}
const CR = sandbox.VaultCrypto;
await CR.sodiumReady();
const vectors = JSON.parse(fs.readFileSync(path.join(sharedDir, 'crypto-vectors.json'), 'utf8'));

// ── throwaway user ────────────────────────────────────────────────────
function occ(args, env = {}) {
	const envFlags = Object.entries(env).flatMap(([k, v]) => ['-e', `${k}=${v}`]);
	return execFileSync('docker', ['compose', 'exec', '-T', ...envFlags, '-u', 'www-data', 'nextcloud', 'php', 'occ', ...args],
		{ cwd: composeDir, encoding: 'utf8', timeout: 60_000 });
}
const uid = 'vcotp' + cryptoNode.randomBytes(5).toString('hex');
const password = 'VcOtp-' + cryptoNode.randomBytes(8).toString('hex');
occ(['user:add', '--password-from-env', uid], { OC_PASS: password });
const AUTH = 'Basic ' + Buffer.from(uid + ':' + password).toString('base64');

async function api(method, p, body) {
	// The dev instance sits behind keep-alive: after a long CLI step a reused
	// socket can be closed by the server before the request is written
	// (undici "other side closed"). Idempotent reads are retried once.
	for (let attempt = 0; ; attempt += 1) {
		try {
			const r = await fetch(NC_URL + p, {
				method,
				headers: { Accept: 'application/json', 'Content-Type': 'application/json', 'OCS-APIRequest': 'true', Authorization: AUTH },
				body: body ? JSON.stringify(body) : undefined,
			});
			return [r.status, await r.json().catch(() => null)];
		} catch (e) {
			if (attempt >= 2 || method !== 'GET') throw e;
			await new Promise((resolve) => setTimeout(resolve, 500));
		}
	}
}

try {
	// ── vault ─────────────────────────────────────────────────────────
	const keys = await CR.initVault(PASS);
	let [st] = await api('POST', '/apps/vaultcheck/api/v1/vault', {
		salt: keys.saltB64, salt2: keys.salt2B64, pubkey: keys.pubkeyB64,
		wrapped_vmk_pass: keys.wrappedVmkPass, wrapped_vmk_recovery: keys.wrappedVmkRecovery,
		wrapped_sk: keys.wrappedSk, kdf: CR.KDF_SPEC,
	});
	ok(st === 200 || st === 201, 'vault init (HTTP ' + st + ')');

	const ga = vectors.otp.migration.find((c) => c.label === 'ga-two-totp').payload;
	const rfcSecretB32 = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ'; // "12345678901234567890"
	const steamSecretB32 = vectors.otp.steam[0].secret_b32;
	const fixture = [
		'# authenticator export fixture',
		'',
		`otpauth://totp/RFC%20test:user?secret=${rfcSecretB32}&algorithm=SHA1&digits=8&period=30`,
		ga,
		`otpauth://totp/Steam:player?secret=${steamSecretB32}&encoder=steam`,
		`otpauth://hotp/Corp:bob?secret=${rfcSecretB32}&counter=3`,
	].join('\n');
	const fixtureFile = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'vcotp-')), 'auth.txt');
	fs.writeFileSync(fixtureFile, fixture);

	const runImport = (file, extraArgs = [], input = `${PASS}\ny\n`) => {
		try {
			return execFileSync('php', [AGENT, 'import', '--file', file, '--server', NC_URL, '--user', uid, '--app-password', password, ...extraArgs],
				{ input, encoding: 'utf8', timeout: 180_000 });
		} catch (e) {
			return String(e.stdout || '') + String(e.stderr || '');
		}
	};
	/** Same import under a pseudo-terminal: the export password comes from /dev/tty only (NN-11). */
	const runImportTty = (file, input, extraArgs = []) => {
		const cmd = ['php', AGENT, 'import', '--file', file, '--server', NC_URL, '--user', uid, '--app-password', password, ...extraArgs]
			.map((a) => `'${String(a).replace(/'/g, `'\\''`)}'`).join(' ');
		try {
			return execFileSync('script', ['-qec', cmd, '/dev/null'], { input, encoding: 'utf8', timeout: 180_000 });
		} catch (e) {
			return String(e.stdout || '') + String(e.stderr || '');
		}
	};

	const itemCount = async () => {
		const [s, idx] = await api('GET', '/apps/vaultcheck/api/v1/items');
		if (s !== 200) throw new Error('items index HTTP ' + s);
		return (idx.items || []).length;
	};
	/** Decrypt personal-vault rows only (collection rows need the CK). */
	const decryptPersonal = async () => {
		const [, idx] = await api('GET', '/apps/vaultcheck/api/v1/items');
		const plains = [];
		for (const row of idx.items || []) {
			if (row.collection_id !== null && row.collection_id !== undefined) continue;
			const pt = await CR.decryptItem(row.ciphertext, row.wrapped_cek, keys.vmk, row.item_id, row.version);
			if (pt) plains.push(JSON.parse(pt));
		}
		return plains;
	};

	const out = runImport(fixtureFile);
	console.log(out.split('\n').map((l) => '    ' + l).join('\n'));
	ok(/import: 5 found/.test(out), 'AC-13 five items found');
	ok(/OTP: 3 TOTP, 1 HOTP, 1 Steam/.test(out), 'summary counts per kind');
	ok(!out.includes(rfcSecretB32) && !out.includes(steamSecretB32), 'no secret in CLI output (NN-02)');

	// ── decrypt what landed ──────────────────────────────────────────
	let [ist, idx] = await api('GET', '/apps/vaultcheck/api/v1/items');
	ok(ist === 200, 'items index (HTTP ' + ist + ')');
	const wire = JSON.stringify(idx);
	ok(!wire.includes(rfcSecretB32) && !wire.includes(steamSecretB32) && !wire.includes('otpauth'), 'AC-15 wire holds ciphertext only');
	const plains = [];
	for (const row of idx.items || []) {
		const pt = await CR.decryptItem(row.ciphertext, row.wrapped_cek, keys.vmk, row.item_id, row.version);
		ok(pt !== null, 'item decrypts: ' + row.item_id);
		if (pt) plains.push(JSON.parse(pt));
	}
	ok(plains.length === 5, 'five items in the vault');

	const byTitle = (t) => plains.find((p) => p.title.startsWith(t));
	const rfc = byTitle('RFC test');
	ok(rfc && rfc.username === '' && rfc.password === '', 'empty credentials (Q2)');
	ok(rfc && rfc.totp.algo === 'sha1' && rfc.totp.digits === 8 && rfc.totp.period === 30, 'SHA1/8/60 preserved');
	if (rfc) {
		const vec = vectors.totp.find((v) => v.label === 'rfc6238-sha1');
		const code = (await CR.totp(CR.base32Decode(rfc.totp.secret), { ...rfc.totp, t: vec.t })).code;
		ok(code === vec.code, 'AC-13 TOTP code equals RFC vector at fixed t (' + code + ')');
	}
	const steam = byTitle('Steam');
	ok(steam && steam.totp.digits === 5 && steam.totp.encoding === 'steam', 'AC-18 Steam stored 5/steam');
	if (steam) {
		const vec = vectors.otp.steam[0];
		const code = (await CR.totp(CR.base32Decode(steam.totp.secret), { encoding: 'steam', t: vec.t })).code;
		ok(code === vec.code, 'AC-18 Steam code equals fixture at fixed t (' + code + ')');
	}
	const hotpItem = byTitle('Corp');
	ok(hotpItem && hotpItem.hotp && hotpItem.hotp.counter === 3, 'HOTP counter preserved');
	if (hotpItem) {
		const vec = vectors.otp.hotp.find((v) => v.counter === 3);
		const code = (await CR.hotp(CR.base32Decode(hotpItem.hotp.secret), { ...hotpItem.hotp })).code;
		ok(code === vec.code, 'HOTP code equals RFC 4226 vector (' + code + ')');
	}

	// ── AC-14 cancel writes nothing (--no-dedupe keeps confirm-first) ─
	const cancelOut = runImport(fixtureFile, ['--no-dedupe'], 'n\n');
	ok(/cancelled/.test(cancelOut), 'cancel reported');
	const [, idx2] = await api('GET', '/apps/vaultcheck/api/v1/items');
	ok((idx2.items || []).length === 5, 'AC-14 zero writes after "no"');

	// ── AC-16 HOTP-only with --no-hotp ───────────────────────────────
	const hotpFile = path.join(path.dirname(fixtureFile), 'hotp-only.txt');
	fs.writeFileSync(hotpFile, `otpauth://hotp/Only:one?secret=${rfcSecretB32}&counter=1\n`);
	const noHotpOut = runImport(hotpFile, ['--no-hotp'], 'y\n' + PASS + '\n');
	ok(/import: 0 found/.test(noHotpOut), 'AC-16 HOTP disabled → 0 found');
	ok(/nothing to import/.test(noHotpOut), 'AC-16 no bulk write');
	const [, idx3] = await api('GET', '/apps/vaultcheck/api/v1/items');
	ok((idx3.items || []).length === 5, 'AC-16 vault unchanged');

	// ── AC-74 collection target authorization ────────────────────────
	const ck = await CR.randomBytes(32);
	const nameCt = await CR.sealAead(CR.utf8('Import target'), ck, CR.utf8('vaultcheck:collection-name:v1'));
	const wrappedCk = await CR.sealToPubkey(ck, keys.pubkeyB64);
	const [cst, cresp] = await api('POST', '/apps/vaultcheck/api/v1/collections', {
		name_ct: nameCt, wrapped_ck: wrappedCk, idempotency_key: cryptoNode.randomUUID(),
	});
	ok(cst === 200 || cst === 201, 'collection created (HTTP ' + cst + ')');
	const collId = cresp && cresp.collection ? cresp.collection.collection_id : null;
	const singleFile = path.join(path.dirname(fixtureFile), 'single.txt');
	fs.writeFileSync(singleFile, `otpauth://totp/Target:one?secret=${rfcSecretB32}&algorithm=SHA1&digits=6&period=30\n`);
	const collOut = runImport(singleFile, ['--collection', String(collId)]);
	ok(/import: 1 found/.test(collOut) && /import done: 1 imported/.test(collOut), 'AC-74 import into collection');
	const [, idx4] = await api('GET', '/apps/vaultcheck/api/v1/items');
	const collRows = (idx4.items || []).filter((r) => Number(r.collection_id) === Number(collId));
	ok(collRows.length === 1, 'AC-74 item landed in the target collection');
	const before = (idx4.items || []).length;
	const deniedOut = runImport(singleFile, ['--collection', '999999']);
	ok(/not found or not accessible/.test(deniedOut), 'AC-74 inaccessible id refused without revealing existence');
	const [, idx5] = await api('GET', '/apps/vaultcheck/api/v1/items');
	ok((idx5.items || []).length === before, 'AC-74 zero items created for an inaccessible collection');

	// ── AC-44/AC-46 third-party authenticator JSON formats ──────────
	const fixturesDir = path.join(dir, 'fixtures');
	const importFixture = (name, extraArgs = [], input = `${PASS}\ny\n`) =>
		runImport(path.join(fixturesDir, name), extraArgs, input);

	const count0 = await itemCount();
	const aegisOut = importFixture('aegis-export.json');
	console.log(aegisOut.split('\n').map((l) => '    ' + l).join('\n'));
	ok(/import: 3 found/.test(aegisOut) && /aegis-json/.test(aegisOut), 'AC-44 Aegis JSON detected, 3 entries');
	ok(/OTP: 1 TOTP, 1 HOTP, 1 Steam/.test(aegisOut), 'AC-44 Aegis kinds preserved');
	ok((await itemCount()) === count0 + 3, 'AC-44 Aegis created 3 items');

	let plains2 = await decryptPersonal();
	const aegisTotp = plains2.find((p) => p.title === 'AegisTest (alice@example.com)');
	ok(aegisTotp && aegisTotp.totp.algo === 'sha1' && aegisTotp.totp.digits === 6 && aegisTotp.totp.period === 30,
		'AC-44 Aegis TOTP params kept');
	if (aegisTotp) {
		const vec = vectors.totp.find((v) => v.label === 'sha1-legacy-6digit');
		const code = (await CR.totp(CR.base32Decode(aegisTotp.totp.secret), { ...aegisTotp.totp, t: vec.t })).code;
		ok(code === vec.code, 'AC-44 Aegis TOTP code equals vector (' + code + ')');
	}
	const aegisHotp = plains2.find((p) => p.title === 'AegisHOTP (bob@example.com)');
	ok(aegisHotp && aegisHotp.hotp && aegisHotp.hotp.counter === 5, 'AC-44 Aegis HOTP counter kept');
	if (aegisHotp) {
		const vec = vectors.otp.hotp.find((v) => v.counter === 5);
		const code = (await CR.hotp(CR.base32Decode(aegisHotp.hotp.secret), { ...aegisHotp.hotp })).code;
		ok(code === vec.code, 'AC-44 Aegis HOTP code equals RFC 4226 vector (' + code + ')');
	}
	const aegisSteam = plains2.find((p) => p.title === 'SteamTest (player)');
	ok(aegisSteam && aegisSteam.totp.digits === 5 && aegisSteam.totp.encoding === 'steam' && aegisSteam.totp.algo === 'sha1',
		'AC-10 Aegis STEAM is 5/steam/SHA1');
	if (aegisSteam) {
		const vec = vectors.otp.steam.find((v) => v.label === 'steam-other-secret');
		const code = (await CR.totp(CR.base32Decode(aegisSteam.totp.secret), { encoding: 'steam', t: vec.t })).code;
		ok(code === vec.code, 'AC-10 Aegis STEAM code equals fixture (' + code + ')');
	}

	// ── AC-17/AC-53 dedupe against the vault ────────────────────────
	const countDedupe = await itemCount();
	const dupOut = importFixture('aegis-export.json', [], `${PASS}\n`);
	console.log(dupOut.split('\n').map((l) => '    ' + l).join('\n'));
	ok(/dedupe: 3 already in the vault/.test(dupOut), 'AC-17 re-import reports 3 duplicates');
	ok(/nothing to import/.test(dupOut), 'AC-17 re-import creates nothing');
	ok((await itemCount()) === countDedupe, 'AC-17 vault unchanged after re-import');

	const noDedupeOut = importFixture('aegis-export.json', ['--no-dedupe'], `y\n${PASS}\n`);
	ok(/import done: 3 imported/.test(noDedupeOut), '--no-dedupe re-imports the same file');
	ok((await itemCount()) === countDedupe + 3, '--no-dedupe created 3 more items');

	// same issuer/account but a different secret → warning only, still imported
	const sameNameFile = path.join(path.dirname(fixtureFile), 'same-name.txt');
	fs.writeFileSync(sameNameFile, 'otpauth://totp/AegisTest:alice@example.com?secret=ONSWG4TFOQ&algorithm=SHA1&digits=6&period=30\n');
	const countWarn = await itemCount();
	const warnOut = runImport(sameNameFile);
	console.log(warnOut.split('\n').map((l) => '    ' + l).join('\n'));
	ok(/warning: AegisTest \(alice@example\.com\)/.test(warnOut) && /different secret/.test(warnOut),
		'AC-53 same name + different secret warns');
	ok(/import done: 1 imported/.test(warnOut), 'AC-53 warned entry is not skipped');
	ok((await itemCount()) === countWarn + 1, 'AC-53 warned entry created');

	// dedupe-path cancel: answer no after the passphrase → zero writes
	const cancelDedupeFile = path.join(path.dirname(fixtureFile), 'cancel-dedupe.txt');
	fs.writeFileSync(cancelDedupeFile, 'otpauth://totp/CancelMe:one?secret=ORSXG5A&algorithm=SHA1&digits=6&period=30\n');
	const countCancel = await itemCount();
	const cancelDedupeOut = runImport(cancelDedupeFile, [], `${PASS}\nn\n`);
	ok(/cancelled/.test(cancelDedupeOut), 'AC-14 cancel after dedupe reported');
	ok((await itemCount()) === countCancel, 'AC-14 zero writes after dedupe confirm "no"');

	// ── AC-46 2FAS / andOTP / FreeOTP / Bitwarden Authenticator ──────
	const twofasOut = importFixture('twofas-export.json');
	ok(/import: 2 found/.test(twofasOut) && /2fas-json/.test(twofasOut), 'AC-46 2FAS detected, 2 entries');
	const andotpOut = importFixture('andotp-export.json');
	ok(/import: 2 found, 1 skipped/.test(andotpOut) && /andotp-json/.test(andotpOut),
		'AC-46 andOTP array detected, bad secret skipped');
	ok(/skipped 3 — secret_invalid/.test(andotpOut), 'AC-46 andOTP skip reason per entry');
	const freeotpOut = importFixture('freeotp-export.json');
	ok(/import: 2 found/.test(freeotpOut) && /freeotp-json/.test(freeotpOut), 'AC-46 FreeOTP detected');
	const bwAuthOut = importFixture('bitwarden-authenticator-export.json');
	ok(/import: 2 found/.test(bwAuthOut) && /bitwarden-authenticator-json/.test(bwAuthOut), 'AC-46 Bitwarden Authenticator detected');

	plains2 = await decryptPersonal();
	const twofas = plains2.find((p) => p.title === '2FAS Issuer (carol@example.com)');
	ok(twofas && twofas.totp.algo === 'sha256' && twofas.totp.digits === 8 && twofas.totp.period === 60,
		'AC-46 2FAS TOTP params mapped');
	const twofasHotp = plains2.find((p) => p.title === '2FAS Counter (dave@example.com)');
	ok(twofasHotp && twofasHotp.hotp && twofasHotp.hotp.counter === 7, 'AC-46 2FAS HOTP counter mapped');
	const andotp = plains2.find((p) => p.title === 'andOTP (erin@example.com)');
	ok(andotp && andotp.totp.algo === 'sha1' && andotp.totp.digits === 6, 'AC-46 andOTP TOTP mapped');
	const freeotp = plains2.find((p) => p.title === 'FreeOTP (grace@example.com)');
	ok(freeotp && freeotp.totp.secret === 'MZXW6YTBOI', 'AC-46 FreeOTP secret normalized (padding stripped)');
	const bwAuth = plains2.find((p) => p.title === 'BwAuth (ivan@example.com)');
	ok(bwAuth && bwAuth.totp.algo === 'sha1' && bwAuth.totp.digits === 6, 'AC-46 Bitwarden Authenticator URI mapped');

	// ── AC-69 prototype pollution ───────────────────────────────────
	const protoFile = path.join(path.dirname(fixtureFile), 'proto.json');
	fs.writeFileSync(protoFile, '{"__proto__":{"tokens":[{"issuer":"Evil","label":"evil","secret":"JBSWY3DPEHPK3PXP","type":"TOTP"}]},'
		+ '"constructor":{"prototype":{"polluted":true}},'
		+ '"tokens":[{"issuer":"ProtoClean","label":"ok","secret":"GEZDGNBVGY3TQOJQ","algorithm":"SHA1","digits":6,"period":30,"type":"TOTP"}]}');
	const countProto = await itemCount();
	const protoOut = runImport(protoFile);
	console.log(protoOut.split('\n').map((l) => '    ' + l).join('\n'));
	ok(/import: 1 found/.test(protoOut) && /freeotp-json/.test(protoOut), 'AC-69 proto keys ignored, one clean token');
	ok((await itemCount()) === countProto + 1, 'AC-69 only the clean entry created');
	plains2 = await decryptPersonal();
	const protoItem = plains2.find((p) => p.title === 'ProtoClean (ok)');
	ok(protoItem && protoItem.type === 'login' && !Object.prototype.hasOwnProperty.call(protoItem, 'polluted'),
		'AC-69 no polluted fields');
	ok(!plains2.some((p) => p.title === 'Evil (evil)'), 'AC-69 __proto__ token never imported');

	// ── AC-70 oversized JSON export ─────────────────────────────────
	const bigFile = path.join(path.dirname(fixtureFile), 'oversize.json');
	fs.writeFileSync(bigFile, JSON.stringify({ version: 1, header: { slots: null, params: null }, entries: [
		{ type: 'totp', name: 'x', issuer: 'y', info: { secret: 'JBSWY3DPEHPK3PXP', algo: 'SHA1', digits: 6, period: 30, note: 'A'.repeat(5 * 1024 * 1024) } },
	] }));
	const countBig = await itemCount();
	const bigOut = runImport(bigFile, [], '');
	ok(/otp_payload_too_large/.test(bigOut), 'AC-70 >5 MiB JSON rejected as otp_payload_too_large');
	ok((await itemCount()) === countBig, 'AC-70 nothing imported from an oversized export');

	// ── AC-45 encrypted Aegis (password from the terminal only) ────
	const countEnc = await itemCount();
	const encFile = path.join(fixturesDir, 'aegis-encrypted.json');
	// --no-dedupe: the plain Aegis fixture above already put the same
	// secrets in the vault, so dedupe would (correctly) skip all three.
	// Input order with --no-dedupe: export password (terminal), write
	// confirm, then the vault passphrase.
	const encOut = runImportTty(encFile, `aegis-export-pass-42!\ny\n${PASS}\n`, ['--no-dedupe']);
	console.log(encOut.split('\n').map((l) => '    ' + l).join('\n'));
	ok(/import: 3 found/.test(encOut) && /aegis-json/.test(encOut), 'AC-45 encrypted Aegis decrypted and detected');
	ok((await itemCount()) === countEnc + 3, 'AC-45 encrypted Aegis created 3 items');
	const wrongOut = runImportTty(encFile, `wrong-password\n`);
	ok(/Wrong password for this Aegis export/.test(wrongOut), 'AC-45 wrong password is a clear error');
	ok((await itemCount()) === countEnc + 3, 'AC-45 wrong password imports nothing');

	// ── AC-45 vendor interop: Aegis upstream encrypted test vault ──
	// Provenance: beemdevelopment/Aegis (AGPL-3.0)
	// app/src/test/resources/com/beemdevelopment/aegis/importers/aegis_encrypted.json
	// The password "test" is documented by Aegis docs/decrypt.py and
	// DatabaseImporterTest.java. Unlike the generated fixture, this one is the
	// vendor's own file: it proves the real slot/params encoding (hex).
	const countVendor = await itemCount();
	const vendorFile = path.join(fixturesDir, 'aegis-encrypted-vendor.json');
	const vendorOut = runImportTty(vendorFile, `test\ny\n${PASS}\n`, ['--no-dedupe']);
	console.log(vendorOut.split('\n').map((l) => '    ' + l).join('\n'));
	ok(/import: 5 found, 2 skipped/.test(vendorOut) && /aegis-json/.test(vendorOut), 'AC-45 vendor Aegis export decrypted and detected');
	ok(/skipped 2 .*digits_unsupported/.test(vendorOut) && /skipped 5 .*digits_unsupported/.test(vendorOut), 'AC-45 vendor unsupported rows reported, not dropped');
	ok((await itemCount()) === countVendor + 5, 'AC-45 vendor Aegis export created 5 items');
	const vendorWrong = runImportTty(vendorFile, `wrong-password\n`);
	ok(/Wrong password for this Aegis export/.test(vendorWrong), 'AC-45 vendor wrong password is a clear error');
	ok((await itemCount()) === countVendor + 5, 'AC-45 vendor wrong password imports nothing');
} finally {
	try { occ(['user:delete', uid]); } catch { /* best effort */ }
}

console.log(`\n${pass} passed, ${failCt} failed`);
process.exit(failCt === 0 ? 0 : 1);
