/**
 * VC-20.1 seat-gate e2e: drives the full unseated→grace→gated→seated
 * matrix against a live dev instance using a real cookie-session user
 * (the client class the gate governs — companion auth is seat-gated
 * upstream at CompanionLicenseMiddleware).
 *
 * The dev stack runs memcache.local=APCu, so `occ config:app:*` writes
 * are invisible to Apache until `docker compose restart nextcloud` —
 * each gate-state flip below restarts and polls /status.php.
 *
 * Usage: node tests/seat-gate-e2e/seat-gate-e2e.mjs
 * Env: NC_URL        (default http://localhost:8081)
 *      NC_DOCKER_DIR (default <app>/../.. — the compose project dir)
 *      NC_ADMIN      (default admin)     — user that can assign seats
 *      NC_ADMIN_PASS (required for the seated legs; skipped if unset)
 */
import vm from 'vm';
import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';
import { execFileSync } from 'child_process';

const dir = path.dirname(fileURLToPath(import.meta.url));
const appDir = path.resolve(dir, '../..');
const sharedDir = path.resolve(appDir, '../_shared/vaultcheck-crypto');
const NC_URL = (process.env.NC_URL || 'http://localhost:8081').replace(/\/$/, '');
const COMPOSE_DIR = process.env.NC_DOCKER_DIR || path.resolve(appDir, '../..');
const ADMIN = process.env.NC_ADMIN || 'admin';
const ADMIN_PASS = process.env.NC_ADMIN_PASS || '';

let pass = 0, failCt = 0;
const ok = (cond, name, detail = '') => {
	if (cond) { pass++; console.log('  PASS', name); }
	else { failCt++; console.log('  FAIL', name, detail); }
};

/* ── crypto sandbox (same harness as tests/agent-e2e) ────────────── */
const sumo = fs.readFileSync(path.join(appDir, 'js/vendor/libsodium-sumo.js'), 'utf8');
const wrap = fs.readFileSync(path.join(appDir, 'js/vendor/libsodium-wrappers.js'), 'utf8');
const vault = fs.readFileSync(path.join(sharedDir, 'vaultcrypto.js'), 'utf8');
import cryptoNode from 'crypto';
const sandbox = {
	require: (n) => { if (n === 'crypto') return cryptoNode; throw new Error('Cannot require ' + n); },
	console, Uint8Array, Uint32Array, Uint16Array, Int8Array, ArrayBuffer, DataView,
	TextEncoder, TextDecoder, Promise, Error, setTimeout, clearTimeout,
};
sandbox.self = sandbox; sandbox.global = sandbox;
const ctx = vm.createContext(sandbox);
vm.runInContext(sumo, ctx); vm.runInContext(wrap, ctx); vm.runInContext(vault, ctx);
const CR = ctx.VaultCrypto || sandbox.VaultCrypto;
await CR.sodiumReady();

/* ── occ + container helpers ─────────────────────────────────────── */
function occ(args, env = {}) {
	const envFlags = Object.entries(env).flatMap(([k, v]) => ['-e', `${k}=${v}`]);
	return execFileSync('docker', ['compose', 'exec', '-T', ...envFlags, '-u', 'www-data', 'nextcloud', 'php', 'occ', ...args],
		{ cwd: COMPOSE_DIR, stdio: 'pipe', timeout: 60_000, encoding: 'utf8' });
}
async function restartAndWait() {
	execFileSync('docker', ['compose', 'restart', 'nextcloud'], { cwd: COMPOSE_DIR, stdio: 'pipe', timeout: 120_000 });
	for (let i = 0; i < 60; i++) {
		try {
			const r = await fetch(NC_URL + '/status.php');
			if (r.ok) return;
		} catch (e) { /* still down */ }
		await new Promise((r) => setTimeout(r, 2000));
	}
	throw new Error('nextcloud did not come back after restart');
}

/* ── cookie-session client ───────────────────────────────────────── */
function makeSession() {
	const jar = new Map();
	let requesttoken = '';
	const cookieHeader = () => [...jar.entries()].map(([k, v]) => `${k}=${v}`).join('; ');
	function absorb(res) {
		for (const c of (res.headers.getSetCookie ? res.headers.getSetCookie() : [])) {
			const i = c.indexOf('=');
			if (i > 0) jar.set(c.slice(0, i).trim(), c.slice(i + 1).trim());
		}
	}
	async function nc(p, init = {}) {
		const res = await fetch(NC_URL + p, {
			...init, redirect: 'manual',
			headers: { 'OCS-APIRequest': 'true', Cookie: cookieHeader(), ...(init.headers || {}) },
		});
		absorb(res); return res;
	}
	async function api(p, init = {}) {
		return nc(p, { ...init, headers: { 'Content-Type': 'application/json', requesttoken, ...(init.headers || {}) } });
	}
	async function login(user, password) {
		const lp = await nc('/login');
		const tm = (await lp.text()).match(/data-requesttoken="([^"]+)"/);
		requesttoken = decodeURIComponent(tm[1]);
		const lr = await nc('/login', {
			method: 'POST',
			headers: { 'Content-Type': 'application/x-www-form-urlencoded', Origin: NC_URL, requesttoken },
			body: new URLSearchParams({ user, password, requesttoken }),
		});
		if (lr.status !== 303) throw new Error('login failed ' + lr.status);
		const appPage = await nc('/index.php/apps/vaultcheck');
		const rt2 = (await appPage.text()).match(/data-requesttoken="([^"]+)"/);
		if (rt2) requesttoken = decodeURIComponent(rt2[1]);
	}
	return { nc, api, login };
}

/* ── matrix ──────────────────────────────────────────────────────── */
const uid = 'vcgate' + cryptoNode.randomBytes(4).toString('hex');
const userPass = 'VcGate-' + cryptoNode.randomBytes(8).toString('hex');
const state = { collId: null, ckB64: null, collItemId: null };

try {
	/* setup: user + vault + collection */
	occ(['user:add', '--password-from-env', uid], { OC_PASS: userPass });
	const probe = makeSession();
	await probe.login(uid, userPass);

	const pending = await CR.initVault('seat-gate passphrase 42');
	let r = await probe.api('/index.php/apps/vaultcheck/api/v1/vault', { method: 'POST', body: JSON.stringify({
		kdf: { algo: 'argon2id', m: CR.KDF_SPEC.m, t: CR.KDF_SPEC.t, p: CR.KDF_SPEC.p, outLen: 32 },
		salt: pending.saltB64, salt2: pending.salt2B64, pubkey: pending.pubkeyB64,
		wrapped_vmk_pass: pending.wrappedVmkPass, wrapped_vmk_recovery: pending.wrappedVmkRecovery,
		wrapped_sk: pending.wrappedSk,
	}) });
	if (!r.ok) throw new Error('vault init ' + r.status + ' ' + await r.text());

	const ck = await CR.randomKey();
	state.ckB64 = Buffer.from(ck).toString('base64');
	const nameCt = await CR.sealAead(CR.utf8('seat gate e2e'), ck, CR.utf8('vaultcheck:collection-name:v1'));
	const wrappedCk = await CR.sealToPubkey(ck, pending.pubkeyB64);
	r = await probe.api('/index.php/apps/vaultcheck/api/v1/collections', { method: 'POST', body: JSON.stringify({ name_ct: nameCt, wrapped_ck: wrappedCk }) });
	const cb = await r.json();
	state.collId = cb.collection?.collection_id ?? cb.collection?.id ?? cb.collection_id;
	ok(!!state.collId, 'setup: vault + collection created', JSON.stringify(cb).slice(0, 160));

	async function addCollectionItem() {
		const itemId = cryptoNode.randomUUID();
		const key = Uint8Array.from(Buffer.from(state.ckB64, 'base64'));
		const enc = await CR.encryptItem(JSON.stringify({ type: 'login', title: 'shared', username: 'u', password: 'p' }), key, itemId, 1);
		const res = await probe.api('/index.php/apps/vaultcheck/api/v1/items', { method: 'POST', body: JSON.stringify({ item_id: itemId, ciphertext: enc.ciphertext, wrapped_cek: enc.wrappedCek, collection_id: state.collId }) });
		return { res, itemId, enc };
	}

	/* ensure no grace, restart so Apache sees it */
	try { occ(['config:app:delete', 'vaultcheck', 'coll_gate_grace_until']); } catch (e) { /* absent is fine */ }
	await restartAndWait();

	/* ── phase: unseated ── */
	console.log('— phase: unseated —');
	{
		const { res } = await addCollectionItem();
		const b = res.status === 403 ? await res.json() : {};
		ok(res.status === 403 && (b.error === 'seat_required' || b.error?.code === 'seat_required'), 'unseated collection write → 403 seat_required', 'status ' + res.status);
		r = await probe.api('/index.php/apps/vaultcheck/api/v1/items');
		let body = await r.json();
		ok(body.seat?.requires_seat === true && body.seat?.has_seat === false, 'items seat block: requires_seat, no seat', JSON.stringify(body.seat));
		r = await probe.api('/index.php/apps/vaultcheck/api/v1/license/status');
		body = await r.json();
		ok(body.seat?.requires_seat === true && typeof body.portal_url === 'string', 'license/status exposes seat + portal_url', body.portal_url);
	}

	/* ── phase: grace ── */
	console.log('— phase: grace —');
	occ(['config:app:set', 'vaultcheck', 'coll_gate_grace_until', '--value=' + String(Math.floor(Date.now() / 1000) + 90 * 86400)]);
	await restartAndWait();
	{
		const { res, itemId } = await addCollectionItem();
		ok(res.status === 201, 'grace: collection write → 201', 'status ' + res.status);
		state.collItemId = itemId;
		r = await probe.api('/index.php/apps/vaultcheck/api/v1/items');
		let body = await r.json();
		ok(body.sync_reset === true, 'grace: 0→1 entitlement flip → sync_reset', 'sync_reset=' + body.sync_reset);
		ok(body.items?.length === 1 && body.seat?.withheld === 0, 'grace: collection row delivered', 'items=' + body.items?.length);
		ok(typeof body.seat?.grace_until === 'number' && body.seat.grace_until > 0, 'grace: grace_until surfaced');
	}

	/* ── phase: gated (grace expired/absent) ── */
	console.log('— phase: gated —');
	occ(['config:app:set', 'vaultcheck', 'coll_gate_grace_until', '--value=0']);
	await restartAndWait();
	{
		r = await probe.api('/index.php/apps/vaultcheck/api/v1/items');
		let body = await r.json();
		ok(body.items?.length === 0 && body.seat?.withheld === 1, 'gated: row withheld', JSON.stringify(body.seat));
		ok(body.sync_reset === false, 'gated: 1→0 direction does NOT reset');
		r = await probe.api(`/index.php/apps/vaultcheck/api/v1/items/${state.collItemId}/revisions`);
		ok(r.status === 404, 'gated: revisions → uniform 404', 'status ' + r.status);
		const key = Uint8Array.from(Buffer.from(state.ckB64, 'base64'));
		const enc = await CR.encryptItem('{}', key, state.collItemId, 2);
		r = await probe.api(`/index.php/apps/vaultcheck/api/v1/items/${state.collItemId}`, { method: 'PUT', body: JSON.stringify({ base_version: 1, ciphertext: enc.ciphertext }) });
		ok(r.status === 404, 'gated: update → uniform 404', 'status ' + r.status);
		r = await probe.api('/index.php/apps/vaultcheck/api/v1/export');
		body = await r.json();
		ok((body.items?.length ?? -1) === 0 && body.seat?.withheld === 1, 'gated: export withholds authored rows');
	}

	/* ── phase: seated (admin assigns a seat via the license API) ── */
	console.log('— phase: seated —');
	if (!ADMIN_PASS) {
		console.log('  SKIP seated legs — set NC_ADMIN_PASS to exercise them');
	} else {
		const admin = makeSession();
		await admin.login(ADMIN, ADMIN_PASS);
		r = await admin.api('/index.php/apps/vaultcheck/api/v1/license/seats', { method: 'POST', body: JSON.stringify({ userId: uid }) });
		ok(r.status === 201, 'admin: seat assign → 201', 'status ' + r.status);
		r = await probe.api('/index.php/apps/vaultcheck/api/v1/items');
		let body = await r.json();
		ok(body.seat?.has_seat === true, 'seated: has_seat=true', JSON.stringify(body.seat));
		ok(body.sync_reset === true, 'seated: flip → sync_reset');
		ok(body.items?.length === 1, 'seated: withheld row delivered');
		r = await probe.api('/index.php/apps/vaultcheck/api/v1/items');
		body = await r.json();
		ok(body.sync_reset === false, 'seated steady state → no reset');
		const { res } = await addCollectionItem();
		ok(res.status === 201, 'seated: collection write → 201', 'status ' + res.status);
	}
} catch (e) {
	failCt++;
	console.log('  FATAL', e.message || e);
} finally {
	try { occ(['user:delete', uid]); } catch (e) { /* user may not exist */ }
	try { occ(['config:app:delete', 'vaultcheck', 'coll_gate_grace_until']); } catch (e) { /* absent is fine */ }
	console.log('cleanup: probe user deleted, grace config removed');
}

console.log(failCt === 0 ? `seat-gate-e2e OK (${pass} checks)` : `seat-gate-e2e: ${failCt} FAILURES (${pass} passed)`);
process.exit(failCt === 0 ? 0 : 1);
