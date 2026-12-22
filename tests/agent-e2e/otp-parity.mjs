#!/usr/bin/env node
/*
 * SPDX-FileCopyrightText: 2026 Alexander Mäule <info@software-by-design.de>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * AIM-09 cross-client parity gate: the shared `otp` vectors are run
 * through the JS web core (vaultcrypto.js in a vm) AND the PHP agent
 * (bin/vaultcheck-agent otp-parse); both must match the vector and each
 * other byte-for-byte after canonical key sorting.
 *
 * Run: node tests/agent-e2e/otp-parity.mjs
 */
import vm from 'vm';
import fs from 'fs';
import path from 'path';
import cryptoNode from 'crypto';
import { execFileSync } from 'child_process';
import { fileURLToPath } from 'url';

const dir = path.dirname(fileURLToPath(import.meta.url));
const appDir = path.resolve(dir, '../..');
const sharedDir = path.resolve(appDir, '../_shared/vaultcheck-crypto');
const AGENT = path.join(appDir, 'bin/vaultcheck-agent');

// ── load the JS core in a vm ───────────────────────────────────────────
const sandbox = {
	require: (n) => { if (n === 'crypto') return cryptoNode; throw new Error('Cannot require ' + n); },
	Uint8Array, Uint32Array, Uint16Array, Int8Array, ArrayBuffer, DataView,
	TextEncoder, TextDecoder, Promise, Error, JSON, Math, Number, String, Array, Object, RegExp, Date,
};
sandbox.self = sandbox; sandbox.global = sandbox;
const ctx = vm.createContext(sandbox);
vm.runInContext(fs.readFileSync(path.join(sharedDir, 'vaultcrypto.js'), 'utf8'), ctx, { filename: 'vaultcrypto.js' });
const VC = sandbox.VaultCrypto;

const vectors = JSON.parse(fs.readFileSync(path.join(sharedDir, 'crypto-vectors.json'), 'utf8')).otp;

// ── canonical JSON ────────────────────────────────────────────────────
function canon(v) {
	const sort = (x) => {
		if (Array.isArray(x)) return x.map(sort);
		if (x && typeof x === 'object') {
			const o = {};
			for (const k of Object.keys(x).sort()) o[k] = sort(x[k]);
			return o;
		}
		return x;
	};
	return JSON.stringify(sort(v));
}

// ── build cases + expected ────────────────────────────────────────────
const cases = [];
const expected = [];
const labels = [];
for (const c of vectors.auth) { cases.push({ op: 'auth', payload: c.uri }); expected.push(c.expect); labels.push('auth ' + c.label); }
for (const c of vectors.migration) { cases.push({ op: 'migration', payload: c.payload }); expected.push(c.expect); labels.push('migration ' + c.label); }
for (const c of vectors.merge) { cases.push({ op: 'merge', payload: c.payloads }); expected.push(c.expect); labels.push('merge ' + c.label); }

// ── JS results ───────────────────────────────────────────────────────
const jsResults = cases.map((c) => {
	try {
		if (c.op === 'auth') return { ok: VC.parseOtpAuth(c.payload) };
		if (c.op === 'migration') return { ok: VC.parseOtpMigration(c.payload) };
		return { ok: VC.mergeOtpMigration(c.payload) };
	} catch (e) {
		const r = { error: e.code };
		if (e.detail !== undefined) r.detail = e.detail;
		return r;
	}
});

// ── PHP results ──────────────────────────────────────────────────────
const phpOut = execFileSync('php', [AGENT, 'otp-parse'], {
	input: JSON.stringify({ cases }),
	encoding: 'utf8',
	maxBuffer: 16 * 1024 * 1024,
	timeout: 120000,
});
const phpResults = JSON.parse(phpOut).results;

// ── compare ──────────────────────────────────────────────────────────
let fails = 0;
function check(cond, msg) { if (!cond) { fails++; console.error('FAIL ' + msg); } }
cases.forEach((c, i) => {
	const exp = expected[i];
	if (exp.error) {
		check(jsResults[i].error === exp.error, `${labels[i]}: JS error ${exp.error} (got ${jsResults[i].error})`);
		check(phpResults[i].error === exp.error, `${labels[i]}: PHP error ${exp.error} (got ${phpResults[i].error})`);
		if (exp.detail) {
			check(jsResults[i].detail === exp.detail, `${labels[i]}: JS detail ${exp.detail}`);
			check(phpResults[i].detail === exp.detail, `${labels[i]}: PHP detail ${exp.detail}`);
		}
	} else {
		check(canon(jsResults[i].ok) === canon(exp), `${labels[i]}: JS matches vector`);
		check(canon(phpResults[i].ok) === canon(exp), `${labels[i]}: PHP matches vector`);
	}
	check(canon(jsResults[i]) === canon(phpResults[i]), `${labels[i]}: JS/PHP byte-identical`);
});
console.log(fails === 0
	? `otp parity OK (${cases.length} cases × JS/PHP; ${vectors.hotp.length} hotp + ${vectors.steam.length} steam vectors in the shared JS harness)`
	: `otp parity FAILED (${fails} findings)`);
process.exit(fails === 0 ? 0 : 1);
