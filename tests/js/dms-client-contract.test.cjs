#!/usr/bin/env node
/**
 * VC-19 source-contract test for the DMS client module in
 * js/vaultcheck-main.js — the SEC-B11 poll wiring (interval + read-only
 * /dms GET + lock/wipe teardown), the op='alive' check-in leg, the
 * real VC.openDialog API (submitLabel/onSubmit — no actions/onAction),
 * and en+de msgid parity for every S()/Sf() literal in the DMS block.
 *
 * Run: node tests/js/dms-client-contract.test.cjs
 */
'use strict';

const fs = require('fs');
const path = require('path');

const ROOT = path.join(__dirname, '..', '..');
const SRC = fs.readFileSync(path.join(ROOT, 'js', 'vaultcheck-main.js'), 'utf8');
const TPL = fs.readFileSync(path.join(ROOT, 'templates', 'main.php'), 'utf8');
const EN = JSON.parse(fs.readFileSync(path.join(ROOT, 'l10n', 'en.json'), 'utf8')).translations;
const DE = JSON.parse(fs.readFileSync(path.join(ROOT, 'l10n', 'de.json'), 'utf8')).translations;

let failures = 0;

// Decode the small JS single-quoted literal subset used by translatable UI
// strings. Source files may write non-ASCII punctuation as \uXXXX escapes;
// the runtime string (and therefore the catalog key) is the decoded Unicode.
function decodeJsLiteral(raw) {
	return raw
		.replace(/\\u([0-9a-fA-F]{4})/g, (_, hex) => String.fromCharCode(parseInt(hex, 16)))
		.replace(/\\x([0-9a-fA-F]{2})/g, (_, hex) => String.fromCharCode(parseInt(hex, 16)))
		.replace(/\\'/g, "'")
		.replace(/\\n/g, '\n')
		.replace(/\\r/g, '\r')
		.replace(/\\t/g, '\t')
		.replace(/\\\\/g, '\\');
}

function assert(cond, msg) {
	if (!cond) {
		failures += 1;
		process.stderr.write('FAIL: ' + msg + '\n');
	}
}

// Isolate the DMS block (comment marker through the boot marker — the
// section sits at top level so completeUnlock can arm the poll).
const start = SRC.indexOf('VC-19 dead man');
const end = SRC.indexOf('---------- boot');
assert(start > 0, 'DMS block marker found in vaultcheck-main.js');
assert(end > start, 'DMS block ends before sidebar marker');
const dms = SRC.slice(start, end);

// ── SEC-B11 poll wiring ──────────────────────────────────────────────
assert(/DMS_POLL_MS\s*=\s*\d{4,}/.test(dms), 'poll interval constant defined');
assert(/setInterval\(dmsPoll,\s*DMS_POLL_MS\)/.test(dms), 'poll interval armed via setInterval');
assert(/api\('\/dms'\)/.test(dms), 'poll issues a read-only GET /dms');
assert(!/api\('\/dms',\s*\{\s*method:/.test(SRC.slice(SRC.indexOf('async function dmsPoll'), SRC.indexOf('async function dmsPoll') + 900)),
	'dmsPoll itself performs no mutating call');
assert(/dmsSchedulePoll\(\)/.test(SRC), 'poll scheduled on unlock');

// Timer teardown on both lock paths.
const lockBody = SRC.slice(SRC.indexOf('function lockVault'), SRC.indexOf('function lockVault') + 900);
assert(/clearInterval\(state\.dmsTimer\)/.test(lockBody), 'lockVault clears the DMS poll');
const wipeBody = SRC.slice(SRC.indexOf('function wipeOnUnload'), SRC.indexOf('function wipeOnUnload') + 700);
assert(/clearInterval\(state\.dmsTimer\)/.test(wipeBody), 'wipeOnUnload clears the DMS poll');

// ── alive check-in leg ───────────────────────────────────────────────
assert(dms.includes("api('/vault/alive-challenge')"), 'check-in fetches the op-alive challenge');
assert(dms.includes("payload.op !== 'alive'"), 'check-in asserts the op label inside the unsealed payload');
assert(/api\('\/vault\/alive',\s*\{\s*method:\s*'POST'/.test(dms), 'check-in POSTs the nonce to /vault/alive');
assert(!dms.includes("state.uid"), 'DMS block never reads the nonexistent state.uid');

// ── real dialog API, not the invented actions/onAction shape ─────────
assert(!dms.includes('onAction'), 'no invented onAction callback');
assert(!/\bactions\s*:\s*\[/.test(dms), 'no invented actions array passed to openDialog');
assert((dms.match(/submitLabel:/g) || []).length >= 2, 'mutating dialogs use submitLabel (real VC.openDialog API)');
assert((dms.match(/onSubmit:/g) || []).length >= 2, 'dialogs use onSubmit for submit work');

// ── seal + claim legs ────────────────────────────────────────────────
assert(dms.includes('buildHandoverPackage'), 'seal ceremony calls CR.buildHandoverPackage');
assert(dms.includes('openHandoverPackage'), 'claim flow calls CR.openHandoverPackage');
assert(dms.includes("'/dms/trustees'"), 'seal ceremony POSTs the trustee package');
assert(/'\/dms\/handovers\/' \+ encodeURIComponent\(handover\.handover_id\) \+ '\/claim'/.test(dms),
	'claim flow hits the handover claim endpoint');
assert(/'\/dms\/handovers\/' \+ encodeURIComponent\(handover\.handover_id\) \+ '\/items'/.test(dms),
	'claim flow fetches the handover-read grant');
assert(dms.includes('/dms/veto'), 'veto button posts to /dms/veto');

// ── msgid parity: every S()/Sf() literal in the DMS block ────────────
const msgs = new Set();
for (const m of dms.matchAll(/\bS\('((?:[^'\\]|\\.)*)'/g)) msgs.add(decodeJsLiteral(m[1]));
for (const m of dms.matchAll(/\bSf\('((?:[^'\\]|\\.)*)'/g)) msgs.add(decodeJsLiteral(m[1]));
assert(msgs.size >= 30, `expected 30+ DMS msgids, found ${msgs.size}`);
// $vcMsgids extraction (the JS catalog only ships registered msgids).
const msgidArr = TPL.slice(TPL.indexOf('$vcMsgids = ['), TPL.indexOf('];', TPL.indexOf('$vcMsgids = [')));
const registered = new Set();
for (const m of msgidArr.matchAll(/^\t\t'((?:[^'\\]|\\.)*)'/gm)) registered.add(decodeJsLiteral(m[1]));
// entries share lines — re-scan per-line strings after the leading quote too
for (const m of msgidArr.matchAll(/'((?:[^'\\]|\\.)*)'(?=\s*[,)\n])/g)) registered.add(decodeJsLiteral(m[1]));
for (const s of msgs) {
	assert(registered.has(s), `DMS msgid registered in $vcMsgids: "${s.slice(0, 70)}"`);
	assert(Object.prototype.hasOwnProperty.call(EN, s), `DMS msgid in en.json: "${s.slice(0, 70)}"`);
	assert(Object.prototype.hasOwnProperty.call(DE, s), `DMS msgid in de.json: "${s.slice(0, 70)}"`);
}

if (failures > 0) {
	process.stderr.write(`\n${failures} failure(s)\n`);
	process.exit(1);
}
process.stdout.write(`dms-client-contract: OK (${msgs.size} msgids checked)\n`);
