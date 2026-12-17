#!/usr/bin/env node
/**
 * Source-contract test for the .env paste box (20261217 defect):
 * "Paste .env text" is not a saved field — a whole file pasted there
 * and saved without clicking "Import variables" used to silently drop
 * every variable into an empty item. The Save path must apply pending
 * paste text the same way the Import button does, and unparseable text
 * must block the save with an inline error instead of disappearing.
 *
 * Run: node tests/js/env-import-save.test.cjs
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
function assert(cond, msg) {
	if (!cond) {
		failures += 1;
		process.stderr.write('FAIL: ' + msg + '\n');
	}
}

// One shared paste→rows apply: the Import button and the Save path must
// not each carry their own copy (drift = the original defect class).
const applyAt = SRC.indexOf('var applyEnvImport = function');
assert(applyAt >= 0, 'applyEnvImport helper exists');
assert((SRC.match(/applyEnvImport = function/g) || []).length === 1,
	'applyEnvImport is defined exactly once');
assert((SRC.match(/applyEnvImport\(importF/g) || []).length === 2,
	'applyEnvImport is called from both Import and Save');

// Successful import consumes the box so leftover text means "pending".
assert(SRC.includes("if (res.added + res.updated) importF.input.value = '';"),
	'Import button clears the paste box after a successful apply');

// Save applies pending paste instead of dropping it.
const submitEnv = SRC.slice(SRC.indexOf("} else if (type === 'env') {\n\t\t\t\t\t/*"));
assert(submitEnv.includes('importF.input.value.trim()'), 'Save checks for pending paste text');
assert(submitEnv.includes('applyEnvImport(importF.input.value)'), 'Save applies pending paste text');
assert(submitEnv.includes('markFieldError(importF.input'), 'unparseable paste marks the field, not silent loss');
assert(submitEnv.includes("fail('invalid_payload')"), 'unparseable paste blocks the save');
assert(submitEnv.indexOf('applyEnvImport(importF.input.value)') < submitEnv.indexOf('plain.variables'),
	'pending paste is applied before variables are collected');

// Inline-error msgid is registered everywhere the contract requires.
const MSGID = 'No key=value lines found in the pasted text. Fix it or clear the field.';
assert(TPL.includes("'" + MSGID + "'"), 'template island registers the field-error msgid');
assert(EN[MSGID] === MSGID, 'en catalog carries the field-error msgid');
assert(typeof DE[MSGID] === 'string' && DE[MSGID] !== '' && DE[MSGID] !== MSGID,
	'de catalog translates the field-error msgid');

if (failures) {
	process.stderr.write(failures + ' env-import-save contract failure(s)\n');
	process.exit(1);
}
console.log('env-import-save contract OK (pending paste applied on save, unparseable paste blocked, l10n en+de)');
