#!/usr/bin/env node
/**
 * Source-contract test for the editor secret field (20261215 defect):
 * Generate must reveal what it filled — no blind masked box may be the
 * only outcomes of generatePassword/generatePin. Also pins the new
 * generated-hint msgid into the template island + en/de catalogs.
 *
 * Run: node tests/js/editor-secret.test.cjs
 */
'use strict';

const fs = require('fs');
const path = require('path');

const ROOT = path.join(__dirname, '..', '..');
const SRC = fs.readFileSync(path.join(ROOT, 'js', 'vaultcheck-main.js'), 'utf8');
const TPL = fs.readFileSync(path.join(ROOT, 'templates/main.php'), 'utf8');
const EN = JSON.parse(fs.readFileSync(path.join(ROOT, 'l10n', 'en.json'), 'utf8')).translations;
const DE = JSON.parse(fs.readFileSync(path.join(ROOT, 'l10n', 'de.json'), 'utf8')).translations;

let failures = 0;
function assert(cond, msg) {
	if (!cond) {
		failures += 1;
		process.stderr.write('FAIL: ' + msg + '\n');
	}
}

const helperAt = SRC.indexOf('function secretInputField');
assert(helperAt >= 0, 'secretInputField helper exists');
const helper = SRC.slice(helperAt, SRC.indexOf('function eyeToggleFor', helperAt));

// Generate reveals + announces + selects inside the helper.
assert(helper.includes('setRevealed(true)'), 'generate handler reveals the filled secret');
assert(helper.includes('hint.hidden = false'), 'generate handler shows the status hint');
assert(helper.includes('input.select()'), 'generate handler selects the value for one-key copy');
assert(helper.includes("S('New secret generated and shown so you can check it. Tap Save item to keep it.')"),
	'generate handler announces via the hint msgid');
assert(helper.includes('copyText(input.value'), 'Copy button copies the live field value');
assert(helper.includes("Sf('Reveal %s'"), 'Reveal toggle carries the detail-pane accessible name');
assert(helper.includes('copyBtn.disabled = !has'), 'Copy/Reveal disable on an empty secret');

// The blind-box call sites are gone; generation goes through the helper.
assert(!SRC.includes("textField('vc-ed-password'"), 'login password is not a blind textField');
assert(!SRC.includes("textField('vc-ed-cvv'"), 'card CVV is not a blind textField');
assert((SRC.match(/secretInputField\('vc-ed-password'/g) || []).length === 1,
	'login password uses secretInputField exactly once');
assert((SRC.match(/secretInputField\('vc-ed-cvv'/g) || []).length === 1,
	'card CVV uses secretInputField exactly once');
assert((SRC.match(/CR\.generatePassword\(20\)/g) || []).length === 1, 'password generation stays CSPRNG 20-char');
assert((SRC.match(/CR\.generatePin\(3\)/g) || []).length === 1, 'PIN generation stays CSPRNG 3-digit');

// Env values get an eye toggle (no blind env secrets either).
assert(SRC.includes("eyeToggleFor(valInput, S('Value'))"), 'env value rows carry a Reveal/Hide eye toggle');

// Title validation returns focus to the offending field.
assert(SRC.includes('titleF.input.focus()'), 'empty-title submit refocuses the Title field');

// Template island + catalogs carry the hint msgid; de is translated.
const MSGID = 'New secret generated and shown so you can check it. Tap Save item to keep it.';
assert(TPL.includes("'" + MSGID + "'"), 'template island registers the hint msgid');
assert(EN[MSGID] === MSGID, 'en catalog carries the hint msgid');
assert(typeof DE[MSGID] === 'string' && DE[MSGID] !== '' && DE[MSGID] !== MSGID, 'de catalog translates the hint msgid');

if (failures) {
	process.stderr.write(failures + ' editor-secret contract failure(s)\n');
	process.exit(1);
}
console.log('editor-secret contract OK (generate reveals, copy/reveal wired, l10n en+de)');
