#!/usr/bin/env node
/**
 * Bare-secret TOTP default (20261224 defect): a manually entered Base32
 * secret carries no parameters — the issuer chose the algorithm, and
 * nearly every issuer (Google Authenticator included) provisions
 * SHA-1/6/30. Storing the sha256 product default made every hand-entered
 * code disagree with the issuing service. The save path must use the
 * interop default, every no-metadata display/export fallback must be
 * SHA-1, and the code-settings row must let users repair stored
 * metadata in place.
 *
 * Run: node tests/js/totp-manual-default.test.cjs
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

// 1. The interop default exists and is SHA-1/6/30.
assert(/var TOTP_MANUAL_DEFAULT = \{ algo: 'sha1', digits: 6, period: 30 \};/.test(SRC),
	'TOTP_MANUAL_DEFAULT = sha1/6/30');

// 2. Bare-secret save path uses it — no sha256 literal in the default branch.
assert(/else \{\s*\n\s*plain\.totp = Object\.assign\(\{\}, TOTP_MANUAL_DEFAULT, \{ secret: totpSecret \}\);/.test(SRC),
	'new bare secret is saved with TOTP_MANUAL_DEFAULT, not the sha256 provisioning default');
assert(!/var dflt = CR\.totpDefault/.test(SRC), 'totp save path no longer consults CR.totpDefault');

// 3. No-metadata fallbacks are SHA-1 everywhere (display, meta label,
//    HOTP field, otpauth URI export, duplicate-detection entries).
const sha256Fallbacks = (SRC.match(/\|\|\s*'sha256'|\?\?\s*'sha256'|algo:\s*'sha256'/g) || [])
	.filter((m) => m !== "algo: 'sha256',"); // select option list is legitimate
assert(sha256Fallbacks.length === 0, 'no sha256 fallbacks remain: ' + sha256Fallbacks.join(','));

// 4. The code-settings repair row exists and is wired.
assert(/id: 'vc-ed-totp-algo'/.test(SRC) && /id: 'vc-ed-totp-digits'/.test(SRC) && /id: 'vc-ed-totp-period'/.test(SRC),
	'algorithm/digits/period selects exist');
assert(/totpMetaEdited = true/.test(SRC), 'select changes mark metadata as explicitly edited');
assert(/refreshTotpParamRow\(\)/.test(SRC), 'params row visibility is refreshed');
// Override wins over parsed metadata AND carry-forward on save.
assert(/if \(totpMetaEdited\)[\s\S]{0,400}else if \(totpParsedMeta\)[\s\S]{0,400}else if \(sameTotpSecret\)/.test(SRC),
	'save precedence: explicit edit > parsed metadata > unchanged-secret carry-forward > interop default');
// Steam items keep their encoding through an explicit override.
assert(/prevTotp\.encoding === 'steam'\) plain\.totp\.encoding = 'steam'/.test(SRC),
	'steam encoding preserved across explicit override');

// 5. Entry guards: undecodable Base32 blocks the save; a short secret and
//    invalid alphabet get an early non-blocking hint.
assert(/!decodeBase32\(totpSecret\)/.test(SRC), 'undecodable Base32 blocks the save');
assert(/norm\.length < 16/.test(SRC), 'short-secret hint for paste-the-code mistakes');
assert(/\/\^\[A-Z2-7\]\+=\*\$\//.test(SRC), 'Base32 alphabet check runs at input time');

// 6. Every new msgid is in the template catalog + translated catalogs.
const MSGIDS = [
	'Code settings',
	'Algorithm',
	'Digits',
	'Period (seconds)',
	'SHA-1 (most apps)',
	'6 digits',
	'8 digits',
	'Only letters A–Z and digits 2–7 are allowed in a Base32 secret.',
	'This looks short for a setup key — paste the Base32 setup key the service shows, not the 6-digit code.',
	'This is not a valid Base32 secret — only letters A–Z and digits 2–7 are allowed.',
];
for (const m of MSGIDS) {
	assert(TPL.includes(m), `msgid in templates/main.php: "${m.slice(0, 60)}"`);
	assert(Object.prototype.hasOwnProperty.call(EN, m), `msgid in en.json: "${m.slice(0, 60)}"`);
	assert(Object.prototype.hasOwnProperty.call(DE, m) && DE[m] !== m, `msgid translated in de.json: "${m.slice(0, 60)}"`);
}

if (failures === 0) {
	console.log('totp-manual-default: all checks passed');
} else {
	process.stderr.write(failures + ' check(s) failed\n');
}
process.exit(failures ? 1 : 0);
