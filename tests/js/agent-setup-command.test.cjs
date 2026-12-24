#!/usr/bin/env node
/**
 * Grant-dialog bootstrap command (20261224 defect): the "Grant agent
 * access" dialog must hand the user a ready-to-paste one-liner with the
 * instance URL already filled in — no '<your Nextcloud address>'
 * placeholder, on every install shape (pretty URLs, /index.php,
 * subdirectory webroot).
 *
 * Run: node tests/js/agent-setup-command.test.cjs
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

// Extract the real function and evaluate it — never reimplement it here.
const fnMatch = SRC.match(/function agentSetupCommand\(\) \{[\s\S]*?\n\t\}/);
assert(fnMatch !== null, 'agentSetupCommand() exists in vaultcheck-main.js');
const buildCmd = fnMatch
	? new Function('window', 'OC', 'VC',
		fnMatch[0] + '\nreturn agentSetupCommand();')
	: () => '';

function cmdFor(origin, rootPath, appBase) {
	const OC = { getRootPath: () => rootPath, generateUrl: (u) => rootPath + u };
	const window = { location: { origin }, OC };
	const VC = { appBase: () => appBase };
	return buildCmd(window, OC, VC);
}

// Pretty URLs at the webroot.
let cmd = cmdFor('https://cloud.example.com', '', '/apps/vaultcheck');
assert(cmd === 'curl -fsSLO https://cloud.example.com/apps/vaultcheck/agent/vaultcheck-agent'
	+ ' && php vaultcheck-agent pair --server https://cloud.example.com --app-path /apps/vaultcheck',
	'pretty-URL command embeds the real origin: ' + cmd);

// Subdirectory install.
cmd = cmdFor('https://host.tld', '/nc', '/nc/apps/vaultcheck');
assert(cmd === 'curl -fsSLO https://host.tld/nc/apps/vaultcheck/agent/vaultcheck-agent'
	+ ' && php vaultcheck-agent pair --server https://host.tld/nc --app-path /apps/vaultcheck',
	'subdirectory command keeps webroot in --server and strips it from --app-path: ' + cmd);

// Non-pretty URLs (modRewrite off — OC.generateUrl prefixes /index.php).
cmd = cmdFor('https://shared.hosting.tld', '', '/index.php/apps/vaultcheck');
assert(cmd === 'curl -fsSLO https://shared.hosting.tld/index.php/apps/vaultcheck/agent/vaultcheck-agent'
	+ ' && php vaultcheck-agent pair --server https://shared.hosting.tld --app-path /index.php/apps/vaultcheck',
	'non-pretty-URL command routes download and API through /index.php: ' + cmd);

// The command reaches the public download route the controller exposes.
const ROUTES = fs.readFileSync(path.join(ROOT, 'appinfo', 'routes.php'), 'utf8');
assert(/'agent#binary',\s*'url'\s*=>\s*'\/agent\/vaultcheck-agent'/.test(ROUTES),
	'routes.php exposes GET /agent/vaultcheck-agent');
const CTRL = fs.readFileSync(path.join(ROOT, 'lib', 'Controller', 'AgentController.php'), 'utf8');
assert(/public function binary\(\):\s*DataDownloadResponse/.test(CTRL),
	'AgentController::binary() serves the bundled CLI');

// No placeholder or dead reference survives in the dialog copy.
assert(!/vaultcheck-agent pair --server </.test(SRC),
	'no <your Nextcloud address> placeholder left in vaultcheck-main.js');
assert(!/vaultcheck-agent pair --server </.test(TPL),
	'no <your Nextcloud address> placeholder left in templates/main.php');
assert(/agentCmdInput\.value = agentSetupCmd/.test(SRC),
	'dialog input is populated with the computed command');
assert(/agentCmdCopy[\s\S]{0,400}copyText\(agentSetupCmd/.test(SRC),
	'copy button copies the computed command');

// Every new msgid is registered in the template catalog and translated.
const MSGIDS = [
	'Give a helper program (your AI assistant or a script) temporary access to this item only — never your whole vault. It can only use the fields you allow and can never change items; access ends automatically — or earlier if you revoke it.',
	'Run this on the agent device (needs curl and PHP)',
	'Agent setup command',
	'Copy command',
	'Command copied.',
	'One-time pairing code from the agent device. It carries no secrets — VaultCheck uses it only to seal this access for that exact agent. Check the fingerprint matches the one the agent printed.',
];
for (const m of MSGIDS) {
	assert(TPL.includes(m), `msgid in templates/main.php catalog: "${m.slice(0, 60)}"`);
	assert(Object.prototype.hasOwnProperty.call(EN, m), `msgid in en.json: "${m.slice(0, 60)}"`);
	assert(Object.prototype.hasOwnProperty.call(DE, m), `msgid in de.json: "${m.slice(0, 60)}"`);
}

// The dialog input itself needs an accessible name for axe.
assert(/aria-label':\s*S\('Agent setup command'\)/.test(SRC),
	'command input carries aria-label');

if (failures === 0) {
	console.log('agent-setup-command: all checks passed');
} else {
	process.stderr.write(failures + ' check(s) failed\n');
}
process.exit(failures ? 1 : 0);
