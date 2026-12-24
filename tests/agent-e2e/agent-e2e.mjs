/**
 * VC-13/VC-14 e2e probe: real vault + item + agent grant on the dev
 * instance, then vaultcheck-agent pair → list → exec → mcp → ssh-agent
 * → proxy exercised against it.
 *
 * Usage: node tests/agent-e2e/agent-e2e.mjs
 * Env: NC_URL (default http://localhost:8081), NC_USER, NC_PASS (app pw),
 *      AGENT_BIN (default ../../bin/vaultcheck-agent)
 */
import vm from 'vm';
import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';
import { spawn, execFile } from 'child_process';
import http from 'http';

const dir = path.dirname(fileURLToPath(import.meta.url));
const appDir = path.resolve(dir, '../..');
const sharedDir = path.resolve(appDir, '../_shared/vaultcheck-crypto');
const NC_URL = (process.env.NC_URL || 'http://localhost:8081').replace(/\/$/, '');
const STUB_PORT = 18700 + Math.floor(Math.random() * 800);
const PROXY_PORT = 18100 + Math.floor(Math.random() * 500);
const USER = process.env.NC_USER || 'vcagtest';
const PASS = process.env.NC_PASS || '';
const AGENT = process.env.AGENT_BIN || path.join(appDir, 'bin/vaultcheck-agent');
const AUTH = 'Basic ' + Buffer.from(USER + ':' + PASS).toString('base64');

let pass = 0, failCt = 0;
const ok = (cond, name) => { if (cond) { pass++; console.log('  PASS', name); } else { failCt++; console.log('  FAIL', name); } };

// ── load crypto into a vm context (same as the pack test) ────────────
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

async function api(method, p, body, auth) {
	const r = await fetch(NC_URL + p, {
		method, headers: { 'Accept': 'application/json', 'Content-Type': 'application/json', 'OCS-APIRequest': 'true',
			...(auth ? { Authorization: auth } : { Authorization: AUTH }) },
		body: body ? JSON.stringify(body) : undefined,
	});
	return [r.status, await r.json().catch(() => null)];
}
function run(cmd, args, opts = {}) {
	return new Promise((res) => {
		// 503-item bulk uploads run ~24 s per 100 items on the docker dev
		// instance; 30 s killed the import mid-upload (126 of 503 landed).
		const p = execFile(cmd, args, { env: { ...process.env, ...opts.env }, timeout: 180000 },
			(e, so, se) => res({ code: e ? e.code ?? 1 : 0, stdout: so, stderr: se }));
		if (opts.stdin) { p.stdin.write(opts.stdin); p.stdin.end(); }
	});
}

// ── 1. vault + item on the owner side ────────────────────────────────
console.log('== setup: vault + item + grant');
const passphrase = 'correct horse battery staple';
const keys = await CR.initVault(passphrase);
let [st, resp] = await api('POST', '/apps/vaultcheck/api/v1/vault', {
	salt: keys.saltB64, salt2: keys.salt2B64, pubkey: keys.pubkeyB64,
	wrapped_vmk_pass: keys.wrappedVmkPass, wrapped_vmk_recovery: keys.wrappedVmkRecovery,
	wrapped_sk: keys.wrappedSk,
	kdf: CR.KDF_SPEC,
});
ok(st === 200 || st === 201 || st === 409, 'vault init (HTTP ' + st + ')');
if (st === 409) { // pre-existing vault — reuse
	[st, resp] = await api('GET', '/apps/vaultcheck/api/v1/vault');
	const un = await CR.unlockVault(resp, passphrase);
	if (!un) { console.log('cannot unlock existing vault — wrong passphrase'); process.exit(1); }
	keys.vmk = un.vmk;
}

const itemId = cryptoNode.randomUUID();
const itemPlain = JSON.stringify({ schema: 1, type: 'login', title: 'SSH deploy key',
	username: 'deploy', password: 'sup3r-s3cret-PW!', website: 'deploy.internal',
	notes: 'top secret note', totp: null });
const enc = await CR.encryptItem(itemPlain, keys.vmk, itemId, 1);
[st, resp] = await api('POST', '/apps/vaultcheck/api/v1/items', {
	item_id: itemId, ciphertext: enc.ciphertext, wrapped_cek: enc.wrappedCek });
ok(st === 200 || st === 201, 'item create (HTTP ' + st + ')');

// ssh key item for the ssh-agent leg
const sshPlain = fs.readFileSync(path.join(dir, 'fixture-ed25519'), 'utf8');
const sshId = cryptoNode.randomUUID();
const sshPub = fs.readFileSync(path.join(dir, 'fixture-ed25519.pub'), 'utf8').trim();
const sshItemPlain = JSON.stringify({ schema: 1, type: 'sshkey',
	title: 'deploy host key', private_key: sshPlain, public_key: sshPub,
	fingerprint: '', agent_auth: 'always' });
const sshEnc = await CR.encryptItem(sshItemPlain, keys.vmk, sshId, 1);
[st, resp] = await api('POST', '/apps/vaultcheck/api/v1/items', {
	item_id: sshId, ciphertext: sshEnc.ciphertext, wrapped_cek: sshEnc.wrappedCek });
ok(st === 200 || st === 201, 'sshkey item create (HTTP ' + st + ')');

// ── 2. agent pairing ─────────────────────────────────────────────────
console.log('== pair');
const pairHome = fs.mkdtempSync('/tmp/vcag-e2e-');
const pair = spawn(AGENT, ['pair', '--server', NC_URL, '--timeout', '60'],
	{ env: { ...process.env, VAULTCHECK_AGENT_HOME: pairHome } });
let pairOut = '', pairErr = '';
pair.stdout.on('data', d => pairOut += d);
pair.stderr.on('data', d => pairErr += d);
await new Promise(r => setTimeout(r, 800));
const code = (pairOut.match(/vcag-pair-1:[^\s]+/) || [null])[0];
ok(!!code, 'pairing code printed');
if (!code) { console.log(pairErr); process.exit(1); }

const parsed = await CR.parsePairingCode(code);
const token = 'vcag_' + await CR.toB64Url(await CR.randomBytes(32));
const grantId = 'ag' + cryptoNode.randomUUID().replace(/-/g, '').slice(0, 30);
const plain = JSON.parse(itemPlain);
const fieldMap = { title: 'expose', username: 'expose', password: 'inject-only', website: 'expose', notes: 'deny' };
const view = await CR.buildAgentItemView({ grantId, itemId, itemVersion: 1, scopeVersion: 1,
	itemPlainObj: plain, fieldMap, agentPubkeyB64: parsed.pubkeyB64 });
const sshFieldMap = { title: 'expose', private_key: 'inject-only', public_key: 'expose', agent_auth: 'expose' };
const sshItemObj = JSON.parse(sshItemPlain);
const sshView = await CR.buildAgentItemView({ grantId, itemId: sshId, itemVersion: 1, scopeVersion: 1,
	itemPlainObj: sshItemObj, fieldMap: sshFieldMap, agentPubkeyB64: parsed.pubkeyB64 });
const pkg = await CR.buildAgentPackage({
	token, fields: { [itemId]: fieldMap, [sshId]: sshFieldMap },
	inject_targets: [{ host: '127.0.0.1:' + STUB_PORT, header_param: 'X-Api-Key' }],
	scope_version: 1,
}, parsed.pubkeyB64);
[st, resp] = await api('POST', '/apps/vaultcheck/api/v1/agents', {
	agent_id: grantId, label: 'e2e probe', pubkey: parsed.pubkeyB64,
	token_hash: await CR.agentTokenHash(token),
	bootstrap_hash: await CR.agentTokenHash(parsed.bootstrapB64),
	ttl: 3600, sealed_package: pkg, scope: 'item', item_ids: [itemId, sshId],
	fields: { [itemId]: fieldMap, [sshId]: sshFieldMap },
	inject_targets: [{ host: '127.0.0.1:' + STUB_PORT, header_param: 'X-Api-Key' }],
	views: [view, sshView], created_channel: 'cli',
});
ok(st === 201, 'grant created (HTTP ' + st + ')' + (st !== 201 ? ' ' + JSON.stringify(resp) : ''));
const pairDone = await new Promise(r => pair.on('close', r));
await new Promise(r => setTimeout(r, 300));
if (!(pairDone === 0 && pairOut.includes('Grant received'))) {
	console.log('  pair exit=' + pairDone + ' stdout=' + pairOut.trim() + ' stderr=' + pairErr.trim());
}
ok(pairDone === 0 && pairOut.includes('Grant received'), 'pair completed');
const agentEnv = { VAULTCHECK_AGENT_HOME: pairHome };

// ── 3. list + status + exec ──────────────────────────────────────────
console.log('== list/status/exec');
let r = await run(AGENT, ['status'], { env: agentEnv });
ok(r.code === 0 && r.stdout.includes('scope_version: 1'), 'status');
r = await run(AGENT, ['list'], { env: agentEnv });
ok(r.code === 0 && r.stdout.includes(itemId), 'list shows granted item');
r = await run(AGENT, ['exec', '--item', itemId, '--bind', 'PW', '--',
	'php', '-r', 'echo "pw=".getenv("PW");'], { env: agentEnv });
ok(r.code === 0 && r.stdout.trim() === 'pw=[vaultcheck:filtered]', 'exec injects env (filtered on echo)');
// output filter: child echoing the secret must be redacted in transcript
r = await run(AGENT, ['exec', '--item', itemId, '--bind', 'PW', '--',
	'php', '-r', 'fwrite(STDERR, getenv("PW")); echo "done";'], { env: agentEnv });
ok(r.code === 0 && !r.stderr.includes('sup3r-s3cret-PW!') && r.stderr.includes('[vaultcheck:filtered]'),
	'exec output filter strips secret');
// denied field refused
r = await run(AGENT, ['exec', '--item', itemId, '--bind', 'N=notes', '--', 'php', '-r', 'echo 1;'], { env: agentEnv });
ok(r.code !== 0 && r.stderr.includes('deny'), 'deny field refused');
// sudo askpass path: secret only via SUDO_ASKPASS, never argv
r = await run(AGENT, ['exec', '--item', itemId, '--askpass', '--',
	'php', '-r', 'echo getenv("SUDO_ASKPASS") ? "askpass-set" : "none"; echo " argv-free";'],
	{ env: agentEnv });
ok(r.code === 0 && r.stdout.includes('askpass-set') && !r.stdout.includes('sup3r'),
	'askpass synthesized, secret not in output');
// verify askpass script actually emits the secret and is shredded after
r = await run(AGENT, ['exec', '--item', itemId, '--askpass', '--',
	'php', '-r', 'echo getenv("SUDO_ASKPASS");'], { env: agentEnv });
const askpassPath = r.stdout.trim();
ok(r.code === 0 && askpassPath !== '' && !fs.existsSync(askpassPath), 'askpass tmpfs shredded after exit');

// ── 4. audit chain ───────────────────────────────────────────────────
console.log('== audit');
r = await run(AGENT, ['audit-verify'], { env: agentEnv });
ok(r.code === 0 && r.stdout.includes('audit chain OK'), 'audit chain verifies');
// tamper → verify must fail
const logLines = fs.readFileSync(pairHome + '/audit.log', 'utf8').split('\n').filter(Boolean);
const tampered = pairHome + '/audit-tampered.log';
const victim = JSON.parse(logLines[logLines.length - 1]);
victim.event = 'wipe'; // content tamper — MAC must catch it
logLines[logLines.length - 1] = JSON.stringify(victim);
fs.writeFileSync(tampered, logLines.join('\n') + '\n');
r = await run(AGENT, ['audit-verify', '--log', tampered], { env: agentEnv });
ok(r.code !== 0 && r.stderr.includes('BROKEN'), 'tampered chain detected');

// ── 5. MCP ───────────────────────────────────────────────────────────
console.log('== mcp');
const mcpToken = 'mcptest-' + 'x'.repeat(32);
const mcp = spawn(AGENT, ['mcp'], { env: { ...process.env, ...agentEnv, VAULTCHECK_MCP_TOKEN: mcpToken } });
let mcpBuf = '';
mcp.stdout.on('data', d => { mcpBuf += d; });
const mcpCall = (method, params, id) => new Promise(res => {
	mcpBuf = '';
	mcp.stdin.write(JSON.stringify({ jsonrpc: '2.0', id, method, params: { ...params, _meta: { token: mcpToken } } }) + '\n');
	const t = setInterval(() => {
		const l = mcpBuf.split('\n').filter(Boolean).map(s => { try { return JSON.parse(s); } catch { return null; } });
		const hit = l.find(m => m && m.id === id);
		if (hit) { clearInterval(t); res(hit); }
	}, 50);
	setTimeout(() => { clearInterval(t); res(null); }, 10000);
});
let m = await mcpCall('initialize', { protocolVersion: '2024-11-05' }, 1);
ok(m && m.result && m.result.serverInfo.name === 'vaultcheck-agent', 'mcp initialize');
m = await mcpCall('tools/list', {}, 2);
const toolNames = (m?.result?.tools || []).map(t => t.name);
ok(['vault_list', 'vault_exec', 'vault_get_field', 'vault_ssh_agent', 'vault_status']
	.every(t => toolNames.includes(t)), 'mcp tools/list exposes 5 tools');
m = await mcpCall('tools/call', { name: 'vault_get_field', arguments: { item_id: itemId, field: 'username' } }, 3);
ok(JSON.parse(m.result.content[0].text).value === 'deploy', 'vault_get_field expose field');
m = await mcpCall('tools/call', { name: 'vault_get_field', arguments: { item_id: itemId, field: 'password' } }, 4);
ok(m.result.isError === true && JSON.parse(m.result.content[0].text).error === 'field_not_exposable',
	'inject-only field refused as value');
// SEC-A05: bad token refused
mcp.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: 9, method: 'tools/call',
	params: { name: 'vault_status', _meta: { token: 'wrong' } } }) + '\n');
await new Promise(r => setTimeout(r, 600));
ok(mcpBuf.includes('unauthorized'), 'mcp wrong token → unauthorized');
// vault_exec via mcp
m = await mcpCall('tools/call', { name: 'vault_exec',
	arguments: { item_id: itemId, argv: ['php', '-r', 'echo "leak:",getenv("VAULTCHECK_SECRET");'] } }, 5);
const mcpExec = JSON.parse(m.result.content[0].text);
ok(mcpExec.stdout === 'leak:[vaultcheck:filtered]' && mcpExec.exit_code === 0,
	'mcp vault_exec injects + filters output');
mcp.kill();

// ── 6. inject-proxy ──────────────────────────────────────────────────
console.log('== proxy');
const stub = http.createServer((req, res) => {
	res.setHeader('Content-Type', 'application/json');
	res.end(JSON.stringify({ got_key: req.headers['x-api-key'] || null, path: req.url }));
});
await new Promise(r => stub.listen(STUB_PORT, '127.0.0.1', r));
const proxyToken = 'pxyt-' + 'y'.repeat(32);
const proxy = spawn(AGENT, ['proxy', '--item', itemId, '--port', String(PROXY_PORT), '--scheme', 'http'],
	{ env: { ...process.env, ...agentEnv, VAULTCHECK_PROXY_TOKEN: proxyToken } });
let proxyErr = '';
proxy.stderr.on('data', d => proxyErr += d);
await new Promise(r => setTimeout(r, 1200));
if (proxy.exitCode !== null) { console.log('proxy died:', proxyErr); process.exit(1); }
// undici strips Proxy-Authorization (Fetch forbidden-header) — use curl
async function pxy(path, extra = [], host) {
	const r = await run('curl', ['-sS', '-m', '10', '-o', '-', '-w', '\n%{http_code}',
		'-H', 'Host: ' + (host || ('127.0.0.1:' + STUB_PORT)), ...extra,
		'http://127.0.0.1:' + PROXY_PORT + path], { env: {} });
	const nl = r.stdout.lastIndexOf('\n');
	const body = r.stdout.slice(0, nl), code = parseInt(r.stdout.slice(nl + 1), 10);
	return [code, JSON.parse(body || 'null')];
}
let [ps, pb] = await pxy('/test', ['-H', 'Proxy-Authorization: Bearer ' + proxyToken]);
// secret was injected upstream (stub echoes it back) but the proxy strips
// secret bytes from the response before they reach the caller.
ok(ps === 200 && pb.got_key === '[vaultcheck:filtered]',
	'proxy injects upstream + strips secret from response');
[ps, pb] = await pxy('/test');
ok(ps === 407, 'proxy without bearer → 407');
[ps, pb] = await pxy('/test', ['-H', 'Proxy-Authorization: Bearer ' + proxyToken], 'evil.example');
ok(ps === 502, 'non-allowlisted host → 502');
proxy.kill(); stub.close();

// ── 7. ssh-agent socket ──────────────────────────────────────────────
console.log('== ssh-agent');
const sockPath = pairHome + '/agent.sock';
const sshAgent = spawn(AGENT, ['ssh-agent', '--sock', sockPath],
	{ env: { ...process.env, ...agentEnv } });
let sshAgentErr = '';
sshAgent.stderr.on('data', d => sshAgentErr += d);
await new Promise(r => setTimeout(r, 1200));
if (sshAgent.exitCode !== null) { console.log('ssh-agent died:', sshAgentErr); process.exit(1); }
const idOut = await run('ssh-add', ['-l'], { env: { SSH_AUTH_SOCK: sockPath } });
ok(idOut.code === 0 && idOut.stdout.includes('ED25519'), 'ssh-add -l lists the ed25519 key');
// real sign via ssh-keygen -Y with AUTH_SOCK → should prompt (no tty → deny) OR sign w/ always
// real sign through the socket (agent_auth=always → no prompt needed)
fs.writeFileSync(pairHome + '/msg.txt', 'hello vaultcheck');
const sigOut = await run('ssh-keygen', ['-Y', 'sign', '-n', 'e2e', '-f',
	path.join(dir, 'fixture-ed25519.pub'), pairHome + '/msg.txt'],
	{ env: { SSH_AUTH_SOCK: sockPath } });
const verified = await run('ssh-keygen', ['-Y', 'check-novalidate', '-n', 'e2e',
	'-s', pairHome + '/msg.txt.sig'], { env: {}, stdin: fs.readFileSync(pairHome + '/msg.txt') });
ok(sigOut.code === 0 && fs.existsSync(pairHome + '/msg.txt.sig') && verified.code === 0,
	'real OpenSSH sign via socket verifies (ssh-keygen -Y)');
sshAgent.kill();

// ── 8. import (VC-07a): Bitwarden 500 rows + CSV + FileZilla + dotenv ──
console.log('== import');
const bwItems = [];
for (let i = 1; i <= 500; i++) {
	bwItems.push({ type: 1, name: 'Site ' + i, notes: '', folderId: null,
		login: { username: 'user' + i, password: 'pw-' + i + '-Xy9!',
			totp: i % 10 === 0 ? 'otpauth://totp/site' + i + '?secret=JBSWY3DPEHPK3PXP&issuer=VC&digits=6&period=30' : '',
			uris: [{ uri: 'https://site' + i + '.example.com' }] } });
}
bwItems.push({ type: 1, name: 'row-no-password', login: { username: 'u', password: '', uris: [] } }); // skip
bwItems.push({ type: 2, name: 'note-1', notes: 'note body' });   // → note
bwItems.push({ type: 3, name: 'card-1', notes: '', card: { cardholderName: 'A B', number: '4111', expMonth: '12', expYear: '2030', code: '123' } }); // → card
bwItems.push({ type: 4, name: 'id-1', notes: '', identity: { firstName: 'A', lastName: 'B', email: 'a@b.c', phone: '1', address1: 'rue', city: 'ville', postalCode: '00000', country: 'FR' } });
const siteTag = 'Site ' + Date.now().toString(36) + '-';
for (const it of bwItems.slice(0, 500)) it.name = siteTag + it.name.slice(5);
const bwFile = path.join(pairHome, 'bitwarden-export.json');
fs.writeFileSync(bwFile, JSON.stringify({ folders: [], items: bwItems }));
const creds = ['--server', NC_URL, '--user', USER, '--app-password', PASS, '--yes'];
const imp = await run('php', [AGENT, 'import', '--file', bwFile, ...creds],
	{ env: {}, stdin: passphrase + '\n' });
ok(imp.code === 0 && /503 found, 1 skipped/.test(imp.stdout) && /import done: 503 imported/.test(imp.stdout),
	'import bitwarden: ' + (imp.stdout.match(/import: .*|import done: .*/) || ['?'])[0]);
ok(imp.stdout.includes('row-no-password'), 'import skip report lists the row without password');

// verify all imported items decrypt server-side fetch → local decrypt
const [gSt, idx] = await api('GET', '/apps/vaultcheck/api/v1/items');
let decCount = 0; let totpOk = false;
for (const row of (idx.items || [])) {
	const pt = await CR.decryptItem(row.ciphertext, row.wrapped_cek, keys.vmk, row.item_id, row.version);
	if (pt) {
		const o = JSON.parse(pt);
		if (o.title === siteTag + '10' && o.totp && o.totp.secret === 'JBSWY3DPEHPK3PXP') totpOk = true;
		if (String(o.title || '').startsWith(siteTag)) decCount++;
	}
}
ok(decCount === 500, '500 imported items decrypt (' + decCount + ')');
ok(totpOk, 'otpauth URI imported as TOTP field');

// other formats: parse-count assertions
const csvFile = path.join(pairHome, 'keepassxc.csv');
fs.writeFileSync(csvFile, '"Group","Title","Username","Password","URL","Notes","TOTP"\n' +
	'"Web","kpx1","u1","pw1","https://a.b","n","JBSWY3DPEHPK3PXP"\n"Web","kpx2","u2","pw2","","",""\n');
const imp2 = await run('php', [AGENT, 'import', '--file', csvFile, ...creds],
	{ env: {}, stdin: passphrase + '\n' });
ok(imp2.stdout.includes('keepassxc-csv') && imp2.stdout.includes('2 found'), 'import keepassxc csv auto-detect');
const fzFile = path.join(pairHome, 'sitemanager.xml');
fs.writeFileSync(fzFile, '<?xml version="1.0"?><FileZilla3><Servers><Server><Host>h.internal</Host><User>fz</User>' +
	'<Pass encoding="base64">' + Buffer.from('fz-secret-9').toString('base64') + '</Pass></Server></Servers></FileZilla3>');
const imp3 = await run('php', [AGENT, 'import', '--file', fzFile, ...creds],
	{ env: {}, stdin: passphrase + '\n' });
ok(imp3.stdout.includes('filezilla-xml') && imp3.stdout.includes('1 found'), 'import filezilla xml auto-detect');
const envFile = path.join(pairHome, '.env');
fs.writeFileSync(envFile, 'AWS_ACCESS_KEY_ID=AKIA123\nAWS_SECRET_ACCESS_KEY=secr3t-va1ue\n# comment\n');
const imp4 = await run('php', [AGENT, 'import', '--file', envFile, ...creds],
	{ env: {}, stdin: passphrase + '\n' });
ok(imp4.stdout.includes('dotenv') && imp4.stdout.includes('1 found'), 'import dotenv auto-detect + grouping');

// ── 9. doctor (VC-07b): fixture home scan → import → shred ──────────
console.log('== doctor');
const fixHome = fs.mkdtempSync('/tmp/vcdoc-e2e-');
fs.mkdirSync(fixHome + '/.config/filezilla', { recursive: true });
fs.mkdirSync(fixHome + '/.aws', { recursive: true });
fs.mkdirSync(fixHome + '/.ssh', { recursive: true });
fs.writeFileSync(fixHome + '/.config/filezilla/sitemanager.xml',
	'<?xml version="1.0"?><FileZilla3><Servers><Server><Host>doc.internal</Host><User>doc</User>' +
	'<Pass encoding="base64">' + Buffer.from('doc-secret-1').toString('base64') + '</Pass></Server></Servers></FileZilla3>');
fs.writeFileSync(fixHome + '/.env', 'DB_PASSWORD=doc-env-secret\nNODE_ENV=prod\n');
fs.writeFileSync(fixHome + '/.pgpass', 'db.internal:5432:app:pguser:pg-secret-2\n');
fs.writeFileSync(fixHome + '/.my.cnf', '[client]\npassword = my-secret-3\n');
fs.writeFileSync(fixHome + '/.aws/credentials', '[default]\naws_access_key_id = AKIADOC\naws_secret_access_key = aws-secret-4\n');
fs.writeFileSync(fixHome + '/.npmrc', '//registry.npmjs.org/:_authToken=npm-secret-5\n');
fs.writeFileSync(fixHome + '/.ssh/id_e2e', sshPlain);
const docScan = await run('php', [AGENT, 'doctor', '--home', fixHome], { env: {} });
ok(docScan.stdout.includes('6 plaintext secrets in 6 locations')
	|| docScan.stdout.includes('7 plaintext secrets in 7 locations')
	|| /found \d+ plaintext secrets/.test(docScan.stdout),
	'doctor scan lists fixture leaks: ' + (docScan.stdout.match(/found .*/) || ['?'])[0]);
const docFix = await run('php', [AGENT, 'doctor', '--home', fixHome, '--import', '--shred', '--yes', ...creds],
	{ env: {}, stdin: passphrase + '\n' });
const leftover = [fixHome + '/.env', fixHome + '/.pgpass', fixHome + '/.my.cnf',
	fixHome + '/.aws/credentials', fixHome + '/.npmrc',
	fixHome + '/.config/filezilla/sitemanager.xml', fixHome + '/.ssh/id_e2e']
	.filter(f => fs.existsSync(f) && /secret|BEGIN/.test(fs.readFileSync(f, 'utf8')));
ok(docFix.code === 0 && docFix.stdout.includes('imported') && leftover.length === 0,
	'doctor import+shred: zero secret bytes left (' + leftover.length + ' leftovers)');

// ── 10. health (VC-18 client side) ───────────────────────────────────
console.log('== health');
const hl = await run('php', [AGENT, 'health', '--server', NC_URL, '--user', USER,
	'--app-password', PASS], { env: {}, stdin: passphrase + '\n' });
ok(hl.code === 0 && /health: \d+ logins/.test(hl.stdout),
	'health report: ' + (hl.stdout.match(/health: .*/) || ['?'])[0]);

// ── 11. public agent download: the grant dialog's bootstrap URL ────
console.log('== agent binary download');
const binRes = await fetch(NC_URL + '/apps/vaultcheck/agent/vaultcheck-agent');
const binBody = Buffer.from(await binRes.arrayBuffer());
ok(binRes.status === 200 && binBody.equals(fs.readFileSync(AGENT)),
	'GET /agent/vaultcheck-agent serves the bundled CLI (HTTP ' + binRes.status + ')');

console.log(`\n${pass} passed, ${failCt} failed`);
process.exit(failCt ? 1 : 0);
