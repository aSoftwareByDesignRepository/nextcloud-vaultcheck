// @ts-check
'use strict'
const vm = require('node:vm')
const fs = require('node:fs')
const path = require('node:path')
const cryptoNode = require('node:crypto')

const appDir = path.resolve(__dirname, '..', '..', '..')
const vendorDir = path.join(appDir, 'js', 'vendor')

const sandbox = {
	require: (n) => { if (n === 'crypto') return cryptoNode; throw new Error('require ' + n) },
	Uint8Array, Uint32Array, Uint16Array, Int8Array, ArrayBuffer, DataView,
	TextEncoder, TextDecoder, Promise, Error, JSON, Math,
}
sandbox.self = sandbox
const ctx = vm.createContext(sandbox)
for (const f of ['libsodium-sumo.js', 'libsodium-wrappers.js', 'vaultcrypto.js']) {
	vm.runInContext(fs.readFileSync(path.join(vendorDir, f), 'utf8'), ctx, { filename: f })
}
const VC = sandbox.VaultCrypto

let ready = null
function crypto() {
	if (!ready) ready = Promise.resolve(VC.sodiumReady).then(() => VC)
	return ready
}

/** POST JSON as a provisioned NC user (account password + OCS-APIRequest). */
async function api(request, user, method, url, body, headers = {}) {
	const res = await request.fetch(url, {
		method,
		headers: {
			'Authorization': 'Basic ' + Buffer.from(`${user.uid}:${user.password}`).toString('base64'),
			'OCS-APIRequest': 'true',
			'Content-Type': 'application/json',
			...headers,
		},
		data: body,
	})
	return { status: res.status(), body: await res.json().catch(() => ({})) }
}

/** @returns {Promise<{claimId:string, secret:string}>} create a send-mode text claim */
async function createTextClaim(request, user, text, extra = {}) {
	const C = await crypto()
	const claimId = cryptoNode.randomBytes(32).toString('hex')
	const secret = await C.toB64Url(await C.randomBytes(32))
	const payload = await C.createClaimPayload(C.utf8(text), secret)
	const res = await api(request, user, 'POST', '/apps/vaultcheck/api/v1/claims', {
		claim_id: claimId,
		mode: 'send',
		payload_kind: 'text',
		item_type: 'note',
		label: 'e2e claim',
		ttl_seconds: 3600,
		ciphertext: payload.ciphertext,
		sealed_cek: payload.sealed_cek,
		no_passphrase: true,
		...extra,
	})
	if (res.status !== 201) throw new Error('claim create failed: ' + JSON.stringify(res))
	return { claimId, secret }
}

/** @returns {Promise<{claimId:string, fragment:string, secretKeyB64:string}>} */
async function createRequestClaim(request, user) {
	const C = await crypto()
	const claimId = cryptoNode.randomBytes(32).toString('hex')
	const kp = await C.generateKeypair()
	const secret = await C.toB64Url(await C.randomBytes(32))
	const fragment = await C.requestFragment(secret, kp.publicKeyB64)
	const res = await api(request, user, 'POST', '/apps/vaultcheck/api/v1/claims', {
		claim_id: claimId,
		mode: 'request',
		item_type: 'login',
		label: 'e2e request',
		ttl_seconds: 3600,
		sealed_to: kp.publicKeyB64,
		no_passphrase: true,
	})
	if (res.status !== 201) throw new Error('request claim create failed: ' + JSON.stringify(res))
	return { claimId, fragment, secretKeyB64: await C.toB64(kp.secretKey) }
}

function claimUrl(claimId, fragment, base = '/apps/vaultcheck/claim/') {
	return base + claimId + (fragment ? '#' + fragment : '')
}

function passHash(pass) {
	return cryptoNode.createHash('sha256').update('vaultcheck-claim-pass-v1|' + pass).digest('hex')
}

module.exports = { api, createTextClaim, createRequestClaim, claimUrl, passHash }
