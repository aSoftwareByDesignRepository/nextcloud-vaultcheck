// @ts-check
'use strict'
const { test, expect } = require('@playwright/test')
const {
	provisionUser, deprovisionUser, login, initVault, unlockWithPassphrase, detailAction,
} = require('./helpers/vault')

/**
 * AIM-11 (HOTP/Steam), AIM-13 (claim QR, client-side), AIM-14 (backup-code
 * notes), AIM-15 (clock skew + next-code preview) and AIM-17 (otpauth URI
 * reveal) on the web surface.
 *
 * Items are seeded and read back through the app's own crypto (the only way
 * to obtain non-default OTP metadata and to prove what the server stores),
 * then driven through the real UI.
 */
const PASS = 'correct horse battery staple 42!'
const STEAM_ALPHABET = '23456789BCDFGHJKMNPQRTVWXY'
const HOTP_SECRET = 'GEZDGNBVGY3TQOJQ' // RFC 4226 test key
const TOTP_SECRET = 'JBSWY3DPEHPK3PXP'

function b32decode(s) {
	const clean = String(s).toUpperCase().replace(/[\s-]/g, '').replace(/=+$/, '')
	const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'
	const out = []
	let bits = 0
	let value = 0
	for (const ch of clean) {
		const idx = alphabet.indexOf(ch)
		if (idx < 0) throw new Error('bad base32 fixture')
		value = (value << 5) | idx
		bits += 5
		if (bits >= 8) { out.push((value >>> (bits - 8)) & 0xff); bits -= 8 }
	}
	return out
}

async function signIn(page, alice, opts = {}) {
	await login(page, alice)
	await page.goto('/apps/vaultcheck/', { waitUntil: 'domcontentloaded' })
	if (opts.init) await initVault(page, PASS)
	else await unlockWithPassphrase(page, PASS)
}

/** Encrypt + POST one item through the same crypto the app uses. */
async function seedItem(page, plain) {
	return page.evaluate(async ({ pass, plain }) => {
		const VC = window.VaultCrypto
		const headers = { requesttoken: window.OC.requestToken, Accept: 'application/json', 'Content-Type': 'application/json' }
		const blob = await (await fetch('/apps/vaultcheck/api/v1/vault', { headers, credentials: 'same-origin' })).json()
		const unlocked = await VC.unlockVault(blob, pass)
		if (!unlocked || !unlocked.vmk) throw new Error('could not unlock vault for seeding')
		const itemId = crypto.randomUUID()
		const env = await VC.encryptItem(JSON.stringify(plain), unlocked.vmk, itemId, 1)
		const res = await fetch('/apps/vaultcheck/api/v1/items', {
			method: 'POST', headers, credentials: 'same-origin',
			body: JSON.stringify({ item_id: itemId, ciphertext: env.ciphertext, wrapped_cek: env.wrappedCek }),
		})
		VC.wipe(unlocked.vmk)
		if (unlocked.secretKey) VC.wipe(unlocked.secretKey)
		if (!res.ok) throw new Error('seed item failed: HTTP ' + res.status)
		return itemId
	}, { pass: PASS, plain })
}

/** Decrypt every server row (the truth about what was stored). */
async function readItems(page) {
	return page.evaluate(async ({ pass }) => {
		const VC = window.VaultCrypto
		const headers = { requesttoken: window.OC.requestToken, Accept: 'application/json' }
		const blob = await (await fetch('/apps/vaultcheck/api/v1/vault', { headers, credentials: 'same-origin' })).json()
		const unlocked = await VC.unlockVault(blob, pass)
		if (!unlocked || !unlocked.vmk) throw new Error('could not unlock vault for reading')
		const idx = await (await fetch('/apps/vaultcheck/api/v1/items', { headers, credentials: 'same-origin' })).json()
		const out = []
		for (const row of idx.items || []) {
			if (row.tombstone) continue
			const pt = await VC.decryptItem(row.ciphertext, row.wrapped_cek, unlocked.vmk, row.item_id, row.version)
			if (pt) out.push({ itemId: row.item_id, version: row.version, plain: JSON.parse(pt) })
		}
		VC.wipe(unlocked.vmk)
		if (unlocked.secretKey) VC.wipe(unlocked.secretKey)
		return out
	}, { pass: PASS })
}

async function readItemByTitle(page, title) {
	const items = await readItems(page)
	const hit = items.find((i) => i.plain.title === title)
	if (!hit) throw new Error('item not found on the server: ' + title)
	return hit
}

/** Decode the drawn claim QR back to text with the vendored reader. */
async function decodeClaimQr(page) {
	return page.evaluate(async () => {
		const img = document.querySelector('#vc-claim-qr img')
		if (!img) throw new Error('no QR image')
		if (img.decode) await img.decode()
		const load = (src) => new Promise((resolve, reject) => {
			const s = document.createElement('script')
			s.src = src
			s.onload = resolve
			s.onerror = () => reject(new Error('script load failed: ' + src))
			document.head.appendChild(s)
		})
		// The writer owns the global right now; load the reader to decode.
		await load(OC.filePath('vaultcheck', 'js', 'vendor/zxing-reader.js'))
		const ZX = window.ZXingWASM
		const wasmUrl = OC.filePath('vaultcheck', 'js', 'vendor/zxing_reader.wasm')
		await ZX.prepareZXingModule({
			overrides: {
				locateFile: (p, prefix) => (/\.wasm(\?|$)/.test(p) ? wasmUrl : prefix + p),
			},
		})
		// The QR img is a blob: URL; read its pixels through a canvas instead of
		// fetching it (connect-src need not allow blob:).
		const canvas = document.createElement('canvas')
		canvas.width = img.naturalWidth
		canvas.height = img.naturalHeight
		const ctx = canvas.getContext('2d')
		ctx.drawImage(img, 0, 0)
		const imageData = ctx.getImageData(0, 0, canvas.width, canvas.height)
		const results = await ZX.readBarcodes(imageData, { formats: ['QRCode'], tryHarder: true })
		return results && results[0] ? results[0].text : null
	})
}

/** Simulate another device advancing the counter between our read and write. */
async function setHotpCounterOnServer(page, title, counter) {
	return page.evaluate(async ({ pass, title, counter }) => {
		const VC = window.VaultCrypto
		const headers = { requesttoken: window.OC.requestToken, Accept: 'application/json', 'Content-Type': 'application/json' }
		const blob = await (await fetch('/apps/vaultcheck/api/v1/vault', { headers, credentials: 'same-origin' })).json()
		const unlocked = await VC.unlockVault(blob, pass)
		if (!unlocked || !unlocked.vmk) throw new Error('could not unlock vault for update')
		const idx = await (await fetch('/apps/vaultcheck/api/v1/items', { headers, credentials: 'same-origin' })).json()
		let target = null
		for (const row of idx.items || []) {
			if (row.tombstone) continue
			const pt = await VC.decryptItem(row.ciphertext, row.wrapped_cek, unlocked.vmk, row.item_id, row.version)
			if (pt && JSON.parse(pt).title === title) { target = { row, plain: JSON.parse(pt) }; break }
		}
		if (!target) throw new Error('item not found for update: ' + title)
		const newVersion = target.row.version + 1
		target.plain.hotp.counter = counter
		const enc = await VC.encryptItem(JSON.stringify(target.plain), unlocked.vmk, target.row.item_id, newVersion)
		const res = await fetch('/apps/vaultcheck/api/v1/items/' + encodeURIComponent(target.row.item_id), {
			method: 'PUT', headers, credentials: 'same-origin',
			body: JSON.stringify({ base_version: target.row.version, ciphertext: enc.ciphertext, wrapped_cek: enc.wrappedCek }),
		})
		VC.wipe(unlocked.vmk)
		if (unlocked.secretKey) VC.wipe(unlocked.secretKey)
		if (!res.ok) throw new Error('update item failed: HTTP ' + res.status)
	}, { pass: PASS, title, counter })
}

/** Code shown in the detail vs. the code for the same second (no boundary race). */
async function compareLiveCode(page, selector, params) {
	return page.evaluate(async ({ selector, secretBytes, params }) => {
		const shown = document.querySelector(selector)
		if (!shown) return { ok: false, reason: 'missing' }
		const now = Math.floor(Date.now() / 1000)
		const period = params.period || 30
		const remaining = period - (now % period)
		const expected = (await window.VaultCrypto.totp(new Uint8Array(secretBytes), { ...params, t: now })).code
		return { ok: shown.textContent === expected, shown: shown.textContent, expected, remaining }
	}, { selector, secretBytes: b32decode(params.secret), params })
}

test.describe.serial('OTP web parity (AIM-11/13/14/15/17)', () => {
	let alice
	test.beforeAll(() => { alice = provisionUser('en') })
	test.afterAll(() => { deprovisionUser(alice && alice.uid) })

	test('HOTP detail shows the stored counter, no countdown, and 60 s changes nothing', async ({ page }) => {
		await signIn(page, alice, { init: true })
		await seedItem(page, {
			schema: 1, type: 'login', title: 'HOTP fixture', username: '', password: '',
			hotp: { secret: HOTP_SECRET, algo: 'sha1', digits: 6, counter: 5 },
		})
		await page.reload({ waitUntil: 'domcontentloaded' })
		await unlockWithPassphrase(page, PASS)
		await page.getByRole('button', { name: 'Open item HOTP fixture' }).click()
		const detail = page.locator('#vc-detail')
		await expect(detail.locator('.vc-hotp__meta')).toHaveText('HOTP · counter 5')
		await expect(detail.locator('.vc-totp__countdown')).toHaveCount(0)
		const expected = await page.evaluate(async ({ secretBytes, counter }) =>
			(await window.VaultCrypto.hotp(new Uint8Array(secretBytes), { algo: 'sha1', digits: 6, counter })).code,
		{ secretBytes: b32decode(HOTP_SECRET), counter: 5 })
		await expect(detail.locator('.vc-hotp__code')).toHaveText(expected)

		// 60 s on a fake clock: any auto-refresh would have fired by now.
		await page.clock.install()
		await page.clock.fastForward(60_000)
		await expect(detail.locator('.vc-hotp__meta')).toHaveText('HOTP · counter 5')
		await expect(detail.locator('.vc-hotp__code')).toHaveText(expected)
		const stored = await readItemByTitle(page, 'HOTP fixture')
		expect(stored.plain.hotp.counter).toBe(5)
	})

	test('"Generate next code" writes counter + 1 with a version check', async ({ page }) => {
		await signIn(page, alice)
		await page.getByRole('button', { name: 'Open item HOTP fixture' }).click()
		const detail = page.locator('#vc-detail')
		await expect(detail.locator('.vc-hotp__meta')).toHaveText('HOTP · counter 5')
		await detail.getByRole('button', { name: 'Generate next code' }).click()
		await expect(detail.locator('.vc-hotp__meta')).toHaveText('HOTP · counter 6')
		const stored = await readItemByTitle(page, 'HOTP fixture')
		expect(stored.plain.hotp.counter).toBe(6)
		expect(stored.version).toBe(2)
	})

	test('a stale write max-merges the counter and lists both values', async ({ page }) => {
		await signIn(page, alice)
		await page.getByRole('button', { name: 'Open item HOTP fixture' }).click()
		const detail = page.locator('#vc-detail')
		await expect(detail.locator('.vc-hotp__meta')).toHaveText('HOTP · counter 6')
		// Another device moved the counter to 10 after this page read version 2.
		await setHotpCounterOnServer(page, 'HOTP fixture', 10)
		await detail.getByRole('button', { name: 'Generate next code' }).click()
		const notice = detail.locator('.vc-hotp .vc-callout--warning')
		await expect(notice).toBeVisible()
		await expect(notice).toContainText('this device had 7')
		await expect(notice).toContainText('the server had 10')
		await expect(notice).toContainText('Using 10')
		await expect(detail.locator('.vc-hotp__meta')).toHaveText('HOTP · counter 10')
		const merged = await readItemByTitle(page, 'HOTP fixture')
		expect(merged.plain.hotp.counter).toBe(10)

		// Manual resync: the editor's counter field is the escape hatch.
		await detail.getByRole('button', { name: 'Edit' }).click()
		const editor = page.getByRole('dialog', { name: 'Edit item' })
		await editor.getByLabel('HOTP counter').fill('12')
		await editor.getByRole('button', { name: 'Save item' }).click()
		await expect(editor).toBeHidden()
		const after = await readItemByTitle(page, 'HOTP fixture')
		expect(after.plain.hotp.counter).toBe(12)
	})

	test('Steam entries render a 5-character Steam code', async ({ page }) => {
		await signIn(page, alice)
		await seedItem(page, {
			schema: 1, type: 'login', title: 'Steam fixture', username: '', password: '',
			totp: { secret: TOTP_SECRET, algo: 'sha1', digits: 5, period: 30, encoding: 'steam' },
		})
		await page.reload({ waitUntil: 'domcontentloaded' })
		await unlockWithPassphrase(page, PASS)
		await page.getByRole('button', { name: 'Open item Steam fixture' }).click()
		const detail = page.locator('#vc-detail')
		await expect(detail.locator('.vc-totp__meta')).toHaveText('Steam · 5 characters')
		const code = detail.locator('.vc-totp__code')
		await expect(code).toHaveText(new RegExp('^[' + STEAM_ALPHABET + ']{5}$'))
		const cmp = await compareLiveCode(page, '#vc-detail .vc-totp__code', {
			secret: TOTP_SECRET, algo: 'sha1', digits: 5, period: 30, encoding: 'steam',
		})
		expect(cmp.ok, JSON.stringify(cmp)).toBe(true)
	})

	test('the editor creates, validates and preserves HOTP fields', async ({ page }) => {
		await signIn(page, alice)
		await page.getByRole('button', { name: 'New item' }).click()
		await page.getByRole('button', { name: 'Login', exact: true }).click()
		const editor = page.getByRole('dialog', { name: 'New item' })
		await editor.getByLabel('Title').fill('HOTP editor fixture')
		await editor.getByText('More options').click()
		await editor.getByLabel('HOTP secret (Base32)').fill(HOTP_SECRET)
		await editor.getByLabel('HOTP counter').fill('-1')
		await editor.getByRole('button', { name: 'Save item' }).click()
		await expect(editor).toBeVisible()
		await expect(editor.locator('.vc-field-error')).toContainText('whole number of 0 or more')
		await editor.getByLabel('HOTP counter').fill('3')
		await editor.getByRole('button', { name: 'Save item' }).click()
		await expect(editor).toBeHidden()
		let stored = await readItemByTitle(page, 'HOTP editor fixture')
		expect(stored.plain.hotp).toEqual({ secret: HOTP_SECRET, algo: 'sha256', digits: 6, counter: 3 })

		// A TOTP-only edit must carry the HOTP metadata forward untouched (AC-72).
		await page.locator('#vc-detail').getByRole('button', { name: 'Edit' }).click()
		const edit = page.getByRole('dialog', { name: 'Edit item' })
		await edit.getByLabel('Title').fill('HOTP editor fixture renamed')
		await edit.getByRole('button', { name: 'Save item' }).click()
		await expect(edit).toBeHidden()
		stored = await readItemByTitle(page, 'HOTP editor fixture renamed')
		expect(stored.plain.hotp).toEqual({ secret: HOTP_SECRET, algo: 'sha256', digits: 6, counter: 3 })

		// A pasted HOTP URI fills the HOTP fields, never the TOTP path.
		await page.locator('#vc-detail').getByRole('button', { name: 'Edit' }).click()
		const paste = page.getByRole('dialog', { name: 'Edit item' })
		await paste.getByLabel('TOTP secret (Base32, optional)').fill(
			'otpauth://hotp/Example:bob?secret=GEZDGNBVGY3TQOJQ&algorithm=SHA1&digits=6&counter=4')
		await expect(paste.getByLabel('HOTP secret (Base32)')).toHaveValue(HOTP_SECRET)
		await expect(paste.getByLabel('HOTP counter')).toHaveValue('4')
		await expect(paste.getByLabel('TOTP secret (Base32, optional)')).toHaveValue('')
	})

	test('backup codes keep exact case in one linked encrypted note', async ({ page }) => {
		await signIn(page, alice)
		await page.getByRole('button', { name: 'Open item Steam fixture' }).click()
		await detailAction(page, 'Add backup codes')
		const dialog = page.getByRole('dialog', { name: 'Add backup codes' })
		await expect(dialog).toBeVisible()
		const area = dialog.getByLabel('Backup codes')
		await area.fill('aBcD1234\naBcD1234\nAbCd1234\nAABBCCDD\nbad code!\nabc')
		await expect(dialog).toContainText('3 codes ready.')
		await expect(dialog).toContainText('Duplicates skipped: 1.')
		await expect(dialog).toContainText('Not valid codes: bad code!, abc')
		await dialog.getByRole('button', { name: 'Save codes' }).click()
		const confirm = page.getByRole('dialog', { name: 'Some lines are not valid codes' })
		await expect(confirm).toContainText('These lines will not be saved: bad code!, abc')
		await confirm.getByRole('button', { name: 'Save valid codes' }).click()
		await expect(dialog).toBeHidden()

		let items = await readItems(page)
		let notes = items.filter((i) => i.plain.type === 'note' && i.plain.title === 'Backup codes: Steam fixture')
		expect(notes).toHaveLength(1)
		expect(notes[0].plain.tags).toContain('backup-codes')
		expect(notes[0].plain.body.split('\n')).toEqual(['aBcD1234', 'AbCd1234', 'AABBCCDD'])

		// A second run merges into the SAME note (no duplicate note, no lost case).
		await detailAction(page, 'Add backup codes')
		const again = page.getByRole('dialog', { name: 'Add backup codes' })
		await expect(again).toContainText('already exists')
		await again.getByLabel('Backup codes').fill('aBcD1234\nNEWcode9')
		await again.getByRole('button', { name: 'Save codes' }).click()
		await expect(again).toBeHidden()
		await expect(page.locator('#vc-status-live')).toContainText('Codes saved: 4.')
		await expect(page.locator('#vc-status-live')).toContainText('Duplicates merged: 1.')
		items = await readItems(page)
		notes = items.filter((i) => i.plain.type === 'note' && i.plain.title === 'Backup codes: Steam fixture')
		expect(notes).toHaveLength(1)
		expect(notes[0].plain.body.split('\n')).toEqual(['aBcD1234', 'AbCd1234', 'AABBCCDD', 'NEWcode9'])

		// No valid codes: error, and no empty note is ever created.
		const notesBefore = items.filter((i) => i.plain.type === 'note').length
		await detailAction(page, 'Add backup codes')
		const empty = page.getByRole('dialog', { name: 'Add backup codes' })
		await empty.getByLabel('Backup codes').fill('nope!\n###')
		await empty.getByRole('button', { name: 'Save codes' }).click()
		await expect(empty).toContainText('No valid codes found. Nothing is saved.')
		await empty.getByRole('button', { name: 'Cancel' }).click()
		items = await readItems(page)
		expect(items.filter((i) => i.plain.type === 'note').length).toBe(notesBefore)
	})

	test('otpauth reveal needs re-auth, round-trips, and auto-hides', async ({ page }) => {
		await signIn(page, alice)
		await seedItem(page, {
			schema: 1, type: 'login', title: 'OTP URI fixture', username: 'alice@example.com', password: '',
			totp: { secret: TOTP_SECRET, algo: 'sha1', digits: 8, period: 60 },
		})
		await page.reload({ waitUntil: 'domcontentloaded' })
		await unlockWithPassphrase(page, PASS)
		await page.getByRole('button', { name: 'Open item OTP URI fixture' }).click()
		await detailAction(page, 'Show otpauth URI')
		const reauth = page.getByRole('dialog', { name: 'Authenticate to show the otpauth URI' })
		await expect(reauth).toBeVisible()
		// Without re-auth nothing is revealed, not even an empty URI field.
		await expect(page.locator('#vc-otpauth-uri')).toHaveCount(0)
		await reauth.getByLabel('Current passphrase').fill(PASS)
		await reauth.getByRole('button', { name: 'Reveal' }).click()
		const uriDialog = page.getByRole('dialog', { name: 'Show otpauth URI' })
		await expect(uriDialog).toBeVisible()
		const input = uriDialog.getByLabel('otpauth URI')
		const uri = await input.inputValue()
		expect(uri.startsWith('otpauth://totp/')).toBe(true)
		// NN-04: never a QR of a stored secret in the reveal surface.
		await expect(uriDialog.locator('img, canvas, svg')).toHaveCount(0)
		const parsed = await page.evaluate((u) => {
			const r = window.VaultCrypto.parseOtpAuth(u)
			const e = r.entries[0]
			return { kind: e.kind, secret: e.secret, algo: e.algo, digits: e.digits, period: e.period, issuer: e.issuer, account: e.account }
		}, uri)
		expect(parsed).toEqual({
			kind: 'totp', secret: TOTP_SECRET, algo: 'SHA1', digits: 8, period: 60,
			issuer: 'OTP URI fixture', account: 'alice@example.com',
		})
		// Auto-hide after 30 s (AC-67).
		await expect(input).toHaveValue(uri)
		await page.waitForTimeout(30_500)
		await expect(input).toHaveValue('')
		await expect(uriDialog).toContainText('URI hidden. Open it again to show it.')

		// Hiding on background: re-reveal, then flip visibility.
		await uriDialog.locator('.vc-dialog__actions').getByRole('button', { name: 'Close' }).click()
		await detailAction(page, 'Show otpauth URI')
		await page.getByRole('dialog', { name: 'Authenticate to show the otpauth URI' })
			.getByLabel('Current passphrase').fill(PASS)
		await page.getByRole('dialog', { name: 'Authenticate to show the otpauth URI' })
			.getByRole('button', { name: 'Reveal' }).click()
		const uri2Dialog = page.getByRole('dialog', { name: 'Show otpauth URI' })
		const input2 = uri2Dialog.getByLabel('otpauth URI')
		await expect(input2).not.toHaveValue('')
		await page.evaluate(() => {
			Object.defineProperty(document, 'visibilityState', { value: 'hidden', configurable: true })
			document.dispatchEvent(new Event('visibilitychange'))
		})
		await expect(input2).toHaveValue('')
		await uri2Dialog.locator('.vc-dialog__actions').getByRole('button', { name: 'Close' }).click()
		await page.locator('#vc-detail').getByRole('button', { name: 'Back to list' }).click()

		// HOTP round-trips too (AC-77), with the stored counter.
		const hotpItem = await readItemByTitle(page, 'HOTP fixture')
		await page.getByRole('button', { name: 'Open item HOTP fixture' }).click()
		await detailAction(page, 'Show otpauth URI')
		await page.getByRole('dialog', { name: 'Authenticate to show the otpauth URI' })
			.getByLabel('Current passphrase').fill(PASS)
		await page.getByRole('dialog', { name: 'Authenticate to show the otpauth URI' })
			.getByRole('button', { name: 'Reveal' }).click()
		const hotpUri = await page.getByRole('dialog', { name: 'Show otpauth URI' }).getByLabel('otpauth URI').inputValue()
		const hotpParsed = await page.evaluate((u) => {
			const e = window.VaultCrypto.parseOtpAuth(u).entries[0]
			return { kind: e.kind, secret: e.secret, algo: e.algo, digits: e.digits, counter: e.counter }
		}, hotpUri)
		expect(hotpParsed).toEqual({
			kind: 'hotp', secret: HOTP_SECRET, algo: 'SHA1', digits: 6, counter: hotpItem.plain.hotp.counter,
		})
	})

	test('claim dialog draws a QR of exactly the shown URL, client-side', async ({ page }) => {
		await signIn(page, alice)
		const requestUrls = []
		page.on('request', (r) => requestUrls.push(r.url()))
		await page.getByRole('button', { name: 'Open item Steam fixture' }).click()
		await detailAction(page, 'Share via link')
		const claimDlg = page.getByRole('dialog', { name: 'Share via link' })
		await claimDlg.getByLabel('Send without a passphrase (not recommended)').check()
		await claimDlg.getByRole('button', { name: 'Create link' }).click()
		const linkDlg = page.getByRole('dialog', { name: 'Link ready' })
		await expect(linkDlg).toBeVisible()
		const url = await linkDlg.getByLabel('One-time link').inputValue()
		expect(url).toMatch(/#/)
		const fragment = url.split('#')[1]
		// On demand only: no QR before the explicit action.
		await expect(linkDlg.locator('#vc-claim-qr img')).toHaveCount(0)
		await linkDlg.getByRole('button', { name: 'Show QR' }).click()
		const img = linkDlg.locator('#vc-claim-qr img.vc-claim-qr__img')
		await expect(img).toBeVisible()
		await expect(img).toHaveAttribute('alt', 'QR code for the one-time link: ' + url)
		// Real round trip: decode the drawn PNG with the vendored ZXing reader.
		const decoded = await decodeClaimQr(page)
		expect(decoded).toBe(url)
		// The URL still exists as selectable text.
		await expect(linkDlg.getByLabel('One-time link')).toHaveValue(url)
		// The fragment never reaches the server (it is not in any request).
		expect(requestUrls.filter((u) => fragment && u.includes(fragment))).toEqual([])
	})

	test('clock skew shifts codes, bounds are enforced, reset restores', async ({ page }) => {
		await signIn(page, alice)
		await seedItem(page, {
			schema: 1, type: 'login', title: 'Skew fixture', username: '', password: '',
			totp: { secret: TOTP_SECRET, algo: 'sha1', digits: 6, period: 30 },
		})
		await page.reload({ waitUntil: 'domcontentloaded' })
		await unlockWithPassphrase(page, PASS)
		// Freeze time 25 s into a period: 5 s remain, then 4 s after one tick.
		const base = Math.floor(Date.now() / 30000) * 30000 + 25_000
		await page.clock.install({ time: new Date(base) })
		await page.getByRole('button', { name: 'Open item Skew fixture' }).click()
		const detail = page.locator('#vc-detail')
		const code = detail.locator('.vc-totp__code')
		const params = { algo: 'sha1', digits: 6, period: 30 }
		const codeAt = (offset) => page.evaluate(async ({ secretBytes, params, offset }) => {
			const now = Math.floor(Date.now() / 1000)
			return (await window.VaultCrypto.totp(new Uint8Array(secretBytes), { ...params, t: now + offset })).code
		}, { secretBytes: b32decode(TOTP_SECRET), params, offset })

		await page.clock.fastForward(1000) // 4 s remain
		await expect(code).toHaveText(await codeAt(0))
		const nextEl = detail.locator('.vc-totp__next')
		await expect(nextEl).toBeVisible()
		await expect(nextEl).toHaveText('Next code: ' + await codeAt(4))
		await expect(nextEl).toHaveAttribute('aria-hidden', 'true')

		// One live-region announcement per code change, never two.
		await page.evaluate(() => {
			window.__vcLive = []
			const live = document.querySelector('#vc-detail .vc-totp .vc-sr-only')
			new MutationObserver(() => window.__vcLive.push(live.textContent)).observe(live, { childList: true, characterData: true, subtree: true })
		})
		await page.clock.fastForward(5000) // crosses the period boundary once
		const liveChanges = await page.evaluate(() => window.__vcLive)
		expect(liveChanges).toHaveLength(1)

		// +30 s skew: the code equals the t+30 vector.
		await detail.locator('summary').filter({ hasText: 'Clock skew' }).click()
		const skewInput = detail.getByLabel('Seconds offset (-300 to 300)')
		await skewInput.fill('30')
		await detail.getByRole('button', { name: 'Apply' }).click()
		await expect(code).toHaveText(await codeAt(30))
		expect(await page.evaluate(() => localStorage.getItem('vaultcheck.totp_offset_seconds'))).toBe('30')

		// Out of range is rejected and changes nothing.
		const before = await code.textContent()
		await skewInput.fill('999')
		await detail.getByRole('button', { name: 'Apply' }).click()
		await expect(detail.getByText('Enter a whole number of seconds between -300 and 300.')).toBeVisible()
		await expect(code).toHaveText(before)

		// Reset restores the unshifted vector.
		await detail.getByRole('button', { name: 'Reset' }).click()
		await expect(code).toHaveText(await codeAt(0))
		expect(await page.evaluate(() => localStorage.getItem('vaultcheck.totp_offset_seconds'))).toBeNull()
	})
})
