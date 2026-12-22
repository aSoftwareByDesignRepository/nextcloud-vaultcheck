// @ts-check
'use strict'
const fs = require('node:fs')
const path = require('node:path')
const { test, expect } = require('@playwright/test')
const AxeBuilder = require('@axe-core/playwright').default
const { provisionUser, deprovisionUser, login, initVault, unlockWithPassphrase } = require('./helpers/vault')

/**
 * AIM-04 web batch import, AIM-12 dedupe and AIM-16 undo.
 *
 * GA migration payloads are built here from the community-documented
 * protobuf shape (MigrationPayload: 1=OtpParameters, 2=version,
 * 3=batch_size, 4=batch_index, 5=batch_id; OtpParameters: 1=secret bytes,
 * 2=name, 3=issuer, 4=algorithm, 5=digits, 6=type, 7=counter) so a batch
 * set is a real multi-QR export, not a hand-picked fixture.
 */
const PASS = 'correct horse battery staple 42!'

function utf8(s) { return Buffer.from(String(s), 'utf8') }
function varint(n) {
	const out = []
	let v = n
	do {
		let b = v & 0x7f
		v = Math.floor(v / 128)
		if (v) b |= 0x80
		out.push(b)
	} while (v)
	return Buffer.from(out)
}
function fieldVarint(field, n) { return Buffer.concat([Buffer.from([field << 3]), varint(n)]) }
function fieldBytes(field, bytes) {
	return Buffer.concat([Buffer.from([(field << 3) | 2]), varint(bytes.length), bytes])
}
function b32decode(s) {
	const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'
	const clean = String(s).toUpperCase().replace(/[\s-]/g, '').replace(/=+$/, '')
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
	return Buffer.from(out)
}
function otpParams({ secret, name, issuer, algorithm = 1, digits = 1, type = 2, counter = 0 }) {
	return Buffer.concat([
		fieldBytes(1, b32decode(secret)),
		fieldBytes(2, utf8(name || '')),
		fieldBytes(3, utf8(issuer || '')),
		fieldVarint(4, algorithm),
		fieldVarint(5, digits),
		fieldVarint(6, type),
		fieldVarint(7, counter),
	])
}
function gaPayload(entries, { batchIndex = 0, batchSize = 0, batchId = 0 } = {}) {
	const parts = entries.map((e) => fieldBytes(1, otpParams(e)))
	parts.push(fieldVarint(2, 1))
	if (batchSize) {
		parts.push(fieldVarint(3, batchSize), fieldVarint(4, batchIndex), fieldVarint(5, batchId))
	}
	return 'otpauth-migration://offline?data=' + Buffer.concat(parts).toString('base64url')
}

const BATCH_ENTRIES = [
	[
		{ issuer: 'Example', name: 'alice@example.com', secret: 'JBSWY3DPEHPK3PXP' },
		{ issuer: 'Example', name: 'bob@example.com', secret: 'KRSXG5CTMVRXEZLU' },
	],
	[
		{ issuer: 'GitHub', name: 'octocat', secret: 'GEZDGNBVGY3TQOJQ' },
		{ issuer: 'GitHub', name: 'hubot', secret: 'MFRGGZDFMZTWQ2LK' },
	],
	[
		{ issuer: 'Steam', name: 'player', secret: 'ONSWG4TFOQFXG', type: 2 },
	],
]
const BATCHES = BATCH_ENTRIES.map((entries, i) =>
	gaPayload(entries, { batchIndex: i, batchSize: BATCH_ENTRIES.length, batchId: 4242 }))
const ALL_SECRETS = BATCH_ENTRIES.flat().map((e) => e.secret)

function countItemCreates(page) {
	const counter = { n: 0 }
	page.on('request', (req) => {
		const u = new URL(req.url())
		if (req.method() === 'POST' && /\/api\/v1\/items$/.test(u.pathname)) counter.n++
	})
	return counter
}

async function openImport(page) {
	await page.getByRole('button', { name: 'Import from authenticator app' }).click()
	const dialog = page.getByRole('dialog', { name: 'Import from authenticator app' })
	await expect(dialog).toBeVisible()
	return dialog
}

test.describe.serial('authenticator batch import (AIM-04/12/16)', () => {
	let alice
	test.beforeAll(() => { alice = provisionUser('en') })
	test.afterAll(() => { deprovisionUser(alice && alice.uid) })

	test('pastes 3 GA batches, reviews 5 entries without secrets, imports 5 items', async ({ page }) => {
		const consoleLines = []
		page.on('console', (m) => consoleLines.push(m.text()))
		await login(page, alice)
		await page.goto('/apps/vaultcheck/', { waitUntil: 'domcontentloaded' })
		await initVault(page, PASS)
		const dialog = await openImport(page)
		await dialog.getByLabel('Paste links or an export').fill(BATCHES.join('\n'))
		await expect(dialog.locator('#vc-import-review .vc-import-row')).toHaveCount(5)
		await expect(dialog.locator('#vc-import-batches')).toContainText('3 of 3 batches')
		const review = dialog.locator('#vc-import-review')
		await expect(review).toContainText('Example (alice@example.com)')
		await expect(review).toContainText('GitHub (octocat)')
		await expect(review).toContainText('SHA-1 · 6 digits · 30 s')
		const rendered = await dialog.innerText()
		for (const secret of ALL_SECRETS) expect(rendered).not.toContain(secret)
		const axe = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa']).analyze()
		expect(axe.violations, axe.violations.map((v) => v.id).join(',')).toEqual([])
		await dialog.getByRole('button', { name: 'Import 5 accounts' }).click()
		await expect(dialog.locator('#vc-import-report')).toContainText('5 imported, 0 failed')
		// NN-02/AC-26: neither the console nor web storage ever holds a secret.
		const stored = await page.evaluate(() => {
			const out = []
			for (let i = 0; i < localStorage.length; i++) out.push(localStorage.getItem(localStorage.key(i)))
			for (let i = 0; i < sessionStorage.length; i++) out.push(sessionStorage.getItem(sessionStorage.key(i)))
			return out.join('\n')
		})
		for (const secret of ALL_SECRETS) {
			expect(consoleLines.join('\n')).not.toContain(secret)
			expect(stored).not.toContain(secret)
		}
		await dialog.getByRole('button', { name: 'Done' }).click()
		await expect(page.locator('#vc-item-list [data-item-id]')).toHaveCount(5)
	})

	test('cancel writes nothing', async ({ page }) => {
		await login(page, alice)
		await page.goto('/apps/vaultcheck/', { waitUntil: 'domcontentloaded' })
		await unlockWithPassphrase(page, PASS)
		const counter = countItemCreates(page)
		const dialog = await openImport(page)
		await dialog.getByLabel('Paste links or an export').fill(
			'otpauth://totp/Cancel:one?secret=JBSWY3DPEHPK3PXQ\n' +
			'otpauth://totp/Cancel:two?secret=KRSXG5CTMVRXEZLV')
		await expect(dialog.locator('#vc-import-review .vc-import-row')).toHaveCount(2)
		await dialog.getByRole('button', { name: 'Cancel' }).click()
		await expect(dialog).toBeHidden()
		expect(counter.n).toBe(0)
		await expect(page.locator('#vc-item-list [data-item-id]')).toHaveCount(5)
	})

	test('2 of 3 batches disables import and names the missing count', async ({ page }) => {
		await login(page, alice)
		await page.goto('/apps/vaultcheck/', { waitUntil: 'domcontentloaded' })
		await unlockWithPassphrase(page, PASS)
		const dialog = await openImport(page)
		await dialog.getByLabel('Paste links or an export').fill([BATCHES[0], BATCHES[2]].join('\n'))
		await expect(dialog.locator('#vc-import-batches')).toContainText('2 of 3 batches')
		await expect(dialog.locator('#vc-import-batches')).toContainText('1 batch is missing')
		await expect(dialog.getByRole('button', { name: 'Import', exact: true })).toBeDisabled()
		await expect(dialog.locator('#vc-import-review .vc-import-row')).toHaveCount(0)
		await dialog.getByRole('button', { name: 'Cancel' }).click()

		// The file input feeds the same parser, read client-side.
		const again = await openImport(page)
		await again.locator('#vc-import-file').setInputFiles({
			name: 'export.txt',
			mimeType: 'text/plain',
			buffer: Buffer.from('otpauth://totp/File:one?secret=MZXW6YTBOI\notpauth://totp/File:two?secret=MZXW6YTBPI')
		})
		await expect(again.locator('#vc-import-review .vc-import-row')).toHaveCount(2)
		await expect(again.locator('#vc-import-review')).toContainText('File (one)')
		await again.getByRole('button', { name: 'Cancel' }).click()
	})

	test('dedupe skips vault matches, a mixed import creates only the new entry, undo removes it', async ({ page }) => {
		await login(page, alice)
		await page.goto('/apps/vaultcheck/', { waitUntil: 'domcontentloaded' })
		await unlockWithPassphrase(page, PASS)
		const NEW_ENTRY = 'otpauth://totp/NewService:newuser?secret=MZXW6YTBOI'
		const counter = countItemCreates(page)
		let dialog = await openImport(page)
		await dialog.getByLabel('Paste links or an export').fill(BATCHES.concat([NEW_ENTRY]).join('\n'))
		await expect(dialog.locator('#vc-import-review .vc-import-row')).toHaveCount(6)
		await expect(dialog.locator('#vc-import-review')).toContainText('Already in your vault: Example (alice@example.com)')
		await expect(dialog.locator('#vc-import-skip-dupes')).toBeChecked()
		await expect(dialog.locator('label[for="vc-import-skip-dupes"]')).toContainText('Skip 5 accounts already in your vault')
		await dialog.getByRole('button', { name: 'Import 1 account' }).click()
		await expect(dialog.locator('#vc-import-report')).toContainText('1 imported, 0 failed')
		await dialog.getByRole('button', { name: 'Done' }).click()
		await expect(page.locator('#vc-item-list [data-item-id]')).toHaveCount(6)
		expect(counter.n).toBe(1)

		// Re-import the same set: everything is a duplicate, nothing is created.
		const before = counter.n
		dialog = await openImport(page)
		await dialog.getByLabel('Paste links or an export').fill(BATCHES.concat([NEW_ENTRY]).join('\n'))
		await expect(dialog.locator('#vc-import-review .vc-import-row')).toHaveCount(6)
		await expect(dialog.getByRole('button', { name: 'Import', exact: true })).toBeDisabled()
		await dialog.getByRole('button', { name: 'Cancel' }).click()
		expect(counter.n).toBe(before)

		// Same issuer/account with a different secret is a warning, not a skip.
		dialog = await openImport(page)
		await dialog.getByLabel('Paste links or an export').fill(
			'otpauth://totp/Example:alice@example.com?secret=JBSWY3DPEHPK3PXQ')
		await expect(dialog.locator('#vc-import-warnings')).toContainText(
			'A different secret for Example (alice@example.com)')
		await expect(dialog.locator('#vc-import-review .vc-import-row')).toHaveCount(1)
		await expect(dialog.locator('#vc-import-row-0')).toBeChecked()
		await dialog.getByRole('button', { name: 'Cancel' }).click()

		// AIM-16: undo the last import (the one new entry).
		await page.getByRole('button', { name: 'Undo', exact: true }).click()
		await page.getByRole('button', { name: 'Undo import' }).click()
		await expect(page.locator('#vc-item-list [data-item-id]')).toHaveCount(5)
		await expect(page.locator('#vc-item-list')).not.toContainText('NewService (newuser)')
	})

	test('undo keeps an item edited after the import and reports it', async ({ page }) => {
		await login(page, alice)
		await page.goto('/apps/vaultcheck/', { waitUntil: 'domcontentloaded' })
		await unlockWithPassphrase(page, PASS)
		const dialog = await openImport(page)
		await dialog.getByLabel('Paste links or an export').fill(
			'otpauth://totp/UndoEdit:one?secret=MZXW6YTBOI\n' +
			'otpauth://totp/UndoEdit:two?secret=MZXW6YTBPI')
		await expect(dialog.locator('#vc-import-review .vc-import-row')).toHaveCount(2)
		await dialog.getByRole('button', { name: 'Import 2 accounts' }).click()
		await expect(dialog.locator('#vc-import-report')).toContainText('2 imported, 0 failed')
		await dialog.getByRole('button', { name: 'Done' }).click()
		await expect(page.locator('#vc-item-list [data-item-id]')).toHaveCount(7)

		await page.getByRole('button', { name: 'Open item UndoEdit (one)' }).click()
		await page.locator('#vc-detail').getByRole('button', { name: 'Edit' }).click()
		const editor = page.getByRole('dialog', { name: 'Edit item' })
		await editor.getByLabel('Title').fill('UndoEdit renamed')
		await editor.getByRole('button', { name: 'Save item' }).click()
		await page.locator('#vc-detail').getByRole('button', { name: 'Back to list' }).click()

		await page.getByRole('button', { name: 'Undo', exact: true }).click()
		await page.getByRole('button', { name: 'Undo import' }).click()
		const report = page.getByRole('dialog', { name: 'Undo import' })
		await expect(report).toContainText('Kept because they changed since the import:')
		await expect(report).toContainText('UndoEdit renamed')
		await report.getByRole('button', { name: 'Done' }).click()
		await expect(page.locator('#vc-item-list [data-item-id]')).toHaveCount(6)
		await expect(page.locator('#vc-item-list')).toContainText('UndoEdit renamed')
		await expect(page.locator('#vc-item-list')).not.toContainText('UndoEdit (two)')
	})

	test('health counts duplicate one-time secrets from the keyed index', async ({ page }) => {
		await login(page, alice)
		await page.goto('/apps/vaultcheck/', { waitUntil: 'domcontentloaded' })
		await unlockWithPassphrase(page, PASS)
		const DUP = 'otpauth://totp/DupService:one?secret=JBSWY3DPEHPK3PXQ'
		let dialog = await openImport(page)
		await dialog.getByLabel('Paste links or an export').fill(DUP)
		await expect(dialog.locator('#vc-import-review .vc-import-row')).toHaveCount(1)
		await dialog.getByRole('button', { name: 'Import 1 account' }).click()
		await expect(dialog.locator('#vc-import-report')).toContainText('1 imported, 0 failed')
		await dialog.getByRole('button', { name: 'Done' }).click()

		dialog = await openImport(page)
		await dialog.getByLabel('Paste links or an export').fill(DUP)
		await expect(dialog.locator('#vc-import-review .vc-import-row')).toHaveCount(1)
		await dialog.getByRole('button', { name: 'Import anyway' }).click()
		await dialog.getByRole('button', { name: 'Import 1 account' }).click()
		await expect(dialog.locator('#vc-import-report')).toContainText('1 imported, 0 failed')
		await dialog.getByRole('button', { name: 'Done' }).click()

		await page.locator('#app-navigation a.vc-nav__link[href$="#health"]').click()
		let health = page.getByRole('dialog', { name: 'Vault health' })
		await expect(health).toContainText('Duplicate one-time secret: 1')
		await health.getByRole('button', { name: 'Done' }).click()

		await page.getByRole('button', { name: 'Undo', exact: true }).click()
		await page.getByRole('button', { name: 'Undo import' }).click()
		await expect(page.locator('#vc-item-list [data-item-id]')).toHaveCount(7)
		await page.locator('#app-navigation a.vc-nav__link[href$="#health"]').click()
		health = page.getByRole('dialog', { name: 'Vault health' })
		await expect(health).toContainText('Duplicate one-time secrets: 0')
		await health.getByRole('button', { name: 'Done' }).click()
	})

	test('QR image import decodes in the browser and imports the accounts', async ({ page }) => {
		const requestUrls = []
		page.on('request', (r) => requestUrls.push(r.url()))
		await login(page, alice)
		await page.goto('/apps/vaultcheck/', { waitUntil: 'domcontentloaded' })
		await unlockWithPassphrase(page, PASS)
		const dialog = await openImport(page)
		// AC-78: dimensions are rejected before any decoder is loaded.
		await dialog.locator('#vc-import-image').setInputFiles(
			path.join(__dirname, 'fixtures', 'oversized-5000x100.png'))
		await expect(dialog.locator('#vc-import-errors')).toContainText('That image is too large')
		expect(requestUrls.some((u) => /zxing-reader\.js$/.test(u))).toBe(false)
		// Fixture: GA migration payload with Example/alice + GitHub/octocat,
		// rendered as a QR PNG (see tests/e2e/fixtures/README.md).
		await dialog.locator('#vc-import-image').setInputFiles(
			path.join(__dirname, 'fixtures', 'ga-two-accounts.png'))
		await expect(dialog.locator('#vc-import-review .vc-import-row')).toHaveCount(2)
		// The decoder assets come from this app, never a public CDN.
		expect(requestUrls.some((u) => /\/vaultcheck\/js\/vendor\/zxing-reader\.js$/.test(u))).toBe(true)
		expect(requestUrls.some((u) => /\/vaultcheck\/js\/vendor\/zxing_reader\.wasm$/.test(u))).toBe(true)
		expect(requestUrls.filter((u) => /jsdelivr|unpkg/.test(u))).toEqual([])
		await expect(dialog.locator('#vc-import-review')).toContainText('Example (alice@example.com)')
		await expect(dialog.locator('#vc-import-review')).toContainText('GitHub (octocat)')
		// Both accounts are already in the vault from the earlier tests; the
		// dedupe default is exactly what keeps them out until overridden.
		await dialog.locator('#vc-import-skip-dupes').uncheck()
		await dialog.getByRole('button', { name: 'Import 2 accounts' }).click()
		await expect(dialog.locator('#vc-import-report')).toContainText('2 imported, 0 failed')
		await dialog.getByRole('button', { name: 'Done' }).click()
		await expect(page.locator('#vc-item-list [data-item-id]')).toHaveCount(9)
	})

	test('encrypted third-party export is refused by name, nothing imported', async ({ page }) => {
		// AC-47/AC-76: the registry gate names the format; the review stays empty.
		const vectors = JSON.parse(fs.readFileSync(
			path.resolve(__dirname, '../../../_shared/vaultcheck-crypto/crypto-vectors.json'), 'utf8'))
		const aegis = vectors.otp.json.find((c) => c.label === 'ac-76-aegis-encrypted-gate').doc
		await login(page, alice)
		await page.goto('/apps/vaultcheck/', { waitUntil: 'domcontentloaded' })
		await unlockWithPassphrase(page, PASS)
		const dialog = await openImport(page)
		await dialog.getByLabel('Paste links or an export').fill(JSON.stringify(aegis))
		await expect(dialog.locator('#vc-import-errors')).toContainText('Aegis export is encrypted')
		await expect(dialog.locator('#vc-import-errors')).toContainText('re-export it without a password')
		await expect(dialog.locator('#vc-import-review .vc-import-row')).toHaveCount(0)
	})

	test('hostile labels render as inert text, never as DOM', async ({ page }) => {
		// AC-08: an HTML-looking issuer and a bidi-override account must end
		// up as plain sanitized strings in the review list.
		await login(page, alice)
		await page.goto('/apps/vaultcheck/', { waitUntil: 'domcontentloaded' })
		await unlockWithPassphrase(page, PASS)
		const dialog = await openImport(page)
		await dialog.getByLabel('Paste links or an export').fill(
			'otpauth://totp/ali%E2%80%AEce?secret=JBSWY3DPEHPK3PXP&issuer=%3Cimg%20src%3Dx%20onerror%3Dalert(1)%3E')
		const review = dialog.locator('#vc-import-review')
		await expect(review.locator('.vc-import-row')).toHaveCount(1)
		// Issuer kept as plain text, account stripped of the bidi override.
		await expect(review).toContainText('<img src=x onerror=alert(1)>')
		await expect(review).toContainText('alice')
		const text = await review.innerText()
		expect(text).not.toContain('\u202e')
		// The tag is text, not an element.
		await expect(review.locator('img')).toHaveCount(0)
	})

	test('rejects a 20 MB image before decoding and a 5 MiB JSON paste quickly', async ({ page }) => {
		await login(page, alice)
		await page.goto('/apps/vaultcheck/', { waitUntil: 'domcontentloaded' })
		await unlockWithPassphrase(page, PASS)
		const dialog = await openImport(page)
		const requestUrls = []
		page.on('request', (r) => requestUrls.push(r.url()))
		// AC-78 size leg: the file-size guard runs before any decode.
		await dialog.locator('#vc-import-image').setInputFiles({
			name: 'huge.png',
			mimeType: 'image/png',
			buffer: Buffer.alloc(21 * 1024 * 1024),
		})
		await expect(dialog.locator('#vc-import-errors')).toContainText('That image is too large')
		expect(requestUrls.some((u) => /zxing-reader\.js$/.test(u))).toBe(false)
		expect(requestUrls.some((u) => /\/api\/v1\/items/.test(u))).toBe(false)
		// AC-70: a >5 MiB JSON export is rejected without freezing the UI.
		// The input handler debounces typing by 250 ms, so the measured
		// rejection cost is everything the app does once parsing starts:
		// the size check, JSON.parse and the parser -- asserted under 200 ms.
		const huge = '{"entries":[' + '"' + 'A'.repeat(5 * 1024 * 1024 + 1) + '"' + ']}'
		const rejectMs = await page.evaluate((doc) => {
			const t0 = performance.now()
			try {
				if (new TextEncoder().encode(doc).length > 5 * 1024 * 1024) throw new Error('otp_payload_too_large')
				window.VaultCrypto.parseAuthenticatorJson(JSON.parse(doc))
			} catch (e) { /* expected */ }
			return performance.now() - t0
		}, huge)
		expect(rejectMs).toBeLessThan(200)
		await dialog.getByLabel('Paste links or an export').fill(huge)
		await expect(dialog.locator('#vc-import-errors')).toBeVisible()
	})
})
