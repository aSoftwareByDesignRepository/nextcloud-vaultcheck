// @ts-check
'use strict'
const { test, expect } = require('@playwright/test')
const { provisionUser, deprovisionUser, login, initVault, unlockWithPassphrase } = require('./helpers/vault')

/**
 * AIM-07 / AC-20 / AC-39 / AC-40 / NN-05: editing an item must never rewrite
 * its stored OTP parameters. An imported SHA-1/8-digit/60 s entry is seeded
 * through the app's own crypto (the only way to obtain non-default metadata
 * before the paste parser exists), then edited through the real editor and
 * read back from the server: metadata must be byte-identical.
 */
const PASS = 'correct horse battery staple 42!'
const SECRET = 'JBSWY3DPEHPK3PXP'
const META = { algo: 'sha1', digits: 8, period: 60 }

test.describe.serial('OTP metadata round-trip', () => {
	let alice
	test.beforeAll(() => { alice = provisionUser('en') })
	test.afterAll(() => { deprovisionUser(alice && alice.uid) })

	// Runs in the page: recover the VMK from the vault blob with the user's
	// passphrase, then seed (or read back) an item through the same crypto
	// the app uses. The VMK is wiped before returning.
	const seedItem = (page, meta) => page.evaluate(async ({ pass, secret, meta }) => {
		const VC = window.VaultCrypto
		const headers = { requesttoken: window.OC.requestToken, Accept: 'application/json', 'Content-Type': 'application/json' }
		const blobRes = await fetch('/apps/vaultcheck/api/v1/vault', { headers, credentials: 'same-origin' })
		const blob = await blobRes.json()
		const unlocked = await VC.unlockVault(blob, pass)
		if (!unlocked || !unlocked.vmk) throw new Error('could not unlock vault for seeding')
		const itemId = crypto.randomUUID()
		const plain = {
			schema: 1, type: 'login', title: 'OTP metadata fixture',
			username: '', password: '', notes: '',
			totp: { secret, ...meta },
		}
		const env = await VC.encryptItem(JSON.stringify(plain), unlocked.vmk, itemId, 1)
		const res = await fetch('/apps/vaultcheck/api/v1/items', {
			method: 'POST', headers, credentials: 'same-origin',
			body: JSON.stringify({ item_id: itemId, ciphertext: env.ciphertext, wrapped_cek: env.wrappedCek }),
		})
		VC.wipe(unlocked.vmk)
		if (unlocked.secretKey) VC.wipe(unlocked.secretKey)
		if (!res.ok) throw new Error('seed item failed: HTTP ' + res.status)
		return itemId
	}, { pass: PASS, secret: SECRET, meta })

	const readItemTotp = (page, itemId) => page.evaluate(async ({ pass, itemId }) => {
		const VC = window.VaultCrypto
		const headers = { requesttoken: window.OC.requestToken, Accept: 'application/json' }
		const blob = await (await fetch('/apps/vaultcheck/api/v1/vault', { headers, credentials: 'same-origin' })).json()
		const unlocked = await VC.unlockVault(blob, pass)
		if (!unlocked || !unlocked.vmk) throw new Error('could not unlock vault for reading')
		const idx = await (await fetch('/apps/vaultcheck/api/v1/items', { headers, credentials: 'same-origin' })).json()
		const row = (idx.items || []).find((r) => r.item_id === itemId)
		if (!row) throw new Error('item vanished from the server index')
		const pt = await VC.decryptItem(row.ciphertext, row.wrapped_cek, unlocked.vmk, itemId, row.version)
		VC.wipe(unlocked.vmk)
		if (unlocked.secretKey) VC.wipe(unlocked.secretKey)
		return pt ? JSON.parse(pt) : null
	}, { pass: PASS, itemId })

	test('SHA-1/8/60 survives a title edit; detail shows parameters, not the secret', async ({ page }) => {
		await login(page, alice)
		await page.goto('/apps/vaultcheck/', { waitUntil: 'domcontentloaded' })
		await initVault(page, PASS)
		const itemId = await seedItem(page, META)
		await page.reload({ waitUntil: 'domcontentloaded' })
		await unlockWithPassphrase(page, PASS)

		await page.getByRole('button', { name: /OTP metadata fixture/ }).click()
		const detail = page.getByRole('dialog')
		await expect(detail).toBeVisible()
		// AC-39: parameters visible, secret never.
		await expect(detail.getByText('SHA-1 · 8 digits · 60 s')).toBeVisible()
		await expect(detail.getByText(SECRET)).toHaveCount(0)
		// AC-40: login item with empty credentials renders a changing 8-digit code.
		const code = detail.locator('.vc-totp__code')
		await expect(code).toHaveText(/^\d{8}$/)

		await page.getByRole('button', { name: 'Edit', exact: true }).click()
		const editor = page.getByRole('dialog', { name: 'Edit item' })
		await expect(editor).toBeVisible()
		await page.getByLabel('Title').fill('OTP metadata fixture renamed')
		await page.getByRole('button', { name: 'Save item' }).click()
		await expect(editor).toBeHidden()

		const saved = await readItemTotp(page, itemId)
		expect(saved.title).toBe('OTP metadata fixture renamed')
		expect(saved.totp).toEqual({ secret: SECRET, ...META })
	})
})
