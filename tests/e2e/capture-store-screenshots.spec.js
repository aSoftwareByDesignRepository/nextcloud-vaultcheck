// @ts-check
'use strict'
const { test, expect } = require('@playwright/test')
const fs = require('fs')
const path = require('path')
const { provisionUser, deprovisionUser, login, initVault, LABELS } = require('./helpers/vault')

/**
 * App Store screenshot capture for VaultCheck (vaultcheck).
 * 1920×1040 canvas (chromium-store project), EN only — mirrored to
 * screenshots/appstore/0N.png which info.xml advertises.
 *
 * Shots:
 *   01 Create-vault onboarding screen
 *   02 Recovery key screen (zero-knowledge story)
 *   03 Vault list with seeded items + filter panel
 *   04 Item detail dialog (login with live TOTP)
 *   05 New-item picker card grid
 *   06 Item editor (login form)
 *
 * Run from the app dir:
 *   npx playwright test -c tests/e2e/playwright.config.js --project=chromium-store tests/e2e/capture-store-screenshots.spec.js
 */

const PASS = 'correct horse battery staple 42!'
const OUT = path.resolve(__dirname, '..', '..', 'screenshots')

const SEED_ITEMS = [
	{ schema: 1, type: 'login', title: 'GitHub — ci-deploy', username: 'ci-deploy', password: 's3cr3t!gh', website: 'https://github.com', totp: { secret: 'JBSWY3DPEHPK3PXP' } },
	{ schema: 1, type: 'login', title: 'Nextcloud Admin', username: 'admin', password: 'nc-admin-2026', website: 'https://cloud.internal' },
	{ schema: 1, type: 'card', title: 'Corporate card', holder: 'A. Mäule', number: '4242 4242 4242 4242', expiry: '12/28', cvv: '314' },
	{ schema: 1, type: 'note', title: 'Wi-Fi guest passphrase', body: 'Guest network: SbD-Gast\nPassphrase: winter-river-42' },
	{ schema: 1, type: 'identity', title: 'Office admin contact', full_name: 'Alexander Mäule', email: 'info@software-by-design.de', phone: '+49 4621 000000' },
	{ schema: 1, type: 'sshkey', title: 'Production deploy key', public_key: 'ssh-ed25519 AAAAC3NzaC… deploy@prod', private_key: '••••••••' },
	{ schema: 1, type: 'env', title: 'staging.env', vars: [{ k: 'DATABASE_URL', v: 'postgres://db.internal:5432/app' }, { k: 'CACHE_HOST', v: 'redis.internal' }] },
]

async function shot(page, name) {
	fs.mkdirSync(OUT, { recursive: true })
	await page.screenshot({ path: path.join(OUT, name), fullPage: false })
	console.log(`  ✓ ${name}`)
}

test.describe('App Store screenshots', () => {
	let alice
	test.beforeAll(() => { alice = provisionUser('en') })
	test.afterAll(() => { deprovisionUser(alice && alice.uid) })

	test('capture store screenshots', async ({ page }) => {
		await login(page, alice)

		// 01 — Create-vault onboarding (first visit, no vault yet)
		await page.goto('/apps/vaultcheck/', { waitUntil: 'domcontentloaded' })
		await expect(page.getByRole('heading', { name: LABELS.en.createHeading })).toBeVisible()
		await shot(page, '01-create-vault.png')

		// 02 — Recovery key screen mid-init (stop before confirming)
		const L = LABELS.en
		await page.getByLabel(L.passphrase, { exact: true }).fill(PASS)
		await page.getByLabel(L.repeatPassphrase).fill(PASS)
		await page.getByRole('button', { name: L.createButton }).click()
		await expect(page.getByRole('heading', { name: L.recoveryHeading })).toBeVisible()
		await shot(page, '02-recovery-key.png')

		// Finish init (re-type the requested group)
		const groups = (await page.locator('.vc-recovery__group-value').allInnerTexts()).map(t => t.trim())
		const labelText = await page.locator('#vc-recovery-confirm-label').innerText()
		const num = Number(labelText.match(/(\d+)/)[1])
		await page.getByLabel(L.groupLabel).fill(groups[num - 1])
		await page.getByRole('button', { name: L.recoveryDone }).click()
		await expect(page.locator('#vc-vault')).toBeVisible()
		await expect(page.getByRole('button', { name: L.lock })).toBeVisible()

		// Seed items through the live API (client-side encrypted, same as UI)
		const seeded = await page.evaluate(async ({ items }) => {
			const VC = window.VaultCrypto
			const rt = window.OC.requestToken
			const base = '/apps/vaultcheck/api/v1'
			const blob = await (await fetch(base + '/vault', { headers: { Accept: 'application/json', requesttoken: rt }, credentials: 'same-origin' })).json()
			const res = await VC.unlockVault(blob, 'correct horse battery staple 42!')
			const uuid = () => 'xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx'.replace(/[xy]/g, c => {
				const r = Math.random() * 16 | 0; return (c === 'x' ? r : (r & 0x3 | 0x8)).toString(16)
			})
			let ok = 0
			for (const pt of items) {
				const iid = uuid()
				const enc = await VC.encryptItem(JSON.stringify(pt), res.vmk, iid, 1)
				const resp = await fetch(base + '/items', {
					method: 'POST', credentials: 'same-origin',
					headers: { 'Content-Type': 'application/json', Accept: 'application/json', requesttoken: rt },
					body: JSON.stringify({ item_id: iid, ciphertext: enc.ciphertext, wrapped_cek: enc.wrappedCek }),
				})
				if (resp.ok) ok++
			}
			return ok
		}, { items: SEED_ITEMS })
		expect(seeded).toBe(SEED_ITEMS.length)

		// 03 — Vault list with seeded items + filter panel
		await page.reload({ waitUntil: 'domcontentloaded' })
		await page.getByLabel(L.vaultPassphrase).fill(PASS)
		await page.getByRole('button', { name: L.unlock, exact: true }).click()
		await expect(page.locator('#vc-vault')).toBeVisible()
		await expect(page.getByRole('button', { name: L.lock })).toBeVisible()
		await expect(page.locator('#vc-item-list [data-vc-id], #vc-item-list .vc-item-row').first()).toBeVisible({ timeout: 20_000 })
		// Pass-24: the filter panel is visible by default above the list.
		await expect(page.locator('#vc-filter-panel')).toBeVisible()
		await page.locator('#vc-item-list').scrollIntoViewIfNeeded()
		await page.waitForTimeout(800)
		await shot(page, '03-vault-list.png')

		// 04 — Item detail dialog (first login item, shows live TOTP)
		await page.locator('#vc-item-list [data-vc-id], #vc-item-list .vc-item-row').first().click()
		await expect(page.locator('#vc-detail .vc-totp__code, #vc-detail .vc-detail, #vc-detail-body').first()).toBeVisible({ timeout: 15_000 })
		await page.waitForTimeout(600)
		await shot(page, '04-item-detail.png')
		// The detail dialog is modal — close it before the New item CTA.
		await page.keyboard.press('Escape')
		await expect(page.locator('dialog[open]')).toHaveCount(0)

		// 05 — New-item picker card grid
		await page.getByRole('button', { name: /new item|add item/i }).first().click() // i18n: fixture user/page locale is explicitly pinned for this copy-contract assertion
		await page.waitForSelector('.vc-type-card, dialog[open]', { timeout: 15_000 })
		await page.waitForTimeout(500)
		await shot(page, '05-new-item-picker.png')

		// 06 — Item editor (login card)
		await page.getByRole('button', { name: 'Login', exact: true }).click()
		await page.waitForSelector('#vc-ed-title', { timeout: 15_000 })
		await page.waitForTimeout(500)
		await shot(page, '06-item-editor.png')

		// Mirror to screenshots/appstore/0N.png (info.xml advertises these)
		const appstore = path.join(OUT, 'appstore')
		fs.mkdirSync(appstore, { recursive: true })
		const names = [
			'01-create-vault.png', '02-recovery-key.png', '03-vault-list.png',
			'04-item-detail.png', '05-new-item-picker.png', '06-item-editor.png',
		]
		for (const [i, name] of names.entries()) {
			const target = path.join(appstore, `0${i + 1}.png`)
			fs.copyFileSync(path.join(OUT, name), target)
			expect(fs.statSync(target).size).toBeGreaterThan(20_000)
		}
	})
})
