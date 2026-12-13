// @ts-check
'use strict'
const { test, expect } = require('@playwright/test')
const { provisionUser, deprovisionUser, login, initVault, unlockWithPassphrase, lockVault } = require('./helpers/vault')

/**
 * SEC-B03: tab hidden >60s locks the vault on return; a quick hide/show
 * must not lock. The app logic is Date.now()-based (visibilitychange
 * handler), so the probe advances the clock deterministically — no
 * real-time sleeps.
 */
const passphrase = 'security lock vault passphrase 42!'

test.describe.serial('SEC-B03 visibility lock', () => {
	let user

	test.beforeAll(() => { user = provisionUser('en') })
	test.afterAll(() => deprovisionUser(user && user.uid))

	test.beforeEach(async ({ page }) => {
		await login(page, user)
		await page.goto('/apps/vaultcheck/', { waitUntil: 'domcontentloaded' })
	})

	test('hidden >60s locks on visible; quick hide does not', async ({ page }) => {
		await initVault(page, passphrase)
		const vaultHeading = page.locator('#vc-vault').getByRole('heading', { name: 'My Vault' })
		await expect(vaultHeading).toBeVisible()

		// quick hide/show: stays unlocked
		await page.evaluate(() => {
			Object.defineProperty(document, 'hidden', { value: true, configurable: true })
			document.dispatchEvent(new Event('visibilitychange'))
			Object.defineProperty(document, 'hidden', { value: false, configurable: true })
			document.dispatchEvent(new Event('visibilitychange'))
		})
		await expect(vaultHeading).toBeVisible()

		// hidden with clock advanced 61s: locks on visible
		await page.evaluate(() => {
			Object.defineProperty(document, 'hidden', { value: true, configurable: true })
			document.dispatchEvent(new Event('visibilitychange'))
			const real = Date.now
			Date.now = () => real() + 61_000
			Object.defineProperty(document, 'hidden', { value: false, configurable: true })
			document.dispatchEvent(new Event('visibilitychange'))
			Date.now = real
		})
		await expect(page.getByLabel('Vault passphrase')).toBeVisible({ timeout: 15000 })
	})

	test('passphrase rotation: change, old passphrase rejected, new unlocks (VC-01)', async ({ page }) => {
		const next = 'rotated vault passphrase 99!'
		await unlockWithPassphrase(page, passphrase)
		await page.getByRole('button', { name: 'Change passphrase' }).click()
		await page.getByLabel('Current passphrase').fill(passphrase)
		await page.getByLabel('New passphrase', { exact: true }).fill(next)
		await page.getByLabel('Repeat new passphrase').fill(next)
		await page.getByRole('button', { name: 'Save', exact: true }).click()
		await expect(page.getByRole('dialog', { name: 'Change passphrase' })).toBeHidden()

		await lockVault(page)
		await page.getByLabel('Vault passphrase').fill(passphrase)
		await page.getByRole('button', { name: 'Unlock', exact: true }).click()
		await expect(page.locator('#vc-toasts').getByRole('alert')).toContainText('Wrong passphrase or corrupted vault')

		await unlockWithPassphrase(page, next)
	})
})
