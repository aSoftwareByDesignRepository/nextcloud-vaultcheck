// @ts-check
'use strict'
const { test, expect } = require('@playwright/test')
const { provisionUser, deprovisionUser, login, initVault, unlockWithPassphrase, lockVault } = require('./helpers/vault')

/**
 * VC-03 slice-1 happy path (serial — one vault lifecycle):
 * init ceremony (OC-1) → create login (CSPRNG generate, copy-without-reveal,
 * TOTP) → edit → wrong-passphrase sentence (never a raw code) → unlock →
 * recovery-key unlock → VC-16 search filter → delete.
 */
test.describe.serial('vault lifecycle', () => {
	const passphrase = 'correct horse battery staple 42!'
	let user
	let recoveryDisplay = ''
	let generatedPassword = ''

	test.beforeAll(() => { user = provisionUser('en') })
	test.afterAll(() => deprovisionUser(user && user.uid))

	test.beforeEach(async ({ page }) => {
		await login(page, user)
		await page.goto('/apps/vaultcheck/', { waitUntil: 'domcontentloaded' })
	})

	test('init vault with recovery-key ceremony', async ({ page }) => {
		recoveryDisplay = await initVault(page, passphrase)
		expect(recoveryDisplay.split('-')).toHaveLength(8)
		await expect(page.getByText('Your vault is empty.')).toBeVisible()
	})

	test('create login with generated password and TOTP', async ({ page }) => {
		await unlockWithPassphrase(page, passphrase)
		await page.getByRole('button', { name: 'Add item' }).click()
		await page.getByRole('button', { name: 'Login', exact: true }).click()
		await expect(page.getByRole('dialog', { name: 'New item' })).toBeVisible()
		await page.getByLabel('Title').fill('Example login')
		await page.getByLabel('Username').fill('alice@example.com')
		await page.getByRole('button', { name: 'Generate password' }).click()
		await expect.poll(async () => page.getByLabel('Password', { exact: true }).inputValue())
			.toMatch(/.{20}/)
		// 20261215: the generated secret is REVEALED for review, never blind.
		await expect.poll(async () => page.getByLabel('Password', { exact: true }).evaluate(el => el.type))
			.toBe('text')
		await expect(page.getByText(/shown so you can check it/)).toBeVisible()
		await expect(page.getByRole('button', { name: 'Copy Password' })).toBeEnabled()
		generatedPassword = await page.getByLabel('Password', { exact: true }).inputValue()
		// Create dialogs keep advanced fields behind "More options" (§3.9).
		await page.getByText('More options').click()
		await page.getByLabel('Website').fill('https://example.com')
		await page.getByLabel(/TOTP secret/).fill('JBSWY3DPEHPK3PXP')
		await page.getByLabel('Notes').fill('staging credentials')
		await page.getByRole('button', { name: 'Save item' }).click()
		await expect(page.getByRole('heading', { name: 'Example login' })).toBeVisible()
		// Copy-without-reveal default: plaintext password not in the DOM text.
		const text = await page.locator('#app-content').innerText()
		expect(text).not.toContain(generatedPassword)
		await page.getByRole('button', { name: /Reveal Password/i }).click()
		await expect(page.locator('#app-content')).toContainText(generatedPassword)
		// TOTP code + countdown render (sha256 default, 6 digits).
		await expect.poll(async () => page.locator('.vc-totp__code').innerText())
			.toMatch(/^\d{6}$/)
		await expect(page.locator('.vc-totp__countdown')).toContainText(/code in|Sekunde/)
		await page.getByRole('button', { name: /Hide Password/i }).click()
	})

	test('edit item title', async ({ page }) => {
		await unlockWithPassphrase(page, passphrase)
		await page.getByRole('button', { name: /Example login/ }).click()
		await page.getByRole('button', { name: 'Edit', exact: true }).click()
		await page.getByLabel('Title').fill('Example login edited')
		await page.getByRole('button', { name: 'Save item' }).click()
		await expect(page.getByRole('heading', { name: 'Example login edited' })).toBeVisible()
	})

	test('wrong passphrase shows sentence, never a raw error code', async ({ page }) => {
		await unlockWithPassphrase(page, passphrase)
		await lockVault(page)
		await page.getByLabel('Vault passphrase').fill('definitely the wrong passphrase')
		await page.getByRole('button', { name: 'Unlock', exact: true }).click()
		await expect(page.locator('#vc-toasts').getByRole('alert')).toContainText('Wrong passphrase or corrupted vault')
		const text = await page.locator('#app-content').innerText()
		expect(text).not.toContain('wrong_passphrase_or_corrupt')
	})

	test('unlock with recovery key', async ({ page }) => {
		await page.getByRole('button', { name: 'Use recovery key instead' }).click()
		await page.getByRole('textbox', { name: 'Recovery key' }).fill(recoveryDisplay)
		await page.getByRole('button', { name: 'Unlock with recovery key' }).click()
		await expect(page.getByRole('button', { name: 'Lock vault' })).toBeVisible()
		await expect(page.getByRole('button', { name: /Example login edited/ })).toBeVisible()
	})

	test('client-side search filter (VC-16)', async ({ page }) => {
		await unlockWithPassphrase(page, passphrase)
		// Recipe A: panel hidden until the page-header Filter toggle opens it.
		await expect(page.locator('#vc-filter-panel')).toBeHidden()
		await page.getByRole('button', { name: 'Filter', exact: true }).click()
		await expect(page.locator('#vc-filter-panel')).toBeVisible()
		await page.getByLabel('Search items').fill('edited')
		await expect(page.getByRole('button', { name: /Example login edited/ })).toBeVisible()
		await page.getByLabel('Search items').fill('no-such-item-zzz')
		await expect(page.getByText('No items match your filters. Clear the filters or add a new item.')).toBeVisible()
		await page.getByRole('button', { name: 'Clear', exact: true }).click()
		await expect(page.getByRole('button', { name: /Example login edited/ })).toBeVisible()
	})

	test('tab-session restore: reload keeps unlock, manual lock clears it', async ({ page }) => {
		// Owner decision 2026-12-15: passphrase once per TAB session.
		// Reload (the Nextcloud-navigation wipe) must restore silently;
		// an explicit Lock must clear the session wrap for good.
		await unlockWithPassphrase(page, passphrase)
		await expect(page.getByRole('button', { name: /Example login edited/ })).toBeVisible()
		await page.reload({ waitUntil: 'domcontentloaded' })
		await expect(page.getByRole('button', { name: 'Lock vault' })).toBeVisible()
		await expect(page.getByRole('button', { name: /Example login edited/ })).toBeVisible()
		await expect(page.getByLabel('Vault passphrase')).toBeHidden()
		await lockVault(page)
		await page.reload({ waitUntil: 'domcontentloaded' })
		await expect(page.getByLabel('Vault passphrase')).toBeVisible()
		await unlockWithPassphrase(page, passphrase)
	})

	test('delete item with confirm', async ({ page }) => {
		await unlockWithPassphrase(page, passphrase)
		await page.getByRole('button', { name: /Example login edited/ }).click()
		await page.getByRole('button', { name: 'Delete', exact: true }).click()
		await expect(page.getByRole('dialog', { name: 'Delete this item?' })).toBeVisible()
		await page.getByRole('button', { name: 'Delete item' }).click()
		await expect(page.getByText('Your vault is empty.')).toBeVisible()
	})
})
