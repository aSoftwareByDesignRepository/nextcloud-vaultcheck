// @ts-check
'use strict'
const { test, expect } = require('@playwright/test')
const { provisionUser, deprovisionUser, login, initVault } = require('./helpers/vault')

/**
 * Keyboard-only happy path: unlock by typing + Enter, Tab to the item
 * row, Enter opens detail (focus lands on the detail heading), Escape
 * returns focus to the originating row (VIS-03).
 */
const passphrase = 'keyboard only passphrase 42!'

test.describe.serial('keyboard-only flow', () => {
	let user

	test.beforeAll(() => { user = provisionUser('en') })
	test.afterAll(() => deprovisionUser(user && user.uid))

	test.beforeEach(async ({ page }) => {
		await login(page, user)
		await page.goto('/apps/vaultcheck/', { waitUntil: 'domcontentloaded' })
	})

	test('setup: init + one login item', async ({ page }) => {
		await initVault(page, passphrase)
		await page.getByRole('button', { name: 'Add item' }).click()
		await page.getByRole('button', { name: 'Login', exact: true }).click()
		await page.getByLabel('Title').fill('Keyboard item')
		await page.getByLabel('Username').fill('keys@example.com')
		await page.getByRole('button', { name: 'Save item' }).click()
		await expect(page.getByRole('heading', { name: 'Keyboard item' })).toBeVisible()
	})

	test('unlock, open and close detail with keyboard only', async ({ page }) => {
		// Fresh browser context: vault starts locked, passphrase focused.
		const passInput = page.getByLabel('Vault passphrase')
		await expect(passInput).toBeVisible()
		await passInput.click()
		await page.keyboard.type(passphrase)
		await page.keyboard.press('Enter')
		await expect(page.getByRole('button', { name: 'Lock vault' })).toBeVisible()

		// Tab until an item row holds focus.
		let focusedId = ''
		for (let i = 0; i < 40 && !focusedId; i++) {
			await page.keyboard.press('Tab')
			focusedId = await page.evaluate(() => {
				const el = document.activeElement
				return el && el.dataset ? el.dataset.itemId || '' : ''
			})
		}
		expect(focusedId, 'an item row must be reachable by Tab').toBeTruthy()

		await page.keyboard.press('Enter')
		const detail = page.locator('#vc-detail')
		await expect(detail).toBeVisible()
		await expect(detail.getByRole('heading', { name: 'Keyboard item' })).toBeVisible()
		// Focus moves inside the detail dialog (first actionable control).
		await expect.poll(() => page.evaluate(() => {
			const d = document.querySelector('#vc-detail')
			return !!(d && d.contains(document.activeElement))
		})).toBe(true)

		await page.keyboard.press('Escape')
		const row = page.locator(`[data-item-id="${focusedId}"]`)
		await expect(row).toBeFocused()
	})
})
