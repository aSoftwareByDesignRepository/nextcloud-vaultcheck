// @ts-check
'use strict'
const { test, expect } = require('@playwright/test')
const { provisionUser, deprovisionUser, login, initVault, unlockWithPassphrase, lockVault } = require('./helpers/vault')

/**
 * Dialog sweep (2026-12-14): the new-item picker is six giant action cards
 * that fire the editor in ONE click — no dead "Add item" submit, no
 * identical secondary buttons. Unlock surface: show/hide passphrase,
 * Caps-Lock hint, self-tidying recovery key.
 */
const passphrase = 'dialog picker passphrase 42!'

test.describe.serial('new-item picker + unlock forgiveness', () => {
	let user

	test.beforeAll(() => { user = provisionUser('en') })
	test.afterAll(() => deprovisionUser(user && user.uid))

	test.beforeEach(async ({ page }) => {
		await login(page, user)
		await page.goto('/apps/vaultcheck/', { waitUntil: 'domcontentloaded' })
	})

	test('setup: init vault', async ({ page }) => {
		await initVault(page, passphrase)
		await expect(page.getByText('Your vault is empty.')).toBeVisible()
	})

	test('picker shows six described cards ≥48px, no dead submit', async ({ page }) => {
		await unlockWithPassphrase(page, passphrase)
		await page.getByRole('button', { name: 'Add item' }).click()
		const dialog = page.getByRole('dialog', { name: 'New item' })
		await expect(dialog).toBeVisible()
		// The dead submit is gone: footer has Cancel only (cards fire).
		await expect(dialog.getByRole('button', { name: 'Add item' })).toHaveCount(0)
		await expect(dialog.getByRole('button', { name: 'Cancel' })).toBeVisible()
		// Every type is a card with a hint a novice can scan.
		const types = ['Login', 'Secure note', 'Card', 'Identity', 'SSH key', 'Environment variables']
		for (const name of types) {
			const card = dialog.getByRole('button', { name, exact: true })
			await expect(card).toBeVisible()
			const box = await card.boundingBox()
			expect(box, `${name} card must have geometry`).toBeTruthy()
			expect(box.height, `${name} card height ≥48px`).toBeGreaterThanOrEqual(48)
			expect(box.width, `${name} card width ≥44px`).toBeGreaterThanOrEqual(44)
		}
		await expect(dialog.getByText('Username and password for a website or app')).toBeVisible()
		await expect(dialog.getByText(/nothing is saved until you tap Save item/)).toBeVisible() // i18n: fixture user/page locale is explicitly pinned for this copy-contract assertion
		// Icon well rendered for each card (server sprite, not a text glyph).
		await expect(dialog.locator('.vc-type-card__icon svg')).toHaveCount(6)
	})

	test('picker keyboard: arrows rove the grid, Enter opens the editor', async ({ page }) => {
		await unlockWithPassphrase(page, passphrase)
		await page.getByRole('button', { name: 'Add item' }).click()
		const dialog = page.getByRole('dialog', { name: 'New item' })
		const login = dialog.getByRole('button', { name: 'Login', exact: true })
		await expect(login).toBeFocused()
		await page.keyboard.press('ArrowDown')
		// Focus must have moved off Login onto another card.
		const focusedName = await page.evaluate(() => document.activeElement.getAttribute('aria-label'))
		expect(focusedName).not.toBe('Login')
		expect(focusedName).toBeTruthy()
		await page.keyboard.press('Enter')
		// Editor (also titled "New item") opens straight away — one click path.
		await expect(page.getByLabel('Title')).toBeVisible()
		await page.keyboard.press('Escape')
		// Editor was untouched: Escape closes without a discard prompt.
		await expect(page.getByLabel('Title')).toBeHidden()
	})

	test('picker: one click on Card opens its editor; Escape backs out clean', async ({ page }) => {
		await unlockWithPassphrase(page, passphrase)
		await page.getByRole('button', { name: 'Add item' }).click()
		await page.getByRole('button', { name: 'Card', exact: true }).click()
		await expect(page.getByLabel('Card number')).toBeVisible()
		await expect(page.getByText('Creating: Card.')).toBeVisible()
		// Forgiving expiry: typing 1228 tidies itself to MM/YY.
		await page.getByLabel('Expiry (MM/YY)').fill('1228')
		await expect(page.getByLabel('Expiry (MM/YY)')).toHaveValue('12/28')
		// Forgiving card number: pasted digits group in 4s.
		await page.getByLabel('Card number').fill('4111111111111111')
		await expect(page.getByLabel('Card number')).toHaveValue('4111 1111 1111 1111')
		await page.keyboard.press('Escape')
		await expect(page.getByRole('dialog', { name: /Discard changes/ })).toBeVisible() // i18n: fixture user/page locale is explicitly pinned for this copy-contract assertion
		await page.getByRole('button', { name: 'Discard' }).click()
		await expect(page.getByText('Your vault is empty.')).toBeVisible()
	})

	test('unlock: show/hide passphrase toggle tracks state', async ({ page }) => {
		await unlockWithPassphrase(page, passphrase)
		await lockVault(page)
		const input = page.getByLabel('Vault passphrase')
		const toggle = page.getByRole('button', { name: 'Show passphrase' })
		await expect(toggle).toBeVisible()
		await input.fill(passphrase)
		await toggle.click()
		await expect(input).toHaveAttribute('type', 'text')
		await expect(page.getByRole('button', { name: 'Hide passphrase' })).toBeVisible()
		await page.getByRole('button', { name: 'Hide passphrase' }).click()
		await expect(input).toHaveAttribute('type', 'password')
		await page.getByRole('button', { name: 'Unlock', exact: true }).click()
		await expect(page.getByRole('button', { name: 'Lock vault' })).toBeVisible()
	})

	test('unlock: recovery key tidies itself (case, dashes, spaces)', async ({ page }) => {
		await unlockWithPassphrase(page, passphrase)
		await lockVault(page)
		await page.getByRole('button', { name: 'Use recovery key instead' }).click()
		const rec = page.getByRole('textbox', { name: 'Recovery key' })
		await rec.fill('aaaa bbbb-cccc')
		await expect(rec).toHaveValue('AAAA-BBBB-CCCC')
	})
})
