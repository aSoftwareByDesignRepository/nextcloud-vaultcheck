// @ts-check
'use strict'
const { test, expect } = require('@playwright/test')
const AxeBuilder = require('@axe-core/playwright').default
const { provisionUser, deprovisionUser, login, initVault, unlockWithPassphrase, lockVault } = require('./helpers/vault')

/**
 * Axe wcag2a + wcag2aa per surface state: init ceremony, unlocked list,
 * locked (post-lock), and item detail.
 */
const passphrase = 'a11y vault passphrase 42!'

async function axeCheck(page, label) {
	const results = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa']).analyze()
	expect(results.violations, `${label}: ${results.violations.map(v => v.id).join(',')}`).toEqual([])
}

test.describe.serial('a11y per surface', () => {
	let user

	test.beforeAll(() => { user = provisionUser('en') })
	test.afterAll(() => deprovisionUser(user && user.uid))

	test.beforeEach(async ({ page }) => {
		await login(page, user)
		await page.goto('/apps/vaultcheck/', { waitUntil: 'domcontentloaded' })
	})

	test('init surface passes axe', async ({ page }) => {
		await expect(page.getByRole('heading', { name: 'Create your vault' })).toBeVisible()
		await axeCheck(page, 'init')
	})

	test('setup: init + unlocked list + detail pass axe', async ({ page }) => {
		await initVault(page, passphrase)
		await page.getByRole('button', { name: 'Add item' }).click()
		await page.getByRole('button', { name: 'Login', exact: true }).click()
		await page.getByLabel('Title').fill('A11y item')
		await page.getByLabel('Username').fill('a11y@example.com')
		await page.getByRole('button', { name: 'Save item' }).click()
		await expect(page.getByRole('heading', { name: 'A11y item' })).toBeVisible()
		await axeCheck(page, 'detail')
	})

	test('unlocked list passes axe', async ({ page }) => {
		await unlockWithPassphrase(page, passphrase)
		await axeCheck(page, 'unlocked list')
	})

	test('locked surface passes axe after lock', async ({ page }) => {
		await unlockWithPassphrase(page, passphrase)
		await lockVault(page)
		await axeCheck(page, 'locked')
	})
})
