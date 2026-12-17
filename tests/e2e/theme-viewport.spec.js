// @ts-check
'use strict'
const { test, expect } = require('@playwright/test')
const AxeBuilder = require('@axe-core/playwright').default
const { provisionUser, deprovisionUser, setUserTheme, login, initVault, unlockWithPassphrase } = require('./helpers/vault')

/**
 * VIS-03 width matrix (320/375/768/1024/1440): no horizontal scroll at
 * any width, two-pane at >=768, full-screen detail below. Themes ride
 * the real NC user setting (enabled-themes) — server-rendered vars.
 */
const passphrase = 'theme viewport passphrase 42!'
const WIDTHS = [320, 375, 768, 1024, 1440]

async function assertNoOverflow(page, width) {
	const overflow = await page.evaluate(() => {
		const el = document.documentElement
		return { scroll: el.scrollWidth, client: el.clientWidth }
	})
	expect(overflow.scroll, `horizontal overflow at ${width}px`).toBeLessThanOrEqual(overflow.client + 1)
}

test.describe.serial('width + theme matrix', () => {
	let user

	test.beforeAll(() => { user = provisionUser('en') })
	test.afterAll(() => deprovisionUser(user && user.uid))

	test.beforeEach(async ({ page }) => {
		await login(page, user)
		await page.goto('/apps/vaultcheck/', { waitUntil: 'domcontentloaded' })
	})

	test('setup: init vault with one item', async ({ page }) => {
		await initVault(page, passphrase)
		await page.getByRole('button', { name: 'Add item' }).click()
		await page.getByRole('button', { name: 'Login', exact: true }).click()
		await page.getByLabel('Title').fill('Matrix item')
		await page.getByLabel('Username').fill('matrix@example.com')
		await page.getByRole('button', { name: 'Save item' }).click()
		await expect(page.getByRole('heading', { name: 'Matrix item' })).toBeVisible()
	})

	test('width matrix: no overflow, pane layout per breakpoint', async ({ page }) => {
		for (const width of WIDTHS) {
			await page.setViewportSize({ width, height: 900 })
			await unlockWithPassphrase(page, passphrase)
			await assertNoOverflow(page, width)
			if (width < 768) {
				// Single-column: the list is the visible surface after
				// unlock. Vaults-first AC-3.1: no detail pane exists
				// before a selection (no placeholder card below).
				await expect(page.getByRole('button', { name: 'Lock vault' })).toBeVisible()
				await expect(page.getByRole('button', { name: /Matrix item/ })).toBeVisible() // i18n: fixture locale is explicitly pinned or this is test-created entity copy, not translated chrome
				await expect(page.locator('#vc-detail')).toBeHidden()
				await expect(page.locator('#vc-vault')).not.toContainText('Select an item to view its details')
			} else {
				// AC-3.1: hidden pre-selection — list owns the width.
				await expect(page.locator('#vc-detail')).toBeHidden()
				// Selecting opens the detail as a modal dialog (Back to
				// list dismisses it).
				await page.getByRole('button', { name: /Matrix item/ }).click() // i18n: fixture locale is explicitly pinned or this is test-created entity copy, not translated chrome
				await expect(page.locator('#vc-detail')).toBeVisible()
				await expect(page.getByRole('button', { name: 'Back to list' })).toBeVisible()
				const detailBox = await page.locator('#vc-detail').boundingBox()
				expect(detailBox, `detail dialog at ${width}`).toBeTruthy()
				expect(detailBox.width, `dialog fits ${width}`).toBeLessThanOrEqual(width)
				// Close it — the modal blocks the Lock vault header button.
				await page.getByRole('button', { name: 'Back to list' }).click()
				await expect(page.locator('#vc-detail')).toBeHidden()
			}
			await page.getByRole('button', { name: 'Lock vault' }).click()
			await expect(page.getByLabel('Vault passphrase')).toBeVisible()
		}
	})

	test('narrow width: detail opens as a dialog, no overflow', async ({ page }) => {
		await page.setViewportSize({ width: 375, height: 844 })
		await unlockWithPassphrase(page, passphrase)
		await page.getByRole('button', { name: /Matrix item/ }).click() // i18n: fixture locale is explicitly pinned or this is test-created entity copy, not translated chrome
		await expect(page.locator('#vc-detail')).toBeVisible()
		const detailBox = await page.locator('#vc-detail').boundingBox()
		expect(detailBox.width).toBeLessThanOrEqual(375)
		await assertNoOverflow(page, 375)
	})

	for (const themeId of ['dark', 'highcontrast', 'dark-highcontrast']) {
		test(`theme ${themeId}: NC data-theme reaches the surface, axe AA clean`, async ({ page }) => {
			setUserTheme(user.uid, `["${themeId}"]`)
			try {
				await page.goto('/apps/vaultcheck/', { waitUntil: 'domcontentloaded' })
				// NC35 marks the active theme on <body>, not <html>:
				// body[data-theme-<id>] + body[data-themes="<id>"].
				await expect(page.locator(`body[data-theme-${themeId}]`), `NC body theme marker for ${themeId}`).toHaveCount(1)
				const themesAttr = await page.evaluate(() => document.body.getAttribute('data-themes') || '')
				expect(themesAttr, `NC data-themes for ${themeId}`).toBe(themeId)
				await unlockWithPassphrase(page, passphrase)
				const results = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa']).analyze()
				expect(results.violations, `${themeId} violations: ${results.violations.map(v => v.id).join(',')}`).toEqual([])
			} finally {
				setUserTheme(user.uid, '[]')
			}
		})
	}
})
