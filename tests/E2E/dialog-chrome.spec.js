// @ts-check
'use strict'
const { test, expect } = require('@playwright/test')
const AxeBuilder = require('@axe-core/playwright').default
const { provisionUser, deprovisionUser, login, initVault, unlockWithPassphrase } = require('./helpers/vault')

/**
 * 20261215 dialog-chrome defect: the close × was a transparent 44px box
 * with a 15px glyph (NC core beat the pack font-size; pack armor pinned
 * background transparent !important) — invisible affordance. "More
 * options" was a bare bold text line (no border/bg/chevron). Editor and
 * Share dialogs misused the 52rem wide variant for single-column forms.
 * Contract: close = visible 48px soft disc, glyph >=20px, real border;
 * summary = bordered button row >=48px; editor at DS default width;
 * expanding More options brings the first field inside the dialog fold.
 */
const PASS = 'dialog chrome passphrase 42!'

async function closeStyle(page) {
	return page.locator('dialog.vc-dialog[open] .vc-dialog__close').first().evaluate((el) => {
		const cs = getComputedStyle(el)
		const b = el.getBoundingClientRect()
		return {
			w: b.width, h: b.height,
			fontPx: parseFloat(cs.fontSize),
			bgAlpha: cs.backgroundColor,
			borderW: cs.borderTopWidth, borderS: cs.borderStyle,
		}
	})
}

function expectVisibleChrome(s) {
	expect(s.w).toBeGreaterThanOrEqual(48)
	expect(s.h).toBeGreaterThanOrEqual(48)
	expect(s.fontPx).toBeGreaterThanOrEqual(20)
	expect(s.bgAlpha).not.toBe('rgba(0, 0, 0, 0)')
	expect(s.borderS).toBe('solid')
	expect(parseFloat(s.borderW)).toBeGreaterThanOrEqual(1)
}

test.describe.serial('dialog chrome', () => {
	let user

	test.beforeAll(() => { user = provisionUser('en') })
	test.afterAll(() => deprovisionUser(user && user.uid))

	test.beforeEach(async ({ page }) => {
		await login(page, user)
		await page.goto('/apps/vaultcheck/', { waitUntil: 'domcontentloaded' })
	})

	async function openPicker(page) {
		const addBtn = page.getByRole('button', { name: 'Add item' })
		if (await addBtn.isVisible().catch(() => false)) await addBtn.click()
		else await page.getByRole('button', { name: 'New item' }).click()
	}

	async function openLoginEditor(page) {
		await openPicker(page)
		await page.getByRole('button', { name: 'Login', exact: true }).click()
		const dlg = page.locator('dialog.vc-dialog[open]')
		await expect(dlg).toBeVisible()
		return dlg
	}

	test('setup: init vault + one item', async ({ page }) => {
		await initVault(page, PASS)
		const dlg = await openLoginEditor(page)
		await dlg.getByLabel('Title').fill('Chrome login')
		await dlg.getByLabel('Password', { exact: true }).fill('chrome-secret-1')
		await dlg.getByRole('button', { name: 'Save item' }).click()
		await expect(page.getByRole('heading', { name: 'Chrome login' })).toBeVisible()
	})

	test('editor: close disc visible, More options is a button row, default width', async ({ page }) => {
		await unlockWithPassphrase(page, PASS)
		const dlg = await openLoginEditor(page)

		// DS default width, not the 52rem wide variant (was 780px).
		const dBox = await dlg.boundingBox()
		expect(dBox.width).toBeLessThan(720)

		// Close ×: visible soft disc, real glyph + border.
		expectVisibleChrome(await closeStyle(page))

		// More options: bordered button row, not a text line.
		const summary = dlg.locator('details.vc-details > summary')
		const sBox = await summary.boundingBox()
		expect(sBox.height).toBeGreaterThanOrEqual(48)
		const sStyle = await summary.evaluate((el) => {
			const cs = getComputedStyle(el)
			return { bg: cs.backgroundColor, borderS: cs.borderStyle, borderW: cs.borderTopWidth }
		})
		expect(sStyle.borderS).toBe('solid')
		expect(parseFloat(sStyle.borderW)).toBeGreaterThanOrEqual(1)
		expect(sStyle.bg).not.toBe('rgba(0, 0, 0, 0)')

		// Expanding reveals the first advanced field INSIDE the dialog fold.
		await summary.click()
		const website = dlg.getByLabel('Website')
		await expect(website).toBeVisible()
		const wBox = await website.boundingBox()
		expect(wBox.y).toBeGreaterThanOrEqual(dBox.y)
		expect(wBox.y + wBox.height).toBeLessThanOrEqual(dBox.y + dBox.height)

		// Axe on the open editor (expanded).
		const results = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa']).analyze()
		expect(results.violations, results.violations.map(v => v.id).join(',')).toEqual([])

		// The × actually closes (clean form, no discard prompt).
		await dlg.locator('.vc-dialog__close').click()
		await expect(page.locator('dialog.vc-dialog[open]')).toHaveCount(0)
	})

	test('picker + delete confirm share the same visible close chrome', async ({ page }) => {
		await unlockWithPassphrase(page, PASS)
		await openPicker(page)
		await expect(page.locator('dialog.vc-dialog[open]')).toBeVisible()
		expectVisibleChrome(await closeStyle(page))
		await page.keyboard.press('Escape')

		await page.getByText('Chrome login').first().click()
		await expect(page.getByRole('button', { name: 'Delete' }).first()).toBeVisible()
		await page.getByRole('button', { name: 'Delete' }).first().click()
		const confirm = page.locator('dialog.vc-dialog[open]')
		await expect(confirm).toBeVisible()
		expectVisibleChrome(await closeStyle(page))
		await page.keyboard.press('Escape')
		await page.waitForTimeout(300)
	})

	test('mobile 375: close + summary >=48px, dialog inside viewport', async ({ page }) => {
		await page.setViewportSize({ width: 375, height: 812 })
		await unlockWithPassphrase(page, PASS)
		const dlg = await openLoginEditor(page)
		const dBox = await dlg.boundingBox()
		expect(dBox.x).toBeGreaterThanOrEqual(0)
		expect(dBox.x + dBox.width).toBeLessThanOrEqual(375)
		expectVisibleChrome(await closeStyle(page))
		const sBox = await dlg.locator('details.vc-details > summary').boundingBox()
		expect(sBox.height).toBeGreaterThanOrEqual(48)
	})
})
