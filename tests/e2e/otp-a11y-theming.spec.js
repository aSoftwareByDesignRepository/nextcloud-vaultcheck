// @ts-check
'use strict'
const { test, expect } = require('@playwright/test')
const AxeBuilder = require('@axe-core/playwright').default
const { provisionUser, deprovisionUser, setUserTheme, login, initVault, unlockWithPassphrase } = require('./helpers/vault')

/**
 * AC-75 / NFR-09 / NFR-10 for the authenticator-import surface: every theme
 * (light default, dark, high contrast) at 320 px must be axe-clean (WCAG 2.1
 * AA) with no horizontal scroll and no clipped dialog. The other new
 * dialogs (HOTP detail, claim QR, backup codes) share the same vc-dialog
 * shell and design tokens; their light-theme axe runs live in
 * otp-batch-import.spec.js and otp-web-parity.spec.js.
 */
const PASS = 'correct horse battery staple 42!'

async function assertNoOverflow(page, label) {
	const overflow = await page.evaluate(() => {
		const el = document.documentElement
		return { scroll: el.scrollWidth, client: el.clientWidth }
	})
	expect(overflow.scroll, `horizontal overflow: ${label}`).toBeLessThanOrEqual(overflow.client + 1)
}

test.describe.serial('OTP import surface a11y + theming (AC-75)', () => {
	let user
	test.beforeAll(() => { user = provisionUser('en') })
	test.afterAll(() => deprovisionUser(user && user.uid))

	test('setup: init vault with one item', async ({ page }) => {
		await login(page, user)
		await page.goto('/apps/vaultcheck/', { waitUntil: 'domcontentloaded' })
		await initVault(page, PASS)
		await page.getByRole('button', { name: 'New item' }).click()
		await page.getByRole('button', { name: 'Login', exact: true }).click()
		const editor = page.getByRole('dialog', { name: 'New item' })
		await expect(editor).toBeVisible()
		await page.getByLabel('Title').fill('A11y item')
		await page.getByRole('button', { name: 'Save item' }).click()
		await expect(editor).toBeHidden()
	})

	test('claim-link QR dialog is axe AA clean at 320px with a text alternative', async ({ page }) => {
		await page.setViewportSize({ width: 320, height: 800 })
		await login(page, user)
		await page.goto('/apps/vaultcheck/', { waitUntil: 'domcontentloaded' })
		await unlockWithPassphrase(page, PASS)
		await page.getByRole('button', { name: /A11y item/ }).click()
		const detail = page.locator('#vc-detail')
		await detail.getByRole('button', { name: 'Actions', exact: true }).click()
		await detail.getByRole('menuitem', { name: 'Share via link', exact: true }).click()
		await page.getByRole('button', { name: 'Create link' }).click()
		await page.getByRole('button', { name: 'Show QR' }).click()
		const img = page.locator('img.vc-claim-qr__img').first()
		const alt = await img.getAttribute('alt')
		expect(alt).toMatch(/^QR code for the one-time link: https?:\/\//)
		await assertNoOverflow(page, 'claim QR dialog')
		const axe = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa']).analyze()
		expect(axe.violations, axe.violations.map((v) => v.id).join(',')).toEqual([])
	})

	for (const themeId of [null, 'dark', 'highcontrast']) {
		test(`import dialog is axe AA clean without overflow at 320px (${themeId || 'light'})`, async ({ page }) => {
			if (themeId) setUserTheme(user.uid, `["${themeId}"]`)
			try {
				await page.setViewportSize({ width: 320, height: 800 })
				await login(page, user)
				await page.goto('/apps/vaultcheck/', { waitUntil: 'domcontentloaded' })
				await unlockWithPassphrase(page, PASS)
				await page.getByRole('button', { name: 'Import from authenticator app' }).click()
				const dialog = page.getByRole('dialog', { name: 'Import from authenticator app' })
				await expect(dialog).toBeVisible()
				const box = await dialog.boundingBox()
				expect(box, 'dialog has a box').toBeTruthy()
				expect(box.width, 'dialog fits 320px').toBeLessThanOrEqual(320)
				await assertNoOverflow(page, `import dialog ${themeId || 'light'}`)
				const axe = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa']).analyze()
				expect(axe.violations, `${themeId || 'light'}: ${axe.violations.map((v) => v.id).join(',')}`).toEqual([])
				await dialog.getByRole('button', { name: 'Cancel' }).click()
			} finally {
				if (themeId) setUserTheme(user.uid, '[]')
			}
		})
	}
})
