// @ts-check
'use strict'
const { test, expect } = require('@playwright/test')
const AxeBuilder = require('@axe-core/playwright').default
const { provisionUser, deprovisionUser, login, occ } = require('./helpers/vault')

/**
 * 20261215 dead Help popover: license.php/support-us.php rendered the
 * shell footer without the nav-footer styles or the app-feedback
 * script — a 36px dead button. Contract: Help works identically on
 * every shell page (main, license, support-us), is a disclosure
 * (aria-expanded, no fake menu role), keyboard-complete, Escape
 * closes and returns focus, axe-clean with the menu open.
 */
const PAGES = [
	['main', '/apps/vaultcheck/'],
	['license', '/apps/vaultcheck/license'],
	['support-us', '/apps/vaultcheck/support-us'],
]

test.describe.serial('help popover on every shell page', () => {
	let admin

	test.beforeAll(() => {
		admin = provisionUser('en')
		occ(['group:adduser', 'admin', admin.uid])
	})
	test.afterAll(() => deprovisionUser(admin && admin.uid))

	for (const [name, url] of PAGES) {
		test(`Help opens, links are real, Escape closes (${name})`, async ({ page }) => {
			await login(page, admin)
			await page.goto(url, { waitUntil: 'domcontentloaded' })
			const trigger = page.locator('.vc-nav-footer__trigger')
			await expect(trigger).toBeVisible()
			const box = await trigger.boundingBox()
			expect(box.height, name + ' trigger height').toBeGreaterThanOrEqual(44)
			// Disclosure contract: no fake menu semantics.
			await expect(trigger).toHaveAttribute('aria-expanded', 'false')
			await expect(trigger).not.toHaveAttribute('aria-haspopup', /.*/)
			const menu = page.locator('#vc-feedback-menu')
			await expect(menu).toBeHidden()

			await trigger.click()
			await expect(trigger).toHaveAttribute('aria-expanded', 'true')
			await expect(menu).toBeVisible()
			await expect(menu).not.toHaveAttribute('role', 'menu')
			const problem = menu.getByRole('link', { name: 'Report a problem' })
			await expect(problem).toBeVisible()
			expect(await problem.getAttribute('href')).toMatch(/^mailto:dev@software-by-design\.de/)
			expect(await menu.getByRole('link', { name: 'Suggest an improvement' }).getAttribute('href'))
				.toMatch(/^mailto:dev@software-by-design\.de/)
			const github = menu.getByRole('link', { name: /Open GitHub Issues/ }) // i18n: fixture locale is explicitly pinned or this is test-created entity copy, not translated chrome
			await expect(github).toBeVisible()
			expect(await github.getAttribute('href')).toContain('github.com')
			expect(await github.getAttribute('target')).toBe('_blank')

			// Escape closes and returns focus to the trigger.
			await page.keyboard.press('Escape')
			await expect(menu).toBeHidden()
			await expect(trigger).toHaveAttribute('aria-expanded', 'false')
			await expect.poll(() => page.evaluate(() =>
				document.activeElement && document.activeElement.classList.contains('vc-nav-footer__trigger')))
				.toBe(true)
		})
	}

	test('keyboard: Enter opens without focus theft, Tab reaches first link', async ({ page }) => {
		await login(page, admin)
		await page.goto('/apps/vaultcheck/support-us', { waitUntil: 'domcontentloaded' })
		const trigger = page.locator('.vc-nav-footer__trigger')
		await trigger.focus()
		await page.keyboard.press('Enter')
		const menu = page.locator('#vc-feedback-menu')
		await expect(menu).toBeVisible()
		// Disclosure: focus stays on the trigger (no menu-style jump).
		await expect.poll(() => page.evaluate(() => document.activeElement.className))
			.toContain('vc-nav-footer__trigger')
		await page.keyboard.press('Tab')
		await expect.poll(() => page.evaluate(() => document.activeElement.id))
			.toBe('vc-feedback-problem')

		// Outside click closes.
		await page.locator('#vc-support-us h2').click()
		await expect(menu).toBeHidden()

		// Axe with the menu open on this page.
		await trigger.click()
		await expect(menu).toBeVisible()
		const results = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa']).analyze()
		expect(results.violations, results.violations.map(v => v.id).join(',')).toEqual([])
	})

	test('mobile width: trigger 44px, open menu stays inside the viewport', async ({ page }) => {
		await page.setViewportSize({ width: 375, height: 812 })
		await login(page, admin)
		await page.goto('/apps/vaultcheck/support-us', { waitUntil: 'domcontentloaded' })
		// Mobile chrome: the whole nav (footer included) lives behind the
		// Menu toggle — same as every other nav entry.
		await page.locator('#vc-nav-toggle').click()
		await expect(page.locator('#vc-nav-toggle')).toHaveAttribute('aria-expanded', 'true')
		const trigger = page.locator('.vc-nav-footer__trigger')
		await expect(trigger).toBeVisible()
		const tbox = await trigger.boundingBox()
		expect(tbox.height).toBeGreaterThanOrEqual(44)
		await trigger.click()
		const menu = page.locator('#vc-feedback-menu')
		await expect(menu).toBeVisible()
		const mbox = await menu.boundingBox()
		expect(mbox.x).toBeGreaterThanOrEqual(0)
		expect(mbox.x + mbox.width).toBeLessThanOrEqual(375)
	})
})
