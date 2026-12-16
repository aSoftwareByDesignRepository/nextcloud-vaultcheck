// @ts-check
'use strict'
const { test, expect } = require('@playwright/test')
const AxeBuilder = require('@axe-core/playwright').default
const { provisionUser, deprovisionUser, login, occ } = require('./helpers/vault')

/**
 * Support & us admin page (DESIGN-SYSTEM §13.2 / SHARED-SUPPORT-US-IN-APP):
 * app admins get the canonical family section beside License — Check
 * Partner mailto as the one primary CTA, invoiceable options, official
 * mobile licenses (VaultCheck sells seats), Sponsors tertiary, never
 * PayPal/Stripe. Non-admins get the access-denied page, and the section
 * must never render anonymously or in the operational vault chrome.
 */
test.describe.serial('support & us page', () => {
	let admin
	let plain

	test.beforeAll(() => {
		admin = provisionUser('en')
		occ(['group:adduser', 'admin', admin.uid])
		plain = provisionUser('en')
	})
	test.afterAll(() => {
		deprovisionUser(admin && admin.uid)
		deprovisionUser(plain && plain.uid)
	})

	test('admin sees the partner surface with one primary CTA, mobile block, sponsors tertiary', async ({ page }) => {
		await login(page, admin)
		await page.goto('/apps/vaultcheck/support-us', { waitUntil: 'domcontentloaded' })

		const section = page.locator('#vc-support-us')
		await expect(section).toBeVisible()
		await expect(section.getByRole('heading', { name: 'Support & us' })).toBeVisible()
		await expect(section).toContainText('stays free (AGPL)')
		await expect(section).toContainText('invoiceable service — not a donation')

		// exactly one primary CTA: the partner-offer mailto to info@
		const primary = section.getByRole('link', { name: 'Ask for a partner offer' })
		await expect(primary).toHaveClass(/vc-btn--primary/)
		const href = await primary.getAttribute('href')
		expect(href.startsWith('mailto:info@software-by-design.de')).toBeTruthy()
		expect(decodeURIComponent(href)).toContain('VaultCheck')

		// invoiceable secondaries + mobile-license block (VaultCheck has seats)
		await expect(section.getByRole('link', { name: 'Ask about setup or training' })).toBeVisible()
		await expect(section.getByRole('link', { name: 'Request a commissioned feature' })).toBeVisible()
		const mobile = section.getByRole('link', { name: 'Official mobile & terminal licenses' })
		await expect(mobile).toBeVisible()
		expect(await mobile.getAttribute('href')).toContain('/apps/vaultcheck/license')

		// sponsors is a tertiary text link to GitHub Sponsors only
		const sponsors = section.getByRole('link', { name: /GitHub Sponsors/ }) // i18n: fixture locale is explicitly pinned or this is test-created entity copy, not translated chrome
		expect(await sponsors.getAttribute('href')).toBe('https://github.com/sponsors/aSoftwareByDesignRepository')
		expect(await sponsors.getAttribute('rel')).toContain('noopener')

		// no PSP donation CTAs anywhere on the page
		await expect(page.locator('body')).not.toContainText(/PayPal|Stripe/i)

		// nav entry lives in the Administration group beside License
		await page.goto('/apps/vaultcheck/', { waitUntil: 'domcontentloaded' })
		const navLink = page.getByRole('link', { name: /Support & us/ }).first() // i18n: fixture locale is explicitly pinned or this is test-created entity copy, not translated chrome
		await expect(navLink).toBeVisible()
		expect(await navLink.getAttribute('href')).toContain('/apps/vaultcheck/support-us')
		await navLink.click()
		await expect(page.locator('#vc-support-us')).toBeVisible()

		const results = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa']).analyze()
		expect(results.violations, `support-us: ${results.violations.map(v => v.id).join(',')}`).toEqual([])
	})

	test('non-admin is denied the page entirely', async ({ page }) => {
		await login(page, plain)
		await page.goto('/apps/vaultcheck/support-us', { waitUntil: 'domcontentloaded' })
		await expect(page.locator('#vc-support-us')).toHaveCount(0)
		await expect(page.getByRole('link', { name: /Support & us/ })).toHaveCount(0) // i18n: fixture locale is explicitly pinned or this is test-created entity copy, not translated chrome
	})
})
