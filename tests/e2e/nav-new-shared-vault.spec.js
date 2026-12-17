// @ts-check
'use strict'
/**
 * Sidebar "+ New shared vault" regression — the button wears .vc-nav__link
 * and must use the same two-column icon+label grid as every other row.
 * History: a bare text node landed in the 1.5rem icon column (one word per
 * line, painted over the "Send & back up" label); the follow-up "fix" made
 * the row single-column, which left the label misaligned with every other
 * nav entry (2026-12-17).
 */
const { test, expect } = require('@playwright/test')
const { provisionUser, deprovisionUser, login, initVault } = require('./helpers/vault')

const PASS = 'correct horse battery staple 42!'

test('sidebar "+ New shared vault" matches nav-link anatomy and alignment', async ({ page }) => {
	test.setTimeout(180_000)
	const user = provisionUser('en')
	try {
		await login(page, user)
		await initVault(page, PASS)

		const btn = page.locator('#vc-vault-nav-section button.vc-vault-nav__new')
		await expect(btn).toBeVisible()
		await expect(btn.locator('.vc-nav__icon svg.vc-icon')).toHaveCount(1)
		await expect(btn.locator('.vc-nav__label .vc-nav__name')).toHaveText(/New shared vault/)

		// Same two-column icon grid as the server-rendered links.
		const tracks = await btn.evaluate((el) =>
			getComputedStyle(el).gridTemplateColumns.split(' ').filter(Boolean).length,
		)
		expect(tracks).toBe(2)

		// Its label must start at the same x as a server-rendered link's
		// label — the shared icon column is the alignment anchor.
		const nameLeft = await btn.locator('.vc-nav__name')
			.evaluate((el) => el.getBoundingClientRect().left)
		const refLeft = await page.locator('#app-navigation a.vc-nav__link .vc-nav__name').first()
			.evaluate((el) => el.getBoundingClientRect().left)
		expect(Math.abs(nameLeft - refLeft)).toBeLessThanOrEqual(1)

		// Label stays inside the row (the original icon-column squeeze
		// stacked one word per line and overflowed the fixed height).
		const spill = await btn.evaluate((el) => el.scrollHeight - el.clientHeight)
		expect(spill).toBeLessThanOrEqual(1)
	} finally {
		deprovisionUser(user.uid)
	}
})
