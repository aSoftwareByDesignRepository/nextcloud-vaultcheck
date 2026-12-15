// @ts-check
'use strict'
/** ATLAS_MOBILE_NAV_CONTRACT — phone-width Menu opens the VaultCheck nav without horizontal pan. */
const { test } = require('@playwright/test')
const { assertAtlasMobileNav } = require('../../../_shared/e2e/atlas-mobile-nav-contract')
const { provisionUser, deprovisionUser, login } = require('./helpers/vault')

test('ATLAS_MOBILE_NAV_CONTRACT in-page Menu opens drawer', async ({ page }) => {
	const user = provisionUser('en')
	try {
		await page.setViewportSize({ width: 375, height: 812 })
		await login(page, user)
		await page.goto('/apps/vaultcheck/', { waitUntil: 'domcontentloaded' })
		await page.waitForSelector('#vc-nav-toggle, [data-vc-nav-toggle]', { timeout: 30_000 })
		await assertAtlasMobileNav(page, {
			toggle: page.locator('#vc-nav-toggle, [data-vc-nav-toggle]').first(),
			nav: page.locator('#app-navigation'),
			openClass: /vc-nav--open/,
		})
	} finally {
		deprovisionUser(user.uid)
	}
})
