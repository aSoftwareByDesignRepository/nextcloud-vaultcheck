// @ts-check
'use strict'
/** ATLAS_VERTICAL_SCROLL_CONTRACT — tall admin license page remains reachable to its terminal section. */
const { test } = require('@playwright/test')
const { assertAtlasVerticalScrollReachable } = require('../../../_shared/e2e/atlas-vertical-scroll-contract')
const { provisionUser, deprovisionUser, login, occ } = require('./helpers/vault')

test('ATLAS_VERTICAL_SCROLL_CONTRACT license page scrolls to final section', async ({ page }) => {
	const admin = provisionUser('en')
	try {
		occ(['group:adduser', 'admin', admin.uid])
		await page.setViewportSize({ width: 1280, height: 640 })
		await login(page, admin)
		await page.goto('/apps/vaultcheck/license', { waitUntil: 'domcontentloaded' })
		await page.waitForSelector('#vc-license-page', { timeout: 30_000 })
		await assertAtlasVerticalScrollReachable(page, {
			scrollport: '#app-content',
			target: '#vc-license-page .vc-license-section:last-of-type',
		})
	} finally {
		deprovisionUser(admin.uid)
	}
})
