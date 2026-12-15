// @ts-check
'use strict'
/**
 * ATLAS_RENDERED_SURFACE_CONTRACT — VaultCheck vault form/list surfaces.
 * Covers the initial vault-creation form and the unlocked vault shell in one
 * seeded pass (the vault ceremony is the expensive fixture).
 */
const { test } = require('@playwright/test')
const { assertAtlasRenderedSurface } = require('../../../_shared/e2e/atlas-rendered-surface-contract')
const { provisionUser, deprovisionUser, login, initVault } = require('./helpers/vault')

const COMMON = {
	content: '#app-content',
	navExclude: '#app-navigation, nav, .vc-nav',
	// Vault rows/picker cards/recovery groups are custom row/card lists by
	// design; marker-less design belongs in the explicit allow-list.
	listAllow: '.vc-item-list, .vc-picker-grid, .vc-recovery__groups, .vc-vault-nav, .vc-filter-pills',
}

test('ATLAS_RENDERED_SURFACE_CONTRACT vault surfaces', async ({ page }) => {
	const user = provisionUser('en')
	try {
		await login(page, user)
		await page.goto('/apps/vaultcheck/', { waitUntil: 'domcontentloaded' })
		await page.waitForSelector('#app-content', { timeout: 30_000 })
		await assertAtlasRenderedSurface(page, COMMON)
		await initVault(page, 'correct horse battery staple 42!')
		await assertAtlasRenderedSurface(page, COMMON)
	} finally {
		deprovisionUser(user.uid)
	}
})
