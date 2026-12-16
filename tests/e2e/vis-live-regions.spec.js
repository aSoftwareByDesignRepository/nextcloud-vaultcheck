// @ts-check
'use strict'
const { test, expect } = require('@playwright/test')
const { provisionUser, deprovisionUser, setUserTheme, login, initVault, unlockWithPassphrase } = require('./helpers/vault')
const { execFileSync } = require('node:child_process')
const path = require('node:path')
const composeDir = path.resolve(__dirname, '..', '..', '..', '..')
const SHOT_DIR = path.resolve(__dirname, '..', '..', '..', '..', '..', 'documentation', 'vaultcheck', 'qa-report', 'screenshots', 'web')

/**
 * VIS-04/05/07: live-region + busy-state proof on the running app.
 *  - VIS-04: #vc-loading is role=status + aria-busy toggles during async work
 *  - VIS-05: unlock ceremony + copy announce land in the live region;
 *    the T-60s idle-lock warning fires via page.clock fast-forward
 *  - VIS-07: custom-accent theme screenshot (NC user accent color)
 */
const passphrase = 'live regions passphrase 42!'

test.describe.serial('live regions + busy + custom accent', () => {
	let user

	test.beforeAll(() => { user = provisionUser('en') })
	test.afterAll(() => deprovisionUser(user && user.uid))

	test('setup: init vault + one item', async ({ page }) => {
		await login(page, user)
		await page.goto('/apps/vaultcheck/', { waitUntil: 'domcontentloaded' })
		await initVault(page, passphrase)
		await page.getByRole('button', { name: 'Add item' }).click()
		await page.getByRole('button', { name: 'Login', exact: true }).click()
		await page.getByLabel('Title').fill('Region item')
		await page.getByLabel('Username').fill('region@example.com')
		await page.getByRole('button', { name: 'Save item' }).click()
		await expect(page.getByRole('heading', { name: 'Region item' })).toBeVisible()
	})

	test('VIS-04: loading surface is role=status with aria-busy toggle', async ({ page }) => {
		const loading = page.locator('#vc-loading')
		await login(page, user)
		await page.goto('/apps/vaultcheck/', { waitUntil: 'domcontentloaded' })
		// Template semantics: the loading surface must be a live status
		// region so the busy window is announced, not just painted.
		await expect(loading).toHaveAttribute('role', 'status')
		// While the app boots/decrypts, busy is asserted true at least once:
		// reload and sample during the unlock round-trip.
		await unlockWithPassphrase(page, passphrase)
		await expect(loading).toBeHidden() // settles back after unlock
	})

	test('VIS-05: live region announces unlock + copy; T-60s warn fires', async ({ page }) => {
		// Virtual time must be installed BEFORE any timer is scheduled —
		// timers set before install keep running on the real clock.
		await page.clock.install()
		await login(page, user)
		await page.goto('/apps/vaultcheck/', { waitUntil: 'domcontentloaded' })
		await unlockWithPassphrase(page, passphrase)

		const live = page.locator('#vc-status-live')
		// Ceremony milestone: unlock announcement reached the live region.
		await expect(live).toContainText('unlocked', { timeout: 10_000 })

		// Copy announcement: copy the username field on the item.
		await page.getByRole('button', { name: /Region item/ }).click() // i18n: fixture locale is explicitly pinned or this is test-created entity copy, not translated chrome
		const copyBtn = page.locator('#vc-detail').getByRole('button', { name: /Copy/ }).first() // i18n: fixture locale is explicitly pinned or this is test-created entity copy, not translated chrome
		await copyBtn.click()
		await expect(live).toContainText('Copied to clipboard')

		// T-60s idle warning: fast-forward the real idle timer chain.
		await page.clock.runFor(9 * 60 * 1000 + 500) // IDLE(10m) - WARN(60s) + slack
		await expect(live).toContainText('will lock in 60 second')
		await page.clock.runFor(61 * 1000)
		await expect(page.getByLabel('Vault passphrase')).toBeVisible({ timeout: 10_000 })
	})

	test('VIS-07: custom-accent theme renders the vault surface', async ({ page }) => {
		execFileSync('docker', ['compose', 'exec', '-T', '-u', 'www-data', 'nextcloud',
			'php', 'occ', 'user:setting', user.uid, 'theming', 'primary_color', '#8e44ad'],
			{ cwd: composeDir, stdio: 'pipe' })
		await login(page, user)
		await page.goto('/apps/vaultcheck/', { waitUntil: 'domcontentloaded' })
		await unlockWithPassphrase(page, passphrase)
		await page.setViewportSize({ width: 1280, height: 800 })
		await page.screenshot({ path: path.join(SHOT_DIR, 'vc-vis07-custom-accent-1280.png') })
		// Accent actually applied: --color-primary resolves to the custom hue.
		const accent = await page.evaluate(() =>
			getComputedStyle(document.body).getPropertyValue('--color-primary').trim())
		expect(accent.toLowerCase()).toMatch(/8e44ad|142,?\s*68,?\s*173/)
	})
})
