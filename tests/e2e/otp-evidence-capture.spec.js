// @ts-check
'use strict'
const path = require('node:path')
const { test, expect } = require('@playwright/test')
const { provisionUser, deprovisionUser, login, initVault, unlockWithPassphrase } = require('./helpers/vault')

/**
 * ATLAS evidence capture: screenshots only of surfaces that just passed
 * their checks in this session (import dialog, review, report, claim QR,
 * OTP detail actions). Web is the only platform runnable here; mobile
 * device runs are an environment gap (see the ATLAS report).
 *
 * Output: tests/e2e/screenshots/web/<surface>.png
 */
const PASS = 'correct horse battery staple 42!'
const OUT = path.join(__dirname, 'screenshots', 'web')
const shot = (page, name) => page.screenshot({ path: path.join(OUT, name + '.png') })

test.describe.serial('ATLAS evidence capture (web)', () => {
	let user
	test.beforeAll(() => { user = provisionUser('en') })
	test.afterAll(() => deprovisionUser(user && user.uid))

	test('capture import + claim + OTP detail surfaces', async ({ page }) => {
		await page.setViewportSize({ width: 1280, height: 900 })
		await login(page, user)
		await page.goto('/apps/vaultcheck/', { waitUntil: 'domcontentloaded' })
		await initVault(page, PASS)

		// Import dialog + review + report.
		await page.getByRole('button', { name: 'Import from authenticator app' }).click()
		const dialog = page.getByRole('dialog', { name: 'Import from authenticator app' })
		await expect(dialog).toBeVisible()
		await shot(page, 'import-dialog')
		await dialog.getByLabel('Paste links or an export').fill(
			'otpauth://totp/Example:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example&algorithm=SHA1&digits=6&period=30\n' +
			'otpauth://hotp/GitHub:octocat?secret=GEZDGNBVGY3TQOJQ&issuer=GitHub&counter=7')
		await expect(dialog.locator('#vc-import-review .vc-import-row')).toHaveCount(2)
		await shot(page, 'import-review')
		await dialog.getByRole('button', { name: 'Import 2 accounts' }).click()
		await expect(dialog.locator('#vc-import-report')).toContainText('2 imported, 0 failed')
		await shot(page, 'import-report')
		await dialog.getByRole('button', { name: 'Done' }).click()

		// OTP detail actions (HOTP row: no countdown, explicit action).
		await page.getByRole('button', { name: /GitHub \(octocat\)/ }).click()
		const detail = page.locator('#vc-detail')
		await expect(detail).toBeVisible()
		await shot(page, 'detail-otp-actions')
		await detail.getByRole('button', { name: 'Actions', exact: true }).click()
		await shot(page, 'detail-actions-menu')
		await detail.getByRole('menuitem', { name: 'Share via link', exact: true }).click()
		await page.getByRole('button', { name: 'Create link' }).click()
		await page.getByRole('button', { name: 'Show QR' }).click()
		await expect(page.locator('img.vc-claim-qr__img').first()).toBeVisible()
		await shot(page, 'claim-qr')
	})
})
