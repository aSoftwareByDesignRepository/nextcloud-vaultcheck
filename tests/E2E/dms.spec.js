// @ts-check
'use strict'
const { test, expect } = require('@playwright/test')
const { provisionUser, deprovisionUser, login, initVault } = require('./helpers/vault')

/**
 * VC-19 rendered-surface leg: the DMS dialog exercised in the real browser
 * (matrix SEC-B11 was contract-verified only — this is the missing rendered
 * proof). Arm → schedule → check-in, all through the dialog UI.
 */
test.describe.serial('dead man\'s switch (rendered)', () => {
	const passphrase = 'correct horse battery staple 42!'
	let user

	test.beforeAll(() => { user = provisionUser('en') })
	test.afterAll(() => deprovisionUser(user && user.uid))

	test('owner arms switch via dialog, edits schedule, checks in', async ({ page }) => {
		await login(page, user)
		await initVault(page, passphrase)

		// Open the DMS dialog via the sidebar nav entry.
		await page.locator('#app-navigation a.vc-nav__link[href$="#handover"]').click()
		const dialog = page.getByRole('dialog', { name: 'Trusted handover' })
		await expect(dialog).toBeVisible()

		// Unconfigured empty state + honesty line (legal: silence, not death).
		await expect(dialog).toContainText('checks for silence, not for death')
		await expect(dialog).toContainText('No handover configured')
		await expect(dialog.getByRole('button', { name: 'Check in now' })).toHaveCount(0)

		// Arm — runs the unlock-challenge proof silently while unlocked.
		await dialog.getByRole('button', { name: 'Enable trusted handover' }).click()
		await expect(dialog).toContainText('Armed', { timeout: 15000 })

		// Configured surface: status, check-in CTA, schedule form, trustees.
		await expect(dialog.getByRole('button', { name: 'Check in now' })).toBeVisible()
		await expect(dialog).toContainText('Trustees')
		await expect(dialog.getByLabel('Days between check-ins (7–365)')).toBeVisible()
		await expect(dialog).toContainText('No trustees yet')

		// Edit schedule and save. "next deadline" already renders after arming,
		// so wait on the PUT + the re-render GET instead of stale text.
		await dialog.getByLabel('Days between check-ins (7–365)').fill('14')
		const savePut = page.waitForResponse(
			(r) => r.url().includes('/api/v1/dms') && r.request().method() === 'PUT')
		await dialog.getByRole('button', { name: 'Save schedule' }).click()
		await savePut
		await page.waitForResponse(
			(r) => r.url().includes('/api/v1/dms') && r.request().method() === 'GET')

		// Check in — alive-proof advances last_alive_at.
		await dialog.getByRole('button', { name: 'Check in now' }).click()
		await expect(page.locator('#vc-status-live')).toContainText('Checked in', { timeout: 15000 })
	})

	test('armed state persisted server-side', async () => {
		// DB ground truth (not just the rendered label): oc_vc_dms row armed
		// with the schedule the dialog saved. Query runs via PDO inside the
		// app container with config.php credentials — the mariadb container's
		// creation-time env predates the 2026-12-15 password rotation, and a
		// hardcoded literal goes stale on every rotation (see seat-gate spec).
		const { execFileSync } = require('node:child_process')
		const query = `SELECT state, checkin_days FROM oc_vc_dms WHERE owner_uid='${user.uid}'`
		const script = [
			'include "/var/www/html/config/config.php";',
			'$pdo = new PDO("mysql:host={$CONFIG["dbhost"]};dbname={$CONFIG["dbname"]}", $CONFIG["dbuser"], $CONFIG["dbpassword"]);',
			'$rows = $pdo->query(getenv("VC_DMS_SQL"))->fetchAll(PDO::FETCH_NUM);',
			'foreach ($rows as $r) { echo implode("\\t", $r), "\\n"; }',
		].join(' ')
		const res = execFileSync(
			'docker', ['exec', '-e', `VC_DMS_SQL=${query}`, 'nextcloud-app', 'php', '-r', script],
			{ encoding: 'utf8' })
		expect(res.trim()).toMatch(/^armed\s+14$/)
	})
})
