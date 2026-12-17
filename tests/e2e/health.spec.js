// @ts-check
'use strict'
const { test, expect } = require('@playwright/test')
const { createHash } = require('node:crypto')
const { provisionUser, deprovisionUser, login, initVault } = require('./helpers/vault')

/**
 * VC-18 vault health report:
 * 1. Client-computed findings — reused + weak passwords surface in the
 *    "Vault health" dialog with the stats line, no server round-trip
 *    carrying plaintext.
 * 2. "Open item" one-tap jump lands on the item editor.
 * 3. HIBP k-anonymity is opt-in: checkbox defaults off, persists via
 *    PUT /settings across dialog re-opens, and the breach check refuses
 *    to run without consent.
 * 4. Request-inspection: the ONLY thing that leaves the client is a
 *    5-char SHA-1 prefix. The route is intercepted — no real traffic to
 *    api.pwnedpasswords.com — and answered with a canned range whose
 *    suffix matches the test password, proving flagged rows name the
 *    affected items, never the password.
 */
const PASS = 'correct horse battery staple 42!'
const REUSED_PW = 'reused-Str0ng!pw'
const BREACHED_PW = 'breach-me-Pl34se'

async function addLogin(page, title, password) {
	// Empty vault shows "Add item" in the empty state; once items exist the
	// primary page action is "New item".
	const addBtn = page.getByRole('button', { name: 'Add item' })
	if (await addBtn.isVisible().catch(() => false)) await addBtn.click()
	else await page.getByRole('button', { name: 'New item' }).click()
	await page.getByRole('button', { name: 'Login', exact: true }).click()
	await page.getByLabel('Title').fill(title)
	await page.getByLabel('Username').fill('u@example.com')
	await page.getByLabel('Password', { exact: true }).fill(password)
	await page.getByRole('button', { name: 'Save item' }).click()
	await expect(page.getByRole('heading', { name: title })).toBeVisible()
	await page.keyboard.press('Escape')
}

test.describe.serial('vault health (VC-18)', () => {
	let user

	test.beforeAll(() => { user = provisionUser('en') })
	test.afterAll(() => { deprovisionUser(user && user.uid) })

	test('findings computed client-side, jump works, HIBP opt-in + prefix-only', async ({ page }) => {
		await login(page, user)
		await initVault(page, PASS)

		// Fixture: two logins sharing one strong password (reuse cluster),
		// one weak password, one password destined to be "breached".
		await addLogin(page, 'Mail account', REUSED_PW)
		await addLogin(page, 'Shop account', REUSED_PW)
		await addLogin(page, 'Old router', 'abc')
		await addLogin(page, 'Forum login', BREACHED_PW)

		await page.locator('#app-navigation a.vc-nav__link[href$="#health"]').click()
		const dialog = page.getByRole('dialog', { name: 'Vault health' })
		await expect(dialog).toBeVisible()

		// Stats line: 4 logins, 5 findings (2×reuse + 1×weak + none for breached)
		await expect(dialog).toContainText('4 logins')
		await expect(dialog).toContainText('findings')
		await expect(dialog.locator('.vc-health-row--reuse')).toHaveCount(2)
		await expect(dialog.locator('.vc-health-row--reuse').first()).toContainText('Password reused across 2 items')
		await expect(dialog.locator('.vc-health-row--weak')).toHaveCount(1)
		await expect(dialog.locator('.vc-health-row--weak').first()).toContainText('Old router')

		// One-tap jump: "Open item" closes the report and lands on Edit.
		await dialog.locator('.vc-health-row--weak').first()
			.getByRole('button', { name: 'Open item' }).click()
		await expect(dialog).not.toBeVisible()
		const editDialog = page.getByRole('dialog', { name: 'Edit item' })
		await expect(editDialog).toBeVisible()
		await expect(editDialog.getByLabel('Title')).toHaveValue('Old router')
		await page.keyboard.press('Escape')
		await expect(editDialog).not.toBeVisible()
		// The item detail dialog stays open under the editor — dismiss it
		// too; the modal backdrop would otherwise block the nav link.
		await page.keyboard.press('Escape')
		await expect(page.locator('dialog[open]')).toHaveCount(0)

		// Reopen the health report for the HIBP legs.
		await page.locator('#app-navigation a.vc-nav__link[href$="#health"]').click()
		await expect(dialog).toBeVisible()

		// HIBP consent: default off, refuses to run until enabled.
		const hibp = dialog.locator('#vc-health-hibp')
		await expect(hibp).not.toBeChecked()
		const prefixRequests = []
		await page.route('https://api.pwnedpasswords.com/range/*', (route) => {
			prefixRequests.push(new URL(route.request().url()).pathname)
			route.fulfill({ status: 200, body: '' })
		})
		await dialog.getByRole('button', { name: 'Run breach check' }).click()
		await expect(page.locator('#vc-status-live')).toContainText('Turn on breach checking first')
		expect(prefixRequests).toHaveLength(0)

		// Enable consent → persisted via settings; reopen dialog → still on.
		await hibp.check()
		await page.waitForResponse((r) => r.url().includes('/api/v1/settings') && r.request().method() === 'PUT')
		await page.getByRole('button', { name: 'Done' }).click()
		await page.locator('#app-navigation a.vc-nav__link[href$="#health"]').click()
		const dialog2 = page.getByRole('dialog', { name: 'Vault health' })
		await expect(dialog2.locator('#vc-health-hibp')).toBeChecked()

		// Intercepted k-anonymity run: reply a range containing the SHA-1
		// suffix of BREACHED_PW so exactly that item is flagged.
		const sha1 = createHash('sha1').update(BREACHED_PW).digest('hex').toUpperCase()
		const suffix = sha1.slice(5)
		await page.unroute('https://api.pwnedpasswords.com/range/*')
		prefixRequests.length = 0
		await page.route('https://api.pwnedpasswords.com/range/*', (route) => {
			prefixRequests.push(new URL(route.request().url()).pathname)
			route.fulfill({ status: 200, body: suffix + ':4242\r\n' + '0'.repeat(35) + ':1\r\n' })
		})
		await dialog2.getByRole('button', { name: 'Run breach check' }).click()
		const flagged = dialog2.locator('.vc-health-row--hibp')
		await expect(flagged).toHaveCount(1)
		await expect(flagged.first()).toContainText('Forum login')
		await expect(flagged.first()).toContainText('Breach reports')
		await expect(flagged.first()).not.toContainText(BREACHED_PW)

		// k-anonymity proof: every request path carried exactly the 5-char
		// prefix — never the full hash, never the password.
		expect(prefixRequests.length).toBeGreaterThan(0)
		for (const p of prefixRequests) {
			expect(p).toMatch(/^\/range\/[0-9A-F]{5}$/)
			expect(p).not.toContain(sha1)
		}
		expect(prefixRequests).toContain('/range/' + sha1.slice(0, 5))
	})
})
