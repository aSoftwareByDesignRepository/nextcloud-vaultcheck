// @ts-check
'use strict'
const { test, expect } = require('@playwright/test')
const { provisionUser, deprovisionUser, login, initVault, unlockWithPassphrase } = require('./helpers/vault')

/**
 * VC-03 de@320 leg: the app's narrowest supported viewport with German
 * (Sie-form, longest-word) strings — the classic overflow trigger the
 * en width matrix cannot catch. Asserts zero horizontal scroll on the
 * unlock surface, the unlocked vault (list + full-screen detail) and
 * the VC-19 trusted-handover dialog.
 */
const passphrase = 'de320 viewport passphrase 42!'
const WIDTH = 320
const HEIGHT = 900

async function assertNoOverflow(page, what) {
	const overflow = await page.evaluate(() => {
		const el = document.documentElement
		return { scroll: el.scrollWidth, client: el.clientWidth }
	})
	expect(overflow.scroll, `horizontal overflow at ${WIDTH}px — ${what}`).toBeLessThanOrEqual(overflow.client + 1)
}

test.describe.serial('de @320px layout', () => {
	let user

	test.beforeAll(() => { user = provisionUser('de') })
	test.afterAll(() => deprovisionUser(user && user.uid))

	test.beforeEach(async ({ page }) => {
		await page.setViewportSize({ width: WIDTH, height: HEIGHT })
		await login(page, user)
		await page.goto('/apps/vaultcheck/', { waitUntil: 'domcontentloaded' })
	})

	test('setup: init vault with one item (de ceremony)', async ({ page }) => {
		await assertNoOverflow(page, 'init ceremony')
		await initVault(page, passphrase, 'de')
		await page.getByRole('button', { name: 'Eintrag hinzufügen' }).click()
		await page.getByRole('button', { name: 'Anmeldedaten', exact: true }).click()
		await page.getByLabel('Titel').fill('Matrix-Eintrag')
		await page.getByLabel('Benutzername').fill('matrix@example.com')
		await page.getByRole('button', { name: 'Eintrag speichern' }).click()
		await expect(page.getByRole('heading', { name: 'Matrix-Eintrag' })).toBeVisible()
	})

	test('unlocked surfaces: list + full-screen detail, no overflow', async ({ page }) => {
		await unlockWithPassphrase(page, passphrase, 'de')
		await assertNoOverflow(page, 'vault list')
		// Vaults-first: default scope is All items — the list head names
		// the scope (de: "Alle Elemente"), not the vault itself.
		await expect(page.locator('#vc-vault').getByRole('heading', { name: 'Alle Elemente' })).toBeVisible()
		await expect(page.getByRole('button', { name: /Matrix-Eintrag/ })).toBeVisible() // i18n: fixture user/page locale is explicitly pinned for this copy-contract assertion

		await page.getByRole('button', { name: /Matrix-Eintrag/ }).click() // i18n: fixture user/page locale is explicitly pinned for this copy-contract assertion
		await expect(page.locator('#vc-detail').getByRole('heading', { name: 'Matrix-Eintrag' })).toBeVisible()
		await assertNoOverflow(page, 'item detail')
		const detailBox = await page.locator('#vc-detail').boundingBox()
		expect(detailBox.width, 'detail fills the column at 320px').toBeGreaterThanOrEqual(WIDTH - 2)
	})

	test('trusted-handover dialog at 320px de', async ({ page }) => {
		await unlockWithPassphrase(page, passphrase, 'de')
		// At 320px the app-navigation is collapsed behind the in-page
		// menu control (family chrome nav-toggle, not core's).
		await page.locator('#vc-nav-toggle').click()
		await expect(page.locator('#vc-nav-toggle')).toHaveAttribute('aria-expanded', 'true')
		await page.locator('#app-navigation a.vc-nav__link[href$="#handover"]').click()
		const dialog = page.locator('dialog[open]')
		await expect(dialog.getByText('Vertrauensübergabe')).toBeVisible()
		await assertNoOverflow(page, 'handover dialog')
		const box = await dialog.boundingBox()
		expect(box.width, 'dialog fits the viewport').toBeLessThanOrEqual(WIDTH)
		// Close via the dialog's own control before locking.
		await dialog.getByRole('button', { name: 'Schließen' }).first().click().catch(async () => {
			await page.keyboard.press('Escape')
		})
		await page.getByRole('button', { name: 'Tresor sperren' }).click()
		await expect(page.getByLabel('Tresor-Passphrase')).toBeVisible()
	})
})
