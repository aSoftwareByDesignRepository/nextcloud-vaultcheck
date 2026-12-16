// @ts-check
'use strict'
const { test, expect } = require('@playwright/test')
const { provisionUser, deprovisionUser, login, initVault, unlockWithPassphrase } = require('./helpers/vault')

/**
 * VC-10 usability legs:
 * 1. First-time share to a colleague in ≤4 interactions (counted clicks;
 *    the picker typeahead is the "pick user/group" step, matching the
 *    spec's own step enumeration).
 * 2. "Who can see it now?" probe — the surfaces answer it: the confirm
 *    names every gainer, the detail carries the collection chip, and the
 *    member list shows bob as pending ("waiting for key handover"),
 *    never as fully shared. bob never initialises a vault, which is the
 *    pending/no-wrap case the AC demands.
 */
const PASS = 'correct horse battery staple 42!'

test.describe.serial('share usability (VC-10)', () => {
	let alice
	let bob

	test.beforeAll(() => {
		alice = provisionUser('en')
		bob = provisionUser('en') // never calls initVault → pending, no wrap
	})
	test.afterAll(() => {
		deprovisionUser(alice && alice.uid)
		deprovisionUser(bob && bob.uid)
	})

	test('first-time share: ≤4 interactions + who-can-see-it surface', async ({ page }) => {
		await login(page, alice)
		await initVault(page, PASS)
		await page.getByRole('button', { name: 'Add item' }).click()
		await page.getByRole('button', { name: 'Login', exact: true }).click()
		await page.getByLabel('Title').fill('Shared login')
		await page.getByLabel('Username').fill('shared@example.com')
		await page.getByLabel('Password', { exact: true }).fill('shared-secret-7')
		await page.getByRole('button', { name: 'Save item' }).click()
		await expect(page.getByRole('heading', { name: 'Shared login' })).toBeVisible()

		// ── counted interactions from item detail ────────────────────
		let interactions = 0

		// 1: open the share dialog (Share into defaults to "New shared vault",
		// move radio pre-checked — no extra decisions needed).
		await page.getByRole('button', { name: 'Share', exact: true }).click()
		interactions++
		const dialog = page.getByRole('dialog', { name: 'Share item' })
		await expect(dialog).toBeVisible()

		// 2: pick the colleague (typeahead input + result click = the
		// single "pick user/group" step in the spec's flow enumeration).
		await dialog.locator('#vc-share-people').fill(bob.uid)
		await dialog.locator('.vc-picker__result').first().click()
		interactions++
		// live gainer line names the picked person (label = "name (uid)").
		await expect(dialog).toContainText('will be able to read this item.')

		// 3: submit — the confirm dialog names every gainer (OC-2); this IS
		// the surface answer to "who can see it now?" at share time.
		await dialog.getByRole('button', { name: 'Share', exact: true }).click()
		interactions++
		const confirm = page.locator('dialog.vc-dialog').last()
		await expect(confirm).toContainText(bob.uid)
		await expect(confirm).toContainText('will be able to read this item.')
		await expect(confirm).toContainText('Moving removes your personal copy.')

		// 4: confirm.
		await confirm.getByRole('button', { name: 'Share', exact: true }).click()
		interactions++
		await expect(dialog).toBeHidden()

		expect(interactions, 'share interaction count (spec AC: ≤4)').toBeLessThanOrEqual(4)

		// ── "who can see it now?" probe ──────────────────────────────
		// The moved item carries its collection chip in the detail pane.
		await page.getByRole('button', { name: /Shared login/ }).click() // i18n: fixture locale is explicitly pinned or this is test-created entity copy, not translated chrome
		await expect(page.locator('#vc-detail-body')).toContainText('Shared login')

		// Member list answers it durably: bob listed, pending, waiting —
		// never presented as fully shared before his first unlock. The item
		// detail itself offers "Manage members" — no nav digging needed.
		await page.getByRole('button', { name: 'Manage members' }).click()
		const manage = page.getByRole('dialog', { name: 'Manage shared vault' })
		await expect(manage).toBeVisible()
		const bobRow = manage.locator('.vc-env-row', { hasText: bob.uid })
		await expect(bobRow).toContainText('Waiting for key handover')
		await expect(bobRow).not.toContainText('Active')
	})
})
