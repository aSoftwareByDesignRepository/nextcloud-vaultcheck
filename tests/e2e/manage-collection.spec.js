// @ts-check
'use strict'
const { test, expect } = require('@playwright/test')
const AxeBuilder = require('@axe-core/playwright').default
const { provisionUser, deprovisionUser, login, initVault, unlockWithPassphrase, lockVault } = require('./helpers/vault')

/**
 * Manage-collection dialog journey (VC-10): one people picker for users
 * and groups, keyboard-complete add (Enter picks the first result and
 * never submits the dialog), rename-by-Enter saves without closing,
 * no duplicate "Role" labels, and a clean axe pass with the dialog open.
 */
const PASS = 'correct horse battery staple 42!'

test.describe.serial('manage collection dialog', () => {
	let alice
	let bob

	test.beforeAll(() => {
		alice = provisionUser('en')
		bob = provisionUser('en')
	})
	test.afterAll(() => {
		deprovisionUser(alice && alice.uid)
		deprovisionUser(bob && bob.uid)
	})

	test('add via keyboard, rename via Enter, axe-clean dialog', async ({ page }) => {
		await login(page, alice)
		await page.goto('/apps/vaultcheck/', { waitUntil: 'domcontentloaded' })
		await initVault(page, PASS)
		await lockVault(page)
		await page.context().clearCookies()
		await login(page, bob)
		await page.goto('/apps/vaultcheck/', { waitUntil: 'domcontentloaded' })
		await initVault(page, PASS)
		await page.context().clearCookies()

		await login(page, alice)
		await page.goto('/apps/vaultcheck/', { waitUntil: 'domcontentloaded' })
		await unlockWithPassphrase(page, PASS)
		await page.getByRole('button', { name: /New shared vault/ }).click() // i18n: fixture locale is explicitly pinned or this is test-created entity copy, not translated chrome
		await page.getByLabel('New vault name').fill('Ops vault')
		await page.getByRole('button', { name: 'Create vault' }).click()

		const manage = page.getByRole('dialog', { name: 'Manage shared vault' })
		await expect(manage).toBeVisible()
		// members area shows a loading state first, never a blank void
		await expect(manage).not.toContainText('No members yet.')

		// axe over the open dialog surface
		const results = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa']).analyze()
		expect(results.violations, `manage dialog: ${results.violations.map(v => v.id).join(',')}`).toEqual([])

		// exactly one exact "Role" label (the add-form select); member
		// selects carry "Role for <name>" aria-labels
		await expect(manage.getByLabel('Role', { exact: true })).toHaveCount(1)
		await expect(manage.getByLabel('Add people or groups', { exact: true })).toHaveCount(1)

		// keyboard add: type, Enter picks the first result (dialog stays open)
		const addBtn = manage.getByRole('button', { name: 'Add people' })
		await expect(addBtn).toBeDisabled()
		await manage.locator('#vc-coll-add-people').fill(bob.uid)
		await manage.locator('.vc-picker__result').first().waitFor()
		await manage.locator('#vc-coll-add-people').press('Enter')
		await expect(manage).toBeVisible()
		await expect(addBtn).toBeEnabled()
		await addBtn.click()
		const bobRow = manage.locator('.vc-env-row', { hasText: bob.uid })
		await expect(bobRow).toBeVisible()
		await expect(bobRow).not.toContainText('Active')
		await expect(addBtn).toBeDisabled()

		// rename: Enter in the name field saves and keeps the dialog open
		const nameInput = manage.locator('#vc-coll-rename')
		const saveName = manage.getByRole('button', { name: 'Save name' })
		await expect(saveName).toBeDisabled()
		await nameInput.fill('Ops vault renamed')
		await expect(saveName).toBeEnabled()
		await nameInput.press('Enter')
		await expect(manage).toBeVisible()
		await expect(saveName).toBeDisabled()
	})
})
