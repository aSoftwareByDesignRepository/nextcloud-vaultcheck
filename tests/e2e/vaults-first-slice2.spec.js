// @ts-check
'use strict'
const { test, expect } = require('@playwright/test')
const { provisionUser, deprovisionUser, login, initVault, unlockWithPassphrase } = require('./helpers/vault')

/**
 * Slice 2 of the vaults-first overview (FM-06 editor organization visible
 * on create, FM-07 share flow collapse):
 * - AC-6.1 create form exposes Folder/Tags/Favorite without expanding.
 * - AC-6.2 exactly one More options disclosure remains for advanced fields.
 * - AC-7.3 new-vault share path has an editable name defaulting to the title.
 * - AC-7.1 choosing an existing populated vault shows the live recipient
 *   line immediately (before submit).
 * - AC-7.2 submitting with zero picked people on that vault reaches the
 *   confirm naming its current members (no empty-picker dead end).
 */
const PASS = 'correct horse battery staple 42!'

async function apiGet(page, path) {
	return page.evaluate(async (p) => {
		const res = await fetch('/apps/vaultcheck/api/v1' + p, {
			headers: { requesttoken: window.OC.requestToken, Accept: 'application/json' },
			credentials: 'same-origin',
		})
		return await res.json().catch(() => ({}))
	}, path)
}

test.describe.serial('vaults-first slice 2: editor organization + share flow', () => {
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

	test('FM-06 create editor shows organization fields; one More options disclosure', async ({ page }) => {
		await login(page, alice)
		await initVault(page, PASS)
		await page.getByRole('button', { name: 'Add item' }).click()
		await page.getByRole('button', { name: 'Login', exact: true }).click()
		const editor = page.getByRole('dialog', { name: 'New item' })
		await expect(editor).toBeVisible()

		// AC-6.1: Folder / Tags / Favorite are primary create fields.
		await expect(editor.getByLabel('Folder', { exact: true })).toBeVisible()
		await expect(editor.getByLabel('Tags (comma separated)')).toBeVisible()
		await expect(editor.getByLabel('Mark as favorite')).toBeVisible()

		// AC-6.2: exactly one disclosure, holding advanced/secret fields.
		await expect(editor.locator('details')).toHaveCount(1)
		await expect(editor.locator('details summary')).toHaveText('More options')
		await expect(editor.locator('details').getByLabel('Folder', { exact: true })).toHaveCount(0)
		await expect(editor.locator('details').getByLabel('Tags (comma separated)')).toHaveCount(0)
		await expect(editor.locator('details').getByLabel('Mark as favorite')).toHaveCount(0)
		const totp = editor.getByLabel('TOTP secret (Base32, optional)')
		await expect(totp).toBeHidden()
		await editor.getByText('More options', { exact: true }).click()
		await expect(totp).toBeVisible()
		await expect(editor.locator('details').getByLabel('Folder', { exact: true })).toHaveCount(0)
		await page.keyboard.press('Escape')
		await expect(editor).toBeHidden()
	})

	test('FM-07.3/7.1 new share vault name defaults to title and is editable', async ({ page }) => {
		await login(page, alice)
		await page.goto('/apps/vaultcheck/', { waitUntil: 'domcontentloaded' })
		await unlockWithPassphrase(page, PASS)
		await page.getByRole('button', { name: 'New item' }).click()
		await page.getByRole('button', { name: 'Login', exact: true }).click()
		await page.getByLabel('Title').fill('Slice2 Share Title')
		await page.getByLabel('Username').fill('slice2@example.com')
		await page.getByLabel('Password', { exact: true }).fill('slice2-secret-42')
		await page.getByRole('button', { name: 'Save item' }).click()
		await expect(page.getByRole('heading', { name: 'Slice2 Share Title' })).toBeVisible()

		await page.getByRole('button', { name: 'Share', exact: true }).click()
		const dialog = page.getByRole('dialog', { name: 'Share item' })
		await expect(dialog).toBeVisible()
		const nameField = dialog.getByLabel('New vault name')
		await expect(nameField).toBeVisible()
		await expect(nameField).toHaveValue('Slice2 Share Title')
		await nameField.fill('Renamed slice vault')

		await dialog.locator('#vc-share-people').fill(bob.uid)
		await dialog.locator('.vc-picker__result').first().click()
		await expect(dialog).toContainText(bob.uid)
		await dialog.getByRole('button', { name: 'Share', exact: true }).click()
		const confirm = page.locator('dialog.vc-dialog').last()
		await expect(confirm).toContainText('will be able to read this item.')
		await confirm.getByRole('button', { name: 'Share', exact: true }).click()
		await expect(dialog).toBeHidden()

		// AC-7.3: the created vault carries the edited name.
		await expect(page.locator('#vc-vault-nav-section a[data-vault-scope]').first())
			.toContainText('Renamed slice vault')
		const colls = await apiGet(page, '/collections')
		expect((colls.collections || []).length).toBeGreaterThan(0)
	})

	test('FM-07.1/7.2 existing vault: instant recipient line; zero-pick submit confirms members', async ({ page }) => {
		await login(page, alice)
		await page.goto('/apps/vaultcheck/', { waitUntil: 'domcontentloaded' })
		await unlockWithPassphrase(page, PASS)
		await page.getByRole('button', { name: 'New item' }).click()
		await page.getByRole('button', { name: 'Login', exact: true }).click()
		const editor = page.getByRole('dialog', { name: 'New item' })
		await editor.getByLabel('Title', { exact: true }).fill('Slice2 Existing Vault Share')
		await editor.getByLabel('Username', { exact: true }).fill('existing@example.com')
		await editor.getByLabel('Password', { exact: true }).fill('existing-secret-42')
		await editor.getByLabel('Save to').selectOption({ label: 'My Vault' })
		await editor.getByRole('button', { name: 'Save item' }).click()
		await expect(page.getByRole('heading', { name: 'Slice2 Existing Vault Share' })).toBeVisible()

		await page.getByRole('button', { name: 'Share', exact: true }).click()
		const dialog = page.getByRole('dialog', { name: 'Share item' })
		await expect(dialog).toBeVisible()
		// New-vault name field is hidden once an existing destination is chosen.
		await dialog.getByLabel('Share into').selectOption({ label: 'Renamed slice vault' })
		await expect(dialog.getByLabel('New vault name')).toBeHidden()
		// AC-7.1: live recipient line lists current members immediately.
		await expect(dialog.locator('p[role="status"]')).toContainText('will be able to read this item.')
		await expect(dialog.locator('p[role="status"]')).toContainText(bob.uid)
		// AC-7.2: zero picked people still reaches confirm naming members.
		await dialog.getByRole('button', { name: 'Share', exact: true }).click()
		const confirm = page.locator('dialog.vc-dialog').last()
		await expect(confirm).toBeVisible()
		await expect(confirm).toContainText(bob.uid)
		await expect(confirm).toContainText('will be able to read this item.')
		await expect(page.locator('#vc-status-live')).not.toContainText('Add at least one person or group.')
		await confirm.getByRole('button', { name: 'Share', exact: true }).click()
		await expect(dialog).toBeHidden()
		const items = await apiGet(page, '/items')
		// The first test item moved into the vault, plus this one = 2 shared.
		expect((items.items || []).filter((i) => i.collection_id).length).toBeGreaterThanOrEqual(2)
	})
})
