// @ts-check
'use strict'
const { test, expect } = require('@playwright/test')
const { provisionUser, deprovisionUser, login, initVault, unlockWithPassphrase, lockVault } = require('./helpers/vault')

/**
 * VC-03 slice-1 happy path (serial — one vault lifecycle):
 * init ceremony (OC-1) → create login (CSPRNG generate, copy-without-reveal,
 * TOTP) → edit → wrong-passphrase sentence (never a raw code) → unlock →
 * recovery-key unlock → VC-16 search filter → delete.
 */
test.describe.serial('vault lifecycle', () => {
	const passphrase = 'correct horse battery staple 42!'
	let user
	let recoveryDisplay = ''
	let generatedPassword = ''

	test.beforeAll(() => { user = provisionUser('en') })
	test.afterAll(() => deprovisionUser(user && user.uid))

	test.beforeEach(async ({ page }) => {
		await login(page, user)
		await page.goto('/apps/vaultcheck/', { waitUntil: 'domcontentloaded' })
	})

	test('init vault with recovery-key ceremony', async ({ page }) => {
		recoveryDisplay = await initVault(page, passphrase)
		expect(recoveryDisplay.split('-')).toHaveLength(8)
		await expect(page.getByText('Your vault is empty.')).toBeVisible()
	})

	test('create login with generated password and TOTP', async ({ page }) => {
		await unlockWithPassphrase(page, passphrase)
		await page.getByRole('button', { name: 'Add item' }).click()
		await page.getByRole('button', { name: 'Login', exact: true }).click()
		await expect(page.getByRole('dialog', { name: 'New item' })).toBeVisible()
		await page.getByLabel('Title').fill('Example login')
		await page.getByLabel('Username').fill('alice@example.com')
		await page.getByRole('button', { name: 'Generate password' }).click()
		await expect.poll(async () => page.getByLabel('Password', { exact: true }).inputValue())
			.toMatch(/.{20}/)
		// 20261215: the generated secret is REVEALED for review, never blind.
		await expect.poll(async () => page.getByLabel('Password', { exact: true }).evaluate(el => el.type))
			.toBe('text')
		await expect(page.getByText(/shown so you can check it/)).toBeVisible() // i18n: fixture locale is explicitly pinned or this is test-created entity copy, not translated chrome
		await expect(page.getByRole('button', { name: 'Copy Password' })).toBeEnabled()
		generatedPassword = await page.getByLabel('Password', { exact: true }).inputValue()
		// Create dialogs keep advanced fields behind "More options" (§3.9).
		await page.getByText('More options').click()
		await page.getByLabel('Website').fill('https://example.com')
		await page.getByLabel(/TOTP secret/).fill('JBSWY3DPEHPK3PXP')
		await page.getByLabel('Notes').fill('staging credentials')
		await page.getByRole('button', { name: 'Save item' }).click()
		await expect(page.getByRole('heading', { name: 'Example login' })).toBeVisible()
		// Copy-without-reveal default: plaintext password not in the DOM text.
		// (The detail is a dialog now — its content lives outside #app-content.)
		const text = await page.locator('#vc-detail').innerText()
		expect(text).not.toContain(generatedPassword)
		await page.getByRole('button', { name: /Reveal Password/i }).click() // i18n: fixture locale is explicitly pinned or this is test-created entity copy, not translated chrome
		await expect(page.locator('#vc-detail')).toContainText(generatedPassword)
		// TOTP code + countdown render (sha256 default, 6 digits).
		await expect.poll(async () => page.locator('.vc-totp__code').innerText())
			.toMatch(/^\d{6}$/)
		await expect(page.locator('.vc-totp__countdown')).toContainText(/code in|Sekunde/)
		await page.getByRole('button', { name: /Hide Password/i }).click() // i18n: fixture locale is explicitly pinned or this is test-created entity copy, not translated chrome
	})

	test('edit item title', async ({ page }) => {
		await unlockWithPassphrase(page, passphrase)
		await page.getByRole('button', { name: /Example login/ }).click() // i18n: fixture locale is explicitly pinned or this is test-created entity copy, not translated chrome
		await page.getByRole('button', { name: 'Edit', exact: true }).click()
		await page.getByLabel('Title').fill('Example login edited')
		await page.getByRole('button', { name: 'Save item' }).click()
		await expect(page.getByRole('heading', { name: 'Example login edited' })).toBeVisible()
	})

	test('wrong passphrase shows sentence, never a raw error code', async ({ page }) => {
		await unlockWithPassphrase(page, passphrase)
		await lockVault(page)
		await page.getByLabel('Vault passphrase').fill('definitely the wrong passphrase')
		await page.getByRole('button', { name: 'Unlock', exact: true }).click()
		await expect(page.locator('#vc-toasts').getByRole('alert')).toContainText('Wrong passphrase or corrupted vault')
		const text = await page.locator('#app-content').innerText()
		expect(text).not.toContain('wrong_passphrase_or_corrupt')
	})

	test('unlock with recovery key', async ({ page }) => {
		await page.getByRole('button', { name: 'Use recovery key instead' }).click()
		await page.getByRole('textbox', { name: 'Recovery key' }).fill(recoveryDisplay)
		await page.getByRole('button', { name: 'Unlock with recovery key' }).click()
		await expect(page.getByRole('button', { name: 'Lock vault' })).toBeVisible()
		await expect(page.getByRole('button', { name: /Example login edited/ })).toBeVisible() // i18n: fixture locale is explicitly pinned or this is test-created entity copy, not translated chrome
	})

	test('client-side search filter (VC-16)', async ({ page }) => {
		await unlockWithPassphrase(page, passphrase)
		// Pass-24 (owner): Recipe A panel + search are visible by default —
		// no toggle hunt. Filtering is live; there is no Apply step.
		await expect(page.locator('#vc-filter-panel')).toBeVisible()
		await expect(page.getByLabel('Search items', { exact: true })).toBeVisible()
		await page.getByLabel('Search items', { exact: true }).fill('edited')
		await expect(page.getByRole('button', { name: /Example login edited/ })).toBeVisible() // i18n: fixture locale is explicitly pinned or this is test-created entity copy, not translated chrome
		await page.getByLabel('Search items', { exact: true }).fill('no-such-item-zzz')
		await expect(page.getByText('No items match your filters. Clear the filters or add a new item.')).toBeVisible()
		// The empty state's one primary exit now clears the filters
		// (was always "Add item" — a dead end when filtering).
		await page.getByRole('button', { name: 'Clear filters', exact: true }).click()
		await expect(page.getByRole('button', { name: /Example login edited/ })).toBeVisible() // i18n: fixture locale is explicitly pinned or this is test-created entity copy, not translated chrome
		await page.getByLabel('Search items', { exact: true }).fill('edited')
		// Vaults-first slice: the chips' "Clear all" is the single
		// clear-everything owner (panel Clear button deleted).
		await page.getByRole('button', { name: 'Clear all', exact: true }).click()
		await expect(page.getByRole('button', { name: /Example login edited/ })).toBeVisible() // i18n: fixture locale is explicitly pinned or this is test-created entity copy, not translated chrome
	})

	test('tab-session restore: reload keeps unlock, manual lock clears it', async ({ page }) => {
		// Owner decision 2026-12-15: passphrase once per TAB session.
		// Reload (the Nextcloud-navigation wipe) must restore silently;
		// an explicit Lock must clear the session wrap for good.
		await unlockWithPassphrase(page, passphrase)
		await expect(page.getByRole('button', { name: /Example login edited/ })).toBeVisible() // i18n: fixture locale is explicitly pinned or this is test-created entity copy, not translated chrome
		await page.reload({ waitUntil: 'domcontentloaded' })
		await expect(page.getByRole('button', { name: 'Lock vault' })).toBeVisible()
		await expect(page.getByRole('button', { name: /Example login edited/ })).toBeVisible() // i18n: fixture locale is explicitly pinned or this is test-created entity copy, not translated chrome
		await expect(page.getByLabel('Vault passphrase')).toBeHidden()
		await lockVault(page)
		await page.reload({ waitUntil: 'domcontentloaded' })
		await expect(page.getByLabel('Vault passphrase')).toBeVisible()
		await unlockWithPassphrase(page, passphrase)
	})

	test('delete item with confirm', async ({ page }) => {
		await unlockWithPassphrase(page, passphrase)
		await page.getByRole('button', { name: /Example login edited/ }).click() // i18n: fixture locale is explicitly pinned or this is test-created entity copy, not translated chrome
		await page.getByRole('button', { name: 'Delete', exact: true }).click()
		await expect(page.getByRole('dialog', { name: 'Delete this item?' })).toBeVisible()
		await page.getByRole('button', { name: 'Delete item' }).click()
		await expect(page.getByText('Your vault is empty.')).toBeVisible()
	})

	test('overview: sort select, type pills, search highlight + shortcut (pass-24, vaults-first)', async ({ page }) => {
		await unlockWithPassphrase(page, passphrase)
		async function addLogin(title, username) {
			await page.getByRole('button', { name: 'New item', exact: true }).click()
			await page.getByRole('button', { name: 'Login', exact: true }).click()
			const dialog = page.getByRole('dialog', { name: 'New item' })
			await expect(dialog).toBeVisible()
			await dialog.getByLabel('Title').fill(title)
			await dialog.getByLabel('Username').fill(username)
			await dialog.getByRole('button', { name: 'Generate password' }).click()
			await dialog.getByRole('button', { name: 'Save item' }).click()
			await expect(page.getByRole('heading', { name: title })).toBeVisible()
			// The detail opens as a modal dialog — dismiss it before the
			// next page-level action (the backdrop blocks the list/header).
			await page.locator('#vc-detail').getByRole('button', { name: 'Back to list' }).click()
			await expect(page.locator('#vc-detail')).toBeHidden()
		}
		await addLogin('Zebra Bank', 'zoe@bank.example')
		await addLogin('Aardvark Mail', 'alice@mail.example')
		// Detail dialog: row click opens it, Back dismisses it.
		await page.getByRole('button', { name: /Zebra Bank/ }).click()
		await expect(page.locator('#vc-detail')).toBeVisible()
		await page.getByRole('button', { name: 'Back to list' }).click()
		await expect(page.locator('#vc-detail')).toBeHidden()
		await expect(page.locator('#vc-vault')).not.toContainText('Select an item to view its details')
		await expect(page.locator('.vc-workspace')).not.toHaveClass(/vc-workspace--has-detail/)
		// AC-2.1: exactly one filter band — the type pills live INSIDE
		// the Recipe A panel now, and Sort sits in the list head.
		await expect(page.locator('#vc-filter-panel #vc-type-pills')).toBeVisible()
		await expect(page.locator('.vc-list-head #vc-filter-sort')).toBeVisible()
		await expect(page.locator('#vc-filter-clear')).toHaveCount(0)
		const rows = page.locator('#vc-item-list .vc-item-row')
		// Default sort (favorites, then name): Aardvark before Zebra.
		await expect(rows).toHaveCount(2)
		await expect(rows.first()).toContainText('Aardvark Mail')
		await expect(rows.last()).toContainText('Zebra Bank')
		await expect(page.locator('#vc-list-count')).toContainText('2 items')
		// Sort select flips the order live.
		await page.getByLabel('Sort by').selectOption('titleDesc')
		await expect(rows.first()).toContainText('Zebra Bank')
		await page.getByLabel('Sort by').selectOption('titleAsc')
		await expect(rows.first()).toContainText('Aardvark Mail')
		await page.getByLabel('Sort by').selectOption('newest')
		await expect(rows).toHaveCount(2)
		await page.getByLabel('Sort by').selectOption('fav')
		// Type pills (Recipe B): a type with no items empties the list,
		// the count says "0 of 2", and Clear filters is the way back.
		await page.getByRole('button', { name: 'Secure notes', exact: true }).click()
		await expect(page.locator('#vc-list-count')).toContainText('0 of 2 items')
		await expect(page.getByText('No items match your filters. Clear the filters or add a new item.')).toBeVisible()
		await page.getByRole('button', { name: 'Clear filters', exact: true }).click()
		await expect(rows).toHaveCount(2)
		// AC-2.3: Sort is not a filter — clearing filters keeps it.
		await page.getByLabel('Sort by').selectOption('titleDesc')
		await page.getByRole('button', { name: 'Secure notes', exact: true }).click()
		await page.getByRole('button', { name: 'Clear filters', exact: true }).click()
		await expect(page.getByLabel('Sort by')).toHaveValue('titleDesc')
		await expect(rows.first()).toContainText('Zebra Bank')
		await page.getByLabel('Sort by').selectOption('fav')
		// Live search highlights the match in the row and counts results.
		await page.getByLabel('Search items', { exact: true }).fill('aardvark')
		await expect(rows).toHaveCount(1)
		await expect(page.locator('#vc-list-count')).toContainText('1 of 2 items')
		await expect(page.locator('#vc-item-list mark.vc-match')).toContainText('Aardvark')
		// The × clears the search without a dialog or page reload.
		await page.getByRole('button', { name: 'Clear search' }).click()
		await expect(rows).toHaveCount(2)
		// '/' anywhere (outside a field) focuses search.
		await page.locator('#vc-list-count').click()
		await page.keyboard.press('/')
		await expect(page.getByLabel('Search items', { exact: true })).toBeFocused()
	})
})
