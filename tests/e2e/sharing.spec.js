// @ts-check
'use strict'
const { test, expect } = require('@playwright/test')
const { provisionUser, deprovisionUser, login, initVault, unlockWithPassphrase, lockVault, occ } = require('./helpers/vault')

/**
 * VC-08/09/10/15 slice-2 sharing (serial — two vaults, one collection):
 * alice creates the collection and adds bob (pending → wrap fulfilled
 * by alice's client → bob acks on unlock) → bob (viewer) reads the
 * shared item but sees no Edit → alice edits (revision written) →
 * alice removes bob → alice's next unlock rotates the CK (mandatory
 * ceremony) → bob's stream loses the collection and the item's
 * wrapped_cek on the server has changed (his snapshot cannot decrypt).
 */
const PASS = 'correct horse battery staple 42!'

async function setupAs(page, user) {
	await login(page, user)
	await page.goto('/apps/vaultcheck/', { waitUntil: 'domcontentloaded' })
}

async function apiGet(page, path) {
	return page.evaluate(async (p) => {
		const res = await fetch('/apps/vaultcheck/api/v1' + p, {
			headers: { requesttoken: window.OC.requestToken, Accept: 'application/json' },
			credentials: 'same-origin',
		})
		return { status: res.status, body: await res.json().catch(() => ({})) }
	}, path)
}

test.describe.serial('collection sharing lifecycle', () => {
	let alice
	let bob
	let carol
	let wrappedBefore = ''
	let wrappedAfter = ''

	test.beforeAll(() => {
		alice = provisionUser('en')
		bob = provisionUser('en')
		carol = provisionUser('en')
	})
	test.afterAll(() => {
		deprovisionUser(alice && alice.uid)
		deprovisionUser(bob && bob.uid)
		deprovisionUser(carol && carol.uid)
	})

	test('alice and bob initialise vaults', async ({ page }) => {
		await setupAs(page, alice)
		await initVault(page, PASS)
		await lockVault(page)
		await page.context().clearCookies()
		await setupAs(page, bob)
		await initVault(page, PASS)
	})

	test('alice creates a collection and adds bob as viewer', async ({ page }) => {
		await setupAs(page, alice)
		await unlockWithPassphrase(page, PASS)
		await page.getByRole('button', { name: /New shared vault/ }).click() // i18n: fixture locale is explicitly pinned or this is test-created entity copy, not translated chrome
		await expect(page.getByRole('dialog', { name: 'Shared vaults' })).toBeVisible()
		await page.getByLabel('New vault name').fill('Team vault')
		await page.getByRole('button', { name: 'Create vault' }).click()
		await expect(page.getByRole('dialog', { name: 'Manage shared vault' })).toBeVisible()
		const manage = page.getByRole('dialog', { name: 'Manage shared vault' })
		// one people picker (people + groups), never two identical boxes
		await expect(manage.getByLabel('Add people or groups', { exact: true })).toHaveCount(1)
		// Add stays disabled until a pick exists — no silent no-op button
		await expect(manage.getByRole('button', { name: 'Add people' })).toBeDisabled()
		// picker: type bob's uid, choose the result, add with default viewer role
		await page.locator('#vc-coll-add-people').fill(bob.uid)
		await page.locator('.vc-picker__result').first().click()
		await expect(manage.getByRole('button', { name: 'Add people' })).toBeEnabled()
		await manage.getByRole('button', { name: 'Add people' }).click()
		// chips clear after a successful add (no stale re-add)
		await expect(manage.getByRole('button', { name: 'Add people' })).toBeDisabled()
		await expect(page.getByRole('dialog', { name: 'Manage shared vault' }))
			.toContainText(bob.uid)
		// capture server state: bob pending/active + has wrap after fulfil
		await expect.poll(async () => {
			const r = await apiGet(page, '/collections')
			const coll = (r.body.collections || [])[0] || {}
			return coll.collection_id || 0
		}).toBeGreaterThan(0)
	})

	test('alice saves an item into the collection', async ({ page }) => {
		await setupAs(page, alice)
		await unlockWithPassphrase(page, PASS)
		await page.getByRole('button', { name: 'Add item' }).click()
		await page.getByRole('button', { name: 'Login', exact: true }).click()
		await page.getByLabel('Title').fill('Shared login')
		await page.getByLabel('Username').fill('team@example.com')
		await page.getByLabel('Password', { exact: true }).fill('shared-secret-42')
		await page.getByLabel('Save to').selectOption({ label: 'Team vault' })
		await page.getByRole('button', { name: 'Save item' }).click()
		await expect(page.getByRole('heading', { name: 'Shared login' })).toBeVisible()
		const items = await apiGet(page, '/items')
		const shared = (items.body.items || []).find((i) => i.collection_id)
		expect(shared).toBeTruthy()
		wrappedBefore = shared.wrapped_cek
	})

	test('alice quick-shares a personal item into the collection (VC-10 confirm)', async ({ page }) => {
		await setupAs(page, alice)
		await unlockWithPassphrase(page, PASS)
		// personal item first (My Vault zone by default). 'Add item' only
		// exists in the empty state, so use the page-action 'New item'.
		await page.getByRole('button', { name: 'New item' }).click()
		await page.getByRole('button', { name: 'Login', exact: true }).click()
		await page.getByLabel('Title').fill('Quick share me')
		await page.getByLabel('Username').fill('quick@example.com')
		await page.getByLabel('Password', { exact: true }).fill('quick-secret-42')
		await page.getByRole('button', { name: 'Save item' }).click()
		await expect(page.getByRole('heading', { name: 'Quick share me' })).toBeVisible()
		const before = await apiGet(page, '/items')
		const personal = (before.body.items || []).find((i) => !i.collection_id)
		expect(personal).toBeTruthy()
		// quick-share: existing collection, pick bob, confirm names him
		await page.getByRole('button', { name: 'Share', exact: true }).click()
		await expect(page.getByRole('dialog', { name: 'Share item' })).toBeVisible()
		await page.getByLabel('Share into').selectOption({ label: 'Team vault' })
		await page.locator('#vc-share-people').fill(bob.uid)
		await page.locator('.vc-picker__result').first().click()
		await expect(page.getByRole('dialog', { name: 'Share item' })).toContainText(bob.uid)
		await page.getByRole('dialog', { name: 'Share item' }).getByRole('button', { name: 'Share', exact: true }).click()
		const confirm = page.locator('dialog.vc-dialog').last()
		await expect(confirm).toContainText(bob.uid)
		await expect(confirm).toContainText('Moving removes your personal copy.')
		await confirm.getByRole('button', { name: 'Share', exact: true }).click()
		await expect(page.getByRole('dialog', { name: 'Share item' })).toBeHidden()
		// loadItems() resets the detail pane; reopen the moved row
		await page.getByRole('button', { name: /Quick share me/ }).click() // i18n: fixture locale is explicitly pinned or this is test-created entity copy, not translated chrome
		await expect(page.getByRole('heading', { name: 'Quick share me' })).toBeVisible()
		await expect(page.locator('#vc-detail-body')).toContainText('Team vault')
		const after = await apiGet(page, '/items')
		const moved = (after.body.items || []).find((i) => i.item_id === personal.item_id)
		expect(moved.collection_id).toBeTruthy()
	})

	test('vaults-first: sidebar places scope the list (AC-1.2/4.1/4.2/4.3/4.5)', async ({ page }) => {
		await setupAs(page, alice)
		await unlockWithPassphrase(page, PASS)
		// AC-1.1: the shared vault is a sidebar place, role as hint.
		const collLink = page.locator('#vc-vault-nav-section a[data-vault-scope]').first()
		await expect(collLink).toContainText('Team vault')
		await expect(collLink).toContainText('Manager')
		await collLink.click()
		// AC-1.2/4.1: scoped list — H2 names the vault, aria-current set,
		// only its two items, and the count denominator is the scope.
		await expect(page.locator('#vc-list-title')).toHaveText('Team vault')
		await expect(collLink).toHaveAttribute('aria-current', 'page')
		const rows = page.locator('#vc-item-list .vc-item-row')
		await expect(rows).toHaveCount(2)
		await expect(page.locator('#vc-list-count')).toContainText('2 items')
		// AC-4.2: filtering inside the scope counts against the scope.
		await page.getByLabel('Search items', { exact: true }).fill('quick share')
		await expect(rows).toHaveCount(1)
		await expect(page.locator('#vc-list-count')).toContainText('1 of 2 items')
		await page.getByRole('button', { name: 'Clear all', exact: true }).click()
		await expect(rows).toHaveCount(2)
		// AC-4.3: manager in-context — one click to the manage dialog.
		await page.locator('#vc-vault-people').click()
		await expect(page.getByRole('dialog', { name: 'Manage shared vault' })).toBeVisible()
		await page.keyboard.press('Escape')
		await expect(page.getByRole('dialog', { name: 'Manage shared vault' })).toBeHidden()
		// AC-4.5: creating while scoped lands in that vault by default.
		await page.getByRole('button', { name: 'New item' }).click()
		await page.getByRole('button', { name: 'Login', exact: true }).click()
		await page.getByLabel('Title').fill('Scoped login')
		await page.getByLabel('Username').fill('scoped@example.com')
		await page.getByLabel('Password', { exact: true }).fill('scoped-secret-42')
		const zoneText = await page.getByLabel('Save to').evaluate((sel) => sel.options[sel.selectedIndex].textContent)
		expect(zoneText).toBe('Team vault')
		await page.getByRole('button', { name: 'Save item' }).click()
		await expect(page.getByRole('heading', { name: 'Scoped login' })).toBeVisible()
		// The save opened the item's detail dialog — close it before
		// touching the nav (the modal blocks page-level clicks).
		await page.locator('#vc-detail').getByRole('button', { name: 'Back to list' }).click()
		await expect(page.locator('#vc-detail')).toBeHidden()
		// AC-1.3: My Vault shows only personal items (alice has none left),
		// All items returns the grouped view.
		await page.locator('#app-navigation a[href$="#vault-mine"]').click()
		await expect(page.locator('#vc-list-title')).toHaveText('My Vault')
		await expect(rows).toHaveCount(0)
		await expect(page.getByText('No items in this vault yet.')).toBeVisible()
		await page.locator('#app-navigation a[href$="#vault-all"]').click()
		await expect(page.locator('#vc-list-title')).toHaveText('All items')
		await expect(rows).toHaveCount(3)
	})

	test('bob unlocks, acks and reads as viewer (no Edit affordance)', async ({ page }) => {
		await setupAs(page, bob)
		await unlockWithPassphrase(page, PASS)
		// collection section + decrypted title only exist after unseal+ack
		await expect(page.getByRole('button', { name: /Shared login/ })).toBeVisible() // i18n: fixture locale is explicitly pinned or this is test-created entity copy, not translated chrome
		await expect(page.locator('#vc-item-list')).toContainText('Team vault')
		await page.getByRole('button', { name: /Shared login/ }).click() // i18n: fixture locale is explicitly pinned or this is test-created entity copy, not translated chrome
		await expect(page.getByRole('heading', { name: 'Shared login' })).toBeVisible()
		await expect(page.getByRole('button', { name: 'Edit', exact: true })).toHaveCount(0)
		await expect(page.getByRole('button', { name: 'Delete', exact: true })).toHaveCount(0)
	})

	test('alice edits the shared item; bob sees history with version 1', async ({ page }) => {
		await setupAs(page, alice)
		await unlockWithPassphrase(page, PASS)
		await page.getByRole('button', { name: /Shared login/ }).click() // i18n: fixture locale is explicitly pinned or this is test-created entity copy, not translated chrome
		await page.getByRole('button', { name: 'Edit', exact: true }).click()
		await page.getByLabel('Title').fill('Shared login v2')
		await page.getByRole('button', { name: 'Save item' }).click()
		await expect(page.getByRole('heading', { name: 'Shared login v2' })).toBeVisible()
		await page.context().clearCookies()
		await setupAs(page, bob)
		await unlockWithPassphrase(page, PASS)
		await page.getByRole('button', { name: /Shared login v2/ }).click() // i18n: fixture locale is explicitly pinned or this is test-created entity copy, not translated chrome
		await page.getByRole('button', { name: 'History' }).click()
		await expect(page.getByRole('dialog', { name: 'Item history' })).toBeVisible()
		await expect(page.getByRole('dialog', { name: 'Item history' })).toContainText('Version 1')
		await page.keyboard.press('Escape')
	})

	test('alice restores version 1 from history (VC-15)', async ({ page }) => {
		await setupAs(page, alice)
		await unlockWithPassphrase(page, PASS)
		await page.getByRole('button', { name: /Shared login v2/ }).click() // i18n: fixture locale is explicitly pinned or this is test-created entity copy, not translated chrome
		await page.getByRole('button', { name: 'History' }).click()
		await expect(page.getByRole('dialog', { name: 'Item history' })).toBeVisible()
		const row = page.locator('.vc-env-row', { hasText: 'Version 1' })
		await expect(row).toContainText('Shared login')
		await row.getByRole('button', { name: 'Restore' }).click()
		const confirm = page.locator('dialog.vc-dialog').last()
		await expect(confirm).toContainText('Restore version 1?')
		await confirm.getByRole('button', { name: 'Restore', exact: true }).click()
		await expect(page.getByRole('heading', { name: 'Shared login', exact: true })).toBeVisible()
	})

	test('alice removes bob; next alice unlock rotates the key', async ({ page }) => {
		await setupAs(page, alice)
		await unlockWithPassphrase(page, PASS)
		await page.getByRole('button', { name: /New shared vault/ }).click() // i18n: fixture locale is explicitly pinned or this is test-created entity copy, not translated chrome
		await page.getByRole('button', { name: 'Manage members' }).first().click()
		await expect(page.getByRole('dialog', { name: 'Manage shared vault' })).toBeVisible()
		const row = page.locator('.vc-env-row', { hasText: bob.uid })
		await row.getByRole('button', { name: 'Remove' }).click()
		await expect(page.getByRole('dialog', { name: 'Remove member?' })).toBeVisible()
		await page.getByRole('button', { name: 'Remove', exact: true }).last().click()
		await expect(page.getByRole('dialog', { name: 'Manage shared vault' }).getByRole('button', { name: 'Add people' })).toBeVisible()
		// close the manage/collections dialogs before using page actions —
		// poll the real open-dialog count after each Escape (no fixed sleeps)
		for (let i = 0; i < 4; i++) {
			const before = await page.evaluate(() => document.querySelectorAll('dialog[open]').length)
			if (!before) break
			await page.keyboard.press('Escape')
			await expect
				.poll(() => page.evaluate(() => document.querySelectorAll('dialog[open]').length), { timeout: 5_000 })
				.toBeLessThan(before)
		}
		// lock + unlock: loadCollections must run the mandatory rotation
		await lockVault(page)
		await unlockWithPassphrase(page, PASS)
		await expect.poll(async () => {
			const r = await apiGet(page, '/collections')
			const coll = (r.body.collections || [])[0] || {}
			return coll.rotation_pending === false && coll.key_version === 2
		}, { timeout: 30_000 }).toBe(true)
		const items = await apiGet(page, '/items')
		const shared = (items.body.items || []).find((i) => i.collection_id)
		wrappedAfter = shared.wrapped_cek
		expect(wrappedAfter).not.toBe(wrappedBefore)
	})

	test('removed bob loses the collection after re-unlock', async ({ page }) => {
		await setupAs(page, bob)
		await unlockWithPassphrase(page, PASS)
		await expect(page.getByRole('button', { name: /Shared login/ })).toHaveCount(0) // i18n: fixture locale is explicitly pinned or this is test-created entity copy, not translated chrome
		await page.getByRole('button', { name: /New shared vault/ }).click() // i18n: fixture locale is explicitly pinned or this is test-created entity copy, not translated chrome
		await expect(page.getByRole('dialog', { name: 'Shared vaults' }))
			.toContainText('You do not belong to any shared vault yet.')
	})

	test('nonmember carol never sees the collection', async ({ page }) => {
		await setupAs(page, carol)
		await initVault(page, PASS)
		await page.getByRole('button', { name: /New shared vault/ }).click() // i18n: fixture locale is explicitly pinned or this is test-created entity copy, not translated chrome
		await expect(page.getByRole('dialog', { name: 'Shared vaults' }))
			.toContainText('You do not belong to any shared vault yet.')
		const items = await apiGet(page, '/items')
		expect((items.body.items || []).some((i) => i.collection_id)).toBe(false)
	})
})
