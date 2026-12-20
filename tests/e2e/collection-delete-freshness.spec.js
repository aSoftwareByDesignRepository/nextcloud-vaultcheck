// @ts-check
'use strict'
const { test, expect } = require('@playwright/test')
const { provisionUser, deprovisionUser, login, initVault, unlockWithPassphrase } = require('./helpers/vault')

/**
 * Mutation-freshness regression for destructive shared-vault deletion.
 * The delete path must reconcile every local projection immediately: sidebar
 * places, numeric vault scope, hash, list header/affordances, and the server
 * state. No post-delete reload or navigation is part of the proof.
 */
const PASS = 'correct horse battery staple 42!'

async function apiGet(page, path) {
	return page.evaluate(async (p) => {
		const res = await fetch('/apps/vaultcheck/api/v1' + p, {
			headers: { requesttoken: window.OC.requestToken, Accept: 'application/json' },
			credentials: 'same-origin',
		})
		return { status: res.status, body: await res.json().catch(() => ({})) }
	}, path)
}

async function collectionIds(page) {
	const res = await apiGet(page, '/collections')
	expect(res.status).toBe(200)
	return (res.body.collections || []).map((c) => Number(c.collection_id)).sort((a, b) => a - b)
}

async function itemsForCollection(page, collectionId) {
	const res = await apiGet(page, '/items')
	expect(res.status).toBe(200)
	return (res.body.items || []).filter((i) => Number(i.collection_id || 0) === collectionId)
}

async function createSharedVault(page, name) {
	await page.getByRole('button', { name: /New shared vault/ }).click() // i18n: fixture locale is explicitly pinned or this is test-created entity copy, not translated chrome
	const sharedVaults = page.getByRole('dialog', { name: 'Shared vaults' })
	await expect(sharedVaults).toBeVisible()
	await sharedVaults.getByLabel('New vault name').fill(name)
	await sharedVaults.getByRole('button', { name: 'Create vault' }).click()
	const manage = page.getByRole('dialog', { name: 'Manage shared vault' })
	await expect(manage).toBeVisible()
	return manage
}

async function reloadUnlocked(page) {
	await page.reload({ waitUntil: 'domcontentloaded' })
	await unlockWithPassphrase(page, PASS)
}

test('collection delete refreshes sidebar and reconciles active/non-active vault scope without post-delete reload', async ({ page }) => {
	test.setTimeout(300_000)
	const user = provisionUser('en')
	try {
		await login(page, user)
		await initVault(page, PASS)

		const activeName = `Active scope ${user.uid.slice(-6)}`
		await createSharedVault(page, activeName)
		const idsAfterActive = await collectionIds(page)
		expect(idsAfterActive).toHaveLength(1)
		const activeId = idsAfterActive[0]

		// Start from a load-owned sidebar projection so this regression isolates
		// delete freshness; no reload or navigation happens after either delete.
		await reloadUnlocked(page)
		const inactiveName = `Other scope ${user.uid.slice(-6)}`
		await createSharedVault(page, inactiveName)
		const idsAfterBoth = await collectionIds(page)
		expect(idsAfterBoth).toHaveLength(2)
		const inactiveId = idsAfterBoth.find((id) => id !== activeId)
		expect(inactiveId).toBeTruthy()

		await reloadUnlocked(page)
		const activeLink = page.locator(`#vc-vault-nav-section a[data-vault-scope="${activeId}"]`)
		const inactiveLink = page.locator(`#vc-vault-nav-section a[data-vault-scope="${inactiveId}"]`)
		await expect(activeLink).toBeVisible()
		await expect(inactiveLink).toBeVisible()

		// Active numeric scope: deleting that collection must fall back to the
		// valid all-items scope, update the hash, and remove manage affordances.
		await activeLink.click()
		await expect(page.locator('#vc-list-title')).toHaveText(activeName)
		await expect(activeLink).toHaveAttribute('aria-current', 'page')
		await expect(page.locator('#vc-vault-people')).toBeVisible()
		const scopedItemTitle = `Scoped secret ${user.uid.slice(-6)}`
		await page.getByRole('button', { name: 'New item' }).click()
		await page.getByRole('button', { name: 'Login', exact: true }).click()
		const editor = page.getByRole('dialog', { name: 'New item' })
		await editor.getByLabel('Title').fill(scopedItemTitle)
		await editor.getByLabel('Username').fill('scoped@example.com')
		await editor.getByLabel('Password', { exact: true }).fill('scoped-secret-42')
		const zoneText = await editor.getByLabel('Save to').evaluate((sel) => sel.options[sel.selectedIndex].textContent)
		expect(zoneText).toBe(activeName)
		await editor.getByRole('button', { name: 'Save item' }).click()
		await expect(page.getByRole('heading', { name: scopedItemTitle })).toBeVisible()
		await page.locator('#vc-detail').getByRole('button', { name: 'Back to list' }).click()
		await expect(page.locator('#vc-detail')).toBeHidden()
		await expect(page.locator('#vc-item-list')).toContainText(scopedItemTitle)
		await page.locator('#vc-vault-people').click()
		const manageActive = page.getByRole('dialog', { name: 'Manage shared vault' })
		await expect(manageActive).toBeVisible()
		await manageActive.getByRole('button', { name: 'Delete shared vault' }).click()
		const confirmActive = page.getByRole('dialog', { name: 'Delete this shared vault?' })
		await expect(confirmActive).toBeVisible()
		const activeDeleteResponse = page.waitForResponse((r) =>
			r.url().includes(`/api/v1/collections/${activeId}`) && r.request().method() === 'DELETE')
		await confirmActive.getByRole('button', { name: 'Delete shared vault' }).click()
		await activeDeleteResponse

		await expect(manageActive).toBeHidden()
		await expect(activeLink).toHaveCount(0)
		await expect(inactiveLink).toBeVisible()
		await expect(page.locator('#vc-list-title')).toHaveText('All items')
		await expect(page.locator('#app-navigation a[href$="#vault-all"]')).toHaveAttribute('aria-current', 'page')
		await expect(page.locator('#vc-vault-people')).toBeHidden()
		await expect(page.locator('#vc-vault-role-badge')).toBeHidden()
		await expect(page.locator('#vc-item-list')).not.toContainText(scopedItemTitle)
		await expect(page.locator('#app-navigation a[href$="#vault-all"]')).toBeFocused()
		expect(new URL(page.url()).hash).toBe('#vault-all')
		let serverIds = await collectionIds(page)
		expect(serverIds).not.toContain(activeId)
		expect(serverIds).toContain(inactiveId)
		const deletedRows = await itemsForCollection(page, activeId)
		expect(deletedRows.length).toBeGreaterThan(0)
		expect(deletedRows.every((i) => i.tombstone === true)).toBe(true)

		// Non-active scope: deleting the remaining collection while in all-items
		// scope removes its sidebar projection but must not disturb the valid
		// current scope or list ownership.
		await page.getByRole('button', { name: /New shared vault/ }).click() // i18n: fixture locale is explicitly pinned or this is test-created entity copy, not translated chrome
		const sharedVaults = page.getByRole('dialog', { name: 'Shared vaults' })
		await expect(sharedVaults).toBeVisible()
		const inactiveRow = sharedVaults.locator('.vc-env-row', { hasText: inactiveName })
		await expect(inactiveRow).toBeVisible()
		await inactiveRow.getByRole('button', { name: 'Manage members' }).click()
		const manageInactive = page.getByRole('dialog', { name: 'Manage shared vault' })
		await expect(manageInactive).toBeVisible()
		await manageInactive.getByRole('button', { name: 'Delete shared vault' }).click()
		const confirmInactive = page.getByRole('dialog', { name: 'Delete this shared vault?' })
		await expect(confirmInactive).toBeVisible()
		const inactiveDeleteResponse = page.waitForResponse((r) =>
			r.url().includes(`/api/v1/collections/${inactiveId}`) && r.request().method() === 'DELETE')
		await confirmInactive.getByRole('button', { name: 'Delete shared vault' }).click()
		await inactiveDeleteResponse

		await expect(manageInactive).toBeHidden()
		await expect(inactiveLink).toHaveCount(0)
		await expect(sharedVaults).not.toContainText(inactiveName)
		await expect(page.locator('#vc-list-title')).toHaveText('All items')
		await expect(page.locator('#app-navigation a[href$="#vault-all"]')).toHaveAttribute('aria-current', 'page')
		await expect(sharedVaults.locator('.vc-dialog__actions button').first()).toBeFocused()
		expect(new URL(page.url()).hash).toBe('#vault-all')
		serverIds = await collectionIds(page)
		expect(serverIds).not.toContain(activeId)
		expect(serverIds).not.toContain(inactiveId)
	} finally {
		deprovisionUser(user.uid)
	}
})
