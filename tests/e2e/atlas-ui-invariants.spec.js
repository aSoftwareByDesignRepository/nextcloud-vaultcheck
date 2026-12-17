// @ts-check
'use strict'
/**
 * ATLAS_UI_INVARIANTS — VaultCheck representative vault surface.
 * One seeded vault covers a11y DOM, stored-XSS escaping, mutation freshness,
 * double-submit guarding, form-survival-on-5xx, and O(1) list requests.
 */
const { test, expect } = require('@playwright/test')
const {
	ATLAS_XSS_PAYLOADS,
	assertA11yDom,
	assertNoConsoleErrors,
	assertNoDuplicateSubmit,
	assertNoInjection,
	assertNoRawI18nKeys,
	assertFormSurvivesFailure,
	countApiRequests,
	trackConsoleErrors,
} = require('../../../_shared/e2e/atlas-ui-invariants')
const { provisionUser, deprovisionUser, login, initVault, unlockWithPassphrase } = require('./helpers/vault')

const PASS = 'correct horse battery staple 42!'
const CONTENT = '#app-content'
const STAMP = `vcinv-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 6)}`

async function openLoginDialog(page) {
	await page.getByRole('button', { name: /^(Add item|New item)$/ }).first().click() // i18n: fixture user/page locale is explicitly pinned for this copy-contract assertion
	const picker = page.getByRole('dialog', { name: 'New item' })
	if (await picker.isVisible().catch(() => false)) {
		await picker.getByRole('button', { name: 'Login', exact: true }).click()
	}
	const dialog = page.getByRole('dialog', { name: 'New item' }).last()
	await expect(dialog).toBeVisible()
	return dialog
}

test('ATLAS_UI_INVARIANTS vault surface', async ({ page }) => {
	test.setTimeout(300_000)
	const user = provisionUser('en')
	try {
		const consoleErrors = trackConsoleErrors(page)
		await login(page, user)
		await page.goto('/apps/vaultcheck/', { waitUntil: 'domcontentloaded' })
		await page.waitForSelector('#app-content', { timeout: 30_000 })

		// a11y DOM + console + raw-i18n on the first form surface.
		const initialFindings = await assertA11yDom(page, { content: CONTENT, sizeAllow: 'label' })
		expect(initialFindings, `a11y findings on vault creation:\n${initialFindings.join('\n')}`).toEqual([])
		await assertNoRawI18nKeys(page, { content: CONTENT, allow: [/internal\.example\.com/] })

		await initVault(page, PASS)
		const unlockedFindings = await assertA11yDom(page, { content: CONTENT, sizeAllow: 'label' })
		expect(unlockedFindings, `a11y findings on unlocked vault:\n${unlockedFindings.join('\n')}`).toEqual([])
		await assertNoRawI18nKeys(page, { content: CONTENT, allow: [/internal\.example\.com/] })

		// O(1) list requests: a reload of the vault surface issues one items read,
		// never one request per row.
		const itemReads = await countApiRequests(
			page,
			async () => {
				await page.reload({ waitUntil: 'domcontentloaded' })
				await unlockWithPassphrase(page, PASS)
			},
			/\/api\/v1\/items(?:\?|$)/,
		)
		expect(itemReads.filter((r) => r.method === 'GET').length).toBeLessThanOrEqual(1)

		// Stored XSS: decrypted free-text item titles are rendered as text.
		const xssTitle = `${STAMP} ${ATLAS_XSS_PAYLOADS[0]}`
		let dialog = await openLoginDialog(page)
		await dialog.locator('#vc-ed-title').fill(xssTitle)
		await dialog.getByRole('button', { name: 'Save item' }).click()
		await expect(page.getByRole('button', { name: new RegExp(STAMP) })).toBeVisible()
		await assertNoInjection(page)

		// Mutation freshness: the row appears without a manual refresh; after
		// delete it leaves the same surface again. The save opened the item's
		// detail dialog — close it before touching the list again.
		await expect(page.locator(CONTENT)).toContainText(STAMP)
		await page.keyboard.press('Escape')
		await expect(page.locator('#vc-detail')).toBeHidden()
		await page.getByRole('button', { name: new RegExp(STAMP) }).click()
		await page.getByRole('button', { name: 'Delete', exact: true }).click()
		await page.getByRole('button', { name: 'Delete item' }).click()
		await expect(page.locator(CONTENT)).not.toContainText(STAMP)

		// Double-submit: rapid repeated activation is stopped client-side.
		dialog = await openLoginDialog(page)
		await dialog.locator('#vc-ed-title').fill(`${STAMP}-double`)
		const submit = dialog.getByRole('button', { name: 'Save item' })
		await assertNoDuplicateSubmit(page, {
			mutatingUrl: /\/api\/v1\/items(?:\?|$)/,
			method: 'POST',
			submit: () => submit.click({ force: true, timeout: 3000 }).catch(() => {}),
		})
		await expect(page.getByRole('button', { name: new RegExp(`${STAMP}-double`) })).toBeVisible()
		// The save opened that item's detail dialog — the modal backdrop
		// blocks the New item CTA until it is dismissed.
		await page.keyboard.press('Escape')
		await expect(page.locator('#vc-detail')).toBeHidden()

		// Form survival on injected server failure: inputs stay put and an
		// honest error toast is rendered.
		dialog = await openLoginDialog(page)
		await assertFormSurvivesFailure(page, {
			failUrl: /\/api\/v1\/items(?:\?|$)/,
			method: 'POST',
			fields: { '#vc-ed-title': `${STAMP}-survives` },
			submit: () => dialog.getByRole('button', { name: 'Save item' }).click(),
			errorSel: '#vc-toasts .vc-toast--error',
		})

		assertNoConsoleErrors(consoleErrors, {
			allow: [
				/favicon/i,
				// The locked/absent vault API intentionally answers uniform 404s, and
				// the form-survival leg injects one 500; Chromium logs both as resources.
				/server responded with a status of (404|500)/,
			],
		})
	} finally {
		deprovisionUser(user.uid)
	}
})
