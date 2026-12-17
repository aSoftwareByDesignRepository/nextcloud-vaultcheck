// @ts-check
'use strict'
const { test, expect } = require('@playwright/test')
const AxeBuilder = require('@axe-core/playwright').default
const { provisionUser, deprovisionUser, login, initVault, unlockWithPassphrase } = require('./helpers/vault')

/**
 * .env paste import (editor) + Copy-as-.env (detail): a whole .env file
 * pastes in, parses locally into masked key/value rows (comments, blank
 * and malformed lines skipped and reported; duplicates keep the last
 * value), saves inside the encrypted payload — the server API must
 * never expose a key name or secret value — and copies back out as
 * .env text. Re-importing updates matching keys instead of duplicating.
 */
const PASS = 'correct horse battery staple 42!'

const SAMPLE = [
	'# Shop config',
	'',
	'export DATABASE_URL=postgres://db.internal:5432/shop',
	'GOOGLE_MAPS_API_KEY="AIza=WithEquals"',
	'EMPTY_VALUE=',
	"QUOTED='single quoted'",
	'MULTI="line1\\nline2"',
	'INLINE=keepthis # trailing comment',
	'DUPE=first',
	'DUPE=second',
	'NOT_A_PAIR',
	'1BAD=x',
].join('\n')

async function apiGet(page, path) {
	return page.evaluate(async (p) => {
		const res = await fetch('/apps/vaultcheck/api/v1' + p, {
			headers: { requesttoken: window.OC.requestToken, Accept: 'application/json' },
			credentials: 'same-origin',
		})
		return { status: res.status, body: await res.json().catch(() => ({})) }
	}, path)
}

async function envRows(page) {
	return page.locator('.vc-env-row').evaluateAll(els => els.map(r => ({
		k: r.querySelector('[data-env-key]').value.trim(),
		v: r.querySelector('[data-env-value]').value,
	})))
}

test.describe.serial('env .env paste import and copy-out', () => {
	let alice
	test.beforeAll(() => { alice = provisionUser('en') })
	test.afterAll(() => { deprovisionUser(alice && alice.uid) })

	test('paste whole .env, save encrypted, copy back out, re-import updates', async ({ page }) => {
		await login(page, alice)
		await page.goto('/apps/vaultcheck/', { waitUntil: 'domcontentloaded' })
		await initVault(page, PASS)

		await page.getByRole('button', { name: 'Add item' }).click()
		await page.getByRole('button', { name: 'Environment variables', exact: true }).click()
		const editor = page.getByRole('dialog', { name: 'New item' })
		await expect(editor).toBeVisible()
		await page.getByLabel('Title').fill('Shop env')

		await page.getByLabel('Paste .env text').fill(SAMPLE)
		await page.getByRole('button', { name: 'Import variables' }).click()
		await expect(editor.getByRole('status')).toContainText('Imported 7 variables (0 updated, 4 lines skipped).')
		// the untouched blank starter row is pruned by a successful import
		const importedRows = await envRows(page)
		expect(importedRows).toHaveLength(7)
		expect(importedRows.every(r => r.k)).toBe(true)

		const byKey = {}
		for (const r of await envRows(page)) if (r.k) byKey[r.k] = r.v
		expect(byKey.DATABASE_URL).toBe('postgres://db.internal:5432/shop')
		expect(byKey.GOOGLE_MAPS_API_KEY).toBe('AIza=WithEquals')
		expect(byKey.EMPTY_VALUE).toBe('')
		expect(byKey.QUOTED).toBe('single quoted')
		// Env rows are single-line inputs: \n stays a literal escape
		// sequence in the stored value (round trip stays stable).
		expect(byKey.MULTI).toBe('line1\\nline2')
		expect(byKey.INLINE).toBe('keepthis')
		expect(byKey.DUPE).toBe('second')

		const axe = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa']).analyze()
		expect(axe.violations, `env editor: ${axe.violations.map(v => v.id).join(',')}`).toEqual([])
		await page.screenshot({ path: '/tmp/opencode/env-import-editor.png' }).catch(() => {})

		await page.getByRole('button', { name: 'Save item' }).click()
		await expect(page.getByRole('button', { name: /Shop env/ })).toBeVisible() // i18n: fixture user/page locale is explicitly pinned for this copy-contract assertion

		// Zero-knowledge proof: the API (hence the database) holds only
		// ciphertext — no key names, no secret values.
		const res = await apiGet(page, '/items')
		expect(res.status).toBe(200)
		const wire = JSON.stringify(res.body)
		expect(wire).not.toContain('AIza=WithEquals')
		expect(wire).not.toContain('DATABASE_URL')
		expect(wire).not.toContain('postgres://db.internal')

		// Detail view: masked rows + whole-file copy-out — the save already
		// opened this item's detail dialog (modal; no row click needed).
		const copyBtn = page.getByRole('button', { name: 'Copy as .env' })
		await expect(copyBtn).toBeVisible()
		await page.evaluate(() => {
			window.__copiedEnv = null
			navigator.clipboard.writeText = async (t) => { window.__copiedEnv = t }
		})
		await copyBtn.click()
		const copied = await page.evaluate(() => window.__copiedEnv)
		expect(copied).toContain('DATABASE_URL=postgres://db.internal:5432/shop')
		expect(copied).toContain('GOOGLE_MAPS_API_KEY=AIza=WithEquals')
		expect(copied).toContain('EMPTY_VALUE=""')
		expect(copied).toContain('DUPE=second')
		expect(copied).toContain('MULTI="line1\\\\nline2"')
		expect(copied).toContain('INLINE=keepthis')
		await page.screenshot({ path: '/tmp/opencode/env-detail.png' }).catch(() => {})

		// Re-import path: existing key updates in place, new key appends.
		await page.getByRole('button', { name: 'Edit', exact: true }).click()
		const editDlg = page.getByRole('dialog', { name: 'Edit item' })
		await expect(editDlg).toBeVisible()
		await page.getByLabel('Paste .env text').fill('DUPE=third\nNEWKEY=brandnew')
		await page.getByRole('button', { name: 'Import variables' }).click()
		await expect(editDlg.getByRole('status')).toContainText('Imported 2 variables (1 updated, 0 lines skipped).')
		const byKey2 = {}
		for (const r of await envRows(page)) if (r.k) byKey2[r.k] = r.v
		expect(byKey2.DUPE).toBe('third')
		expect(byKey2.NEWKEY).toBe('brandnew')

		// Discard the edit-dialog changes (detail copy-out already proven).
		await page.keyboard.press('Escape')
		await page.getByRole('button', { name: 'Discard' }).click()
		await expect(page.getByRole('dialog', { name: 'Edit item' })).toBeHidden()
	})

	// 20261217: a whole .env pasted and saved WITHOUT clicking "Import
	// variables" used to save an empty item — the paste box is not a
	// saved field, so its content vanished. Save now applies pending
	// paste like the Import button.
	test('paste then Save without Import still stores the variables', async ({ page }) => {
		await login(page, alice)
		await page.goto('/apps/vaultcheck/', { waitUntil: 'domcontentloaded' })
		await unlockWithPassphrase(page, PASS)

		await page.getByRole('button', { name: 'New item' }).click()
		await page.getByRole('button', { name: 'Environment variables', exact: true }).click()
		const editor = page.getByRole('dialog', { name: 'New item' })
		await expect(editor).toBeVisible()
		await page.getByLabel('Title').fill('Direct save env')
		await page.getByLabel('Paste .env text').fill(SAMPLE)
		await page.getByRole('button', { name: 'Save item' }).click()

		// The save opens the detail dialog — variables must be there.
		const detail = page.getByRole('dialog', { name: 'Direct save env' })
		await expect(detail).toBeVisible()
		await expect(detail.getByText('DATABASE_URL')).toBeVisible()
		await expect(detail.getByText('DUPE')).toBeVisible()
		await expect(detail.getByText('EMPTY_VALUE')).toBeVisible()
		await page.evaluate(() => {
			window.__copiedEnv = null
			navigator.clipboard.writeText = async (t) => { window.__copiedEnv = t }
		})
		await page.getByRole('button', { name: 'Copy as .env' }).click()
		const copied = await page.evaluate(() => window.__copiedEnv)
		expect(copied).toContain('DATABASE_URL=postgres://db.internal:5432/shop')
		expect(copied).toContain('DUPE=second')
	})

	// The other half of the dead end: paste that parses to zero
	// variables must block the save with an inline error — never
	// silently drop the text into an empty item.
	test('unparseable paste blocks the save with a field error', async ({ page }) => {
		await login(page, alice)
		await page.goto('/apps/vaultcheck/', { waitUntil: 'domcontentloaded' })
		await unlockWithPassphrase(page, PASS)

		await page.getByRole('button', { name: 'New item' }).click()
		await page.getByRole('button', { name: 'Environment variables', exact: true }).click()
		const editor = page.getByRole('dialog', { name: 'New item' })
		await expect(editor).toBeVisible()
		await page.getByLabel('Title').fill('Blocked save env')
		await page.getByLabel('Paste .env text').fill('# only a comment\nno assignment here')
		await page.getByRole('button', { name: 'Save item' }).click()

		await expect(editor).toBeVisible()
		await expect(editor.getByText('No key=value lines found in the pasted text.')).toBeVisible()
	})
})
