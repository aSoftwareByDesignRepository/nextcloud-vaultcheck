// @ts-check
'use strict'
const { test, expect } = require('@playwright/test')
const AxeBuilder = require('@axe-core/playwright').default
const { provisionUser, deprovisionUser, login, initVault, unlockWithPassphrase } = require('./helpers/vault')

/**
 * 20261215 invisible-generated-password defect: Generate filled a masked
 * password box the user could neither see nor copy. Contract now: Generate
 * REVEALS the filled secret (type=text), announces it in a visible status
 * hint, selects it, and Copy/Reveal act on the field directly under it.
 * Manual typing gets the same Reveal/Copy — never a blind save.
 */
const passphrase = 'generated password vault 42!'

test.describe.serial('generated secret visibility', () => {
	let user

	test.beforeAll(() => { user = provisionUser('en') })
	test.afterAll(() => deprovisionUser(user && user.uid))

	test.beforeEach(async ({ page }) => {
		await login(page, user)
		await page.goto('/apps/vaultcheck/', { waitUntil: 'domcontentloaded' })
	})

	async function openPicker(page) {
		// Empty vault: empty-state "Add item"; with items: page-action "New item".
		const addBtn = page.getByRole('button', { name: 'Add item' })
		if (await addBtn.isVisible().catch(() => false)) await addBtn.click()
		else await page.getByRole('button', { name: 'New item' }).click()
	}

	async function openLoginEditor(page) {
		await openPicker(page)
		await page.getByRole('button', { name: 'Login', exact: true }).click()
		const dlg = page.getByRole('dialog', { name: 'New item' })
		await expect(dlg).toBeVisible()
		return dlg
	}


	// Escape closes a clean form directly; a dirty form asks via Discard.
	async function closeDialog(page) {
		await page.keyboard.press('Escape')
		const discard = page.getByRole('button', { name: 'Discard' })
		await discard.waitFor({ state: 'visible', timeout: 1500 }).catch(() => {})
		if (await discard.isVisible().catch(() => false)) await discard.click()
	}

	test('setup: init vault', async ({ page }) => {
		await initVault(page, passphrase)
		await expect(page.getByText('Your vault is empty.')).toBeVisible()
	})

	test('Generate reveals the password, announces it, and Copy copies it', async ({ page }) => {
		await unlockWithPassphrase(page, passphrase)
		const dlg = await openLoginEditor(page)
		await dlg.getByLabel('Title').fill('Visible generated login')
		const pw = dlg.getByLabel('Password', { exact: true })
		// Empty secret: Copy/Reveal start disabled — no useless buttons.
		await expect(dlg.getByRole('button', { name: 'Copy Password' })).toBeDisabled()
		await expect(dlg.getByRole('button', { name: 'Reveal Password' })).toBeDisabled()

		const gen = dlg.getByRole('button', { name: 'Generate password' })
		await expect(gen).toBeVisible()
		const box = await gen.boundingBox()
		expect(box.height).toBeGreaterThanOrEqual(44)
		await gen.click()

		// The defect: value landed in a type=password box. Now revealed.
		await expect.poll(async () => pw.evaluate(el => el.type)).toBe('text')
		const value = await pw.inputValue()
		expect(value).toMatch(/.{20}/)
		await expect(dlg.getByText(/shown so you can check it/)).toBeVisible() // i18n: fixture locale is explicitly pinned or this is test-created entity copy, not translated chrome
		await expect(dlg.getByRole('button', { name: 'Copy Password' })).toBeEnabled()
		await expect(dlg.getByRole('button', { name: 'Hide Password' })).toBeEnabled()

		// Copy captures exactly the generated value (stubbed clipboard).
		await page.evaluate(() => {
			window.__copiedSecret = null
			navigator.clipboard.writeText = async (t) => { window.__copiedSecret = t }
		})
		await dlg.getByRole('button', { name: 'Copy Password' }).click()
		await expect.poll(() => page.evaluate(() => window.__copiedSecret)).toBe(value)

		// Hide returns to masked; Reveal shows again (keyboard-operable).
		await dlg.getByRole('button', { name: 'Hide Password' }).click()
		await expect.poll(async () => pw.evaluate(el => el.type)).toBe('password')
		const reveal = dlg.getByRole('button', { name: 'Reveal Password' })
		await reveal.focus()
		await page.keyboard.press('Enter')
		await expect.poll(async () => pw.evaluate(el => el.type)).toBe('text')
		expect(await pw.inputValue()).toBe(value)

		// Axe on the open editor (revealed state included).
		const results = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa']).analyze()
		expect(results.violations, results.violations.map(v => v.id).join(',')).toEqual([])

		await dlg.getByRole('button', { name: 'Save item' }).click()
		await expect(page.getByRole('heading', { name: 'Visible generated login' })).toBeVisible()
		// Saved detail keeps copy-without-reveal default (masked). The detail
		// is a dialog — its content lives outside #app-content.
		const text = await page.locator('#vc-detail').innerText()
		expect(text).not.toContain(value)
	})

	test('manually typed password can be revealed before saving', async ({ page }) => {
		await unlockWithPassphrase(page, passphrase)
		const dlg = await openLoginEditor(page)
		await dlg.getByLabel('Title').fill('Manual password login')
		const pw = dlg.getByLabel('Password', { exact: true })
		await pw.fill('typed-secret-123')
		await expect.poll(async () => pw.evaluate(el => el.type)).toBe('password')
		await expect(dlg.getByRole('button', { name: 'Copy Password' })).toBeEnabled()
		await dlg.getByRole('button', { name: 'Reveal Password' }).click()
		await expect.poll(async () => pw.evaluate(el => el.type)).toBe('text')
		expect(await pw.inputValue()).toBe('typed-secret-123')
		await closeDialog(page)
	})

	test('empty title: inline error + focus returns to Title, dialog stays open', async ({ page }) => {
		await unlockWithPassphrase(page, passphrase)
		const dlg = await openLoginEditor(page)
		await dlg.getByRole('button', { name: 'Save item' }).click()
		await expect(dlg).toBeVisible()
		await expect(dlg.getByText('Item title is required.')).toBeVisible()
		await expect.poll(() => page.evaluate(() => document.activeElement && document.activeElement.id))
			.toBe('vc-ed-title')
		await closeDialog(page)
	})

	test('scheme-less website is forgiven with an https:// prefix', async ({ page }) => {
		await unlockWithPassphrase(page, passphrase)
		const dlg = await openLoginEditor(page)
		await dlg.getByLabel('Title').fill('Forgiving website login')
		await dlg.getByText('More options').click()
		await dlg.getByLabel('Website').fill('example.com')
		await dlg.getByRole('button', { name: 'Save item' }).click()
		await expect(page.getByRole('heading', { name: 'Forgiving website login' })).toBeVisible()
		await expect(page.locator('#vc-detail')).toContainText('https://example.com')
		await closeDialog(page)
	})

	test('card Generate PIN reveals the PIN (same defect class)', async ({ page }) => {
		await unlockWithPassphrase(page, passphrase)
		await openPicker(page)
		await page.getByRole('button', { name: 'Card', exact: true }).click()
		const dlg = page.getByRole('dialog', { name: 'New item' })
		await expect(dlg).toBeVisible()
		await dlg.getByRole('button', { name: 'Generate PIN' }).click()
		const cvv = dlg.getByLabel('Security code (CVV)', { exact: true })
		await expect.poll(async () => cvv.evaluate(el => el.type)).toBe('text')
		expect(await cvv.inputValue()).toMatch(/^\d{3}$/)
		await expect(dlg.getByText(/shown so you can check it/)).toBeVisible() // i18n: fixture locale is explicitly pinned or this is test-created entity copy, not translated chrome
		await closeDialog(page)
	})
})
