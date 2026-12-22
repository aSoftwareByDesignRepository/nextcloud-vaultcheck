// @ts-check
'use strict'
const fs = require('node:fs')
const path = require('node:path')
const { test, expect } = require('@playwright/test')
const AxeBuilder = require('@axe-core/playwright').default
const { provisionUser, deprovisionUser, login, initVault, unlockWithPassphrase } = require('./helpers/vault')

/**
 * AIM-03 / AC-19, AC-21..24: pasting an otpauth payload into the TOTP field
 * fills the normalized secret + metadata badge instead of requiring manual
 * Base32 decoding. Multi-account payloads are refused (batch import is the
 * path), invalid payloads keep their text and block save, Steam is labelled.
 */
const PASS = 'correct horse battery staple 42!'
const vectors = JSON.parse(fs.readFileSync(
	path.resolve(__dirname, '../../../_shared/vaultcheck-crypto/crypto-vectors.json'), 'utf8'))

async function openTotpEditor(page) {
	await page.getByRole('button', { name: 'New item' }).click()
	await page.getByRole('button', { name: 'Login', exact: true }).click()
	const editor = page.getByRole('dialog', { name: 'New item' })
	await expect(editor).toBeVisible()
	await page.getByLabel('Title').fill('Pasted authenticator entry')
	await page.getByText('More options').click()
	return editor
}

test.describe.serial('TOTP paste', () => {
	let alice
	test.beforeAll(() => { alice = provisionUser('en') })
	test.afterAll(() => { deprovisionUser(alice && alice.uid) })

	test('otpauth paste fills secret + badge, saves exact metadata', async ({ page }) => {
		await login(page, alice)
		await page.goto('/apps/vaultcheck/', { waitUntil: 'domcontentloaded' })
		await initVault(page, PASS)
		const editor = await openTotpEditor(page)
		const field = page.getByLabel('TOTP secret (Base32, optional)')
		await field.fill('otpauth://totp/Example:alice@example.com?secret=JBSWY3DPEHPK3PXP&algorithm=SHA1&digits=8&period=60')
		await expect(field).toHaveValue('JBSWY3DPEHPK3PXP')
		const badge = editor.locator('.vc-totp-badge')
		await expect(badge).toHaveText(/SHA-1 · 8 digits · 60 s/)
		await expect(badge).not.toHaveAttribute('aria-hidden', 'true')
		const axe = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa']).analyze()
		expect(axe.violations, axe.violations.map(v => v.id).join(',')).toEqual([])
		await page.getByRole('button', { name: 'Save item' }).click()
		await expect(editor).toBeHidden()
		const detail = page.getByRole('dialog')
		await expect(detail.locator('.vc-totp__meta')).toHaveText('SHA-1 · 8 digits · 60 s')
		await expect(detail.locator('.vc-totp__code')).toHaveText(/^\d{8}$/)
	})

	test('multi-account migration payload is refused, never half-filled', async ({ page }) => {
		await login(page, alice)
		await page.goto('/apps/vaultcheck/', { waitUntil: 'domcontentloaded' })
		await unlockWithPassphrase(page, PASS)
		await page.getByRole('button', { name: 'New item' }).click()
		await page.getByRole('button', { name: 'Login', exact: true }).click()
		const editor = page.getByRole('dialog', { name: 'New item' })
		await page.getByLabel('Title').fill('Batch paste attempt')
		await page.getByText('More options').click()
		const ga = vectors.otp.migration.find((c) => c.label === 'ga-two-totp').payload
		const field = page.getByLabel('TOTP secret (Base32, optional)')
		await field.fill(ga)
		await expect(editor.locator('.vc-field__error')).toContainText('2 accounts')
		await page.getByRole('button', { name: 'Save item' }).click()
		await expect(editor).toBeVisible() // save blocked while invalid
		await expect(editor.locator('.vc-field__error')).toBeVisible()
	})

	test('invalid payload keeps pasted text and blocks save until cleared', async ({ page }) => {
		await login(page, alice)
		await page.goto('/apps/vaultcheck/', { waitUntil: 'domcontentloaded' })
		await unlockWithPassphrase(page, PASS)
		await page.getByRole('button', { name: 'New item' }).click()
		await page.getByRole('button', { name: 'Login', exact: true }).click()
		const editor = page.getByRole('dialog', { name: 'New item' })
		await page.getByLabel('Title').fill('Invalid paste')
		await page.getByText('More options').click()
		const field = page.getByLabel('TOTP secret (Base32, optional)')
		const bad = 'otpauth://totp/x?secret=ABC1'
		await field.fill(bad)
		await expect(editor.locator('.vc-field__error')).toContainText('valid Base32')
		await expect(field).toHaveValue(bad)
		await page.getByRole('button', { name: 'Save item' }).click()
		await expect(editor).toBeVisible()
		await field.fill('')
		await page.getByRole('button', { name: 'Save item' }).click()
		await expect(editor).toBeHidden()
	})

	test('Steam URI badge says Steam · 5 characters', async ({ page }) => {
		await login(page, alice)
		await page.goto('/apps/vaultcheck/', { waitUntil: 'domcontentloaded' })
		await unlockWithPassphrase(page, PASS)
		const editor = await openTotpEditor(page)
		await page.getByLabel('TOTP secret (Base32, optional)')
			.fill('otpauth://totp/Steam:player?secret=JBSWY3DPEHPK3PXP&encoder=steam')
		await expect(editor.locator('.vc-totp-badge')).toHaveText(/Steam · 5 characters/)
	})
})
