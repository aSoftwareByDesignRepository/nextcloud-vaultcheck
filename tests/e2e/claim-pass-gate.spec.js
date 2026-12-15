// @ts-check
'use strict'
const { test, expect } = require('@playwright/test')
const cryptoNode = require('node:crypto')
const { provisionUser, deprovisionUser, login, initVault, unlockWithPassphrase } = require('./helpers/vault')
const { api, passHash } = require('./helpers/claim')

/**
 * SEC-C08 default-on legs (decisions/20261214-claim-passphrase-default-on):
 * the passphrase gate is ON unless the caller explicitly waives it —
 * UI: generated passphrase prefilled, opt-out checkbox shows the
 * first-claim-wins warning; API: omission 422s and a form-encoded
 * "false" does not waive. Executed against the live dev instance.
 */

const passphrase = 'e2e-pass-' + cryptoNode.randomBytes(4).toString('hex')

test.describe.serial('claim passphrase gate (SEC-C08 default-on)', () => {
	let user

	test.beforeAll(() => { user = provisionUser('en') })
	test.afterAll(() => deprovisionUser(user && user.uid))
	test.beforeEach(async ({ page }) => {
		await login(page, user)
		await page.goto('/apps/vaultcheck/', { waitUntil: 'domcontentloaded' })
	})

	test('init vault', async ({ page }) => {
		await initVault(page, passphrase)
	})

	test('Share via link: generated passphrase prefilled + lands on the claim', async ({ page }) => {
		await unlockWithPassphrase(page, passphrase)
		await page.getByRole('button', { name: 'Add item' }).click()
		await page.getByRole('button', { name: 'Login', exact: true }).click()
		await page.getByLabel('Title').fill('Gate item')
		await page.getByLabel('Password', { exact: true }).fill('gate-secret-1')
		await page.getByRole('button', { name: 'Save item' }).click()
		await expect(page.getByRole('heading', { name: 'Gate item' })).toBeVisible()

		await page.getByRole('button', { name: 'Share via link' }).click()
		const dialog = page.getByRole('dialog', { name: 'Share via link' })
		await expect(dialog).toBeVisible()

		// default-on: a generated unambiguous-alphabet passphrase is prefilled
		const passField = dialog.locator('#vc-claim-pass')
		await expect.poll(() => passField.inputValue())
			.toMatch(/^[a-z2-9]{4}-[a-z2-9]{4}-[a-z2-9]{4}$/)
		const typed = await passField.inputValue()

		await dialog.getByRole('button', { name: 'Create link' }).click()
		const ready = page.getByRole('dialog', { name: 'Link ready' })
		await expect(ready).toBeVisible()

		// the passphrase is shown for out-of-band sharing — same value
		const url = await ready.getByLabel('One-time link').inputValue()
		expect(await ready.getByLabel('Passphrase').inputValue()).toBe(typed)
		const claimId = new URL(url).pathname.split('/').pop()
		await ready.getByRole('button', { name: 'Done' }).click()

		// server ground truth: the claim is pass-gated — probing /info
		// without the pass header answers 401 claim_pass_required…
		const req = page.context().request
		const info = await api(req, user, 'GET', `/apps/vaultcheck/api/v1/claims/${claimId}/info`)
		expect(info.status).toBe(401)
		expect(info.body.error).toBe('claim_pass_required')

		// …and the typed passphrase (domain-separated hash) opens it.
		const withPass = await api(req, user, 'GET', `/apps/vaultcheck/api/v1/claims/${claimId}/info`, null, {
			'X-VaultCheck-Claim-Pass': passHash(typed),
		})
		expect(withPass.status).toBe(200)
		expect(withPass.body.pass_required).toBe(true)
	})

	test('explicit opt-out: checkbox warns + creates an ungated claim', async ({ page }) => {
		await unlockWithPassphrase(page, passphrase)
		await page.locator('.vc-item-row', { hasText: 'Gate item' }).first().click()
		await page.getByRole('button', { name: 'Share via link' }).click()
		const dialog = page.getByRole('dialog', { name: 'Share via link' })
		await expect(dialog).toBeVisible()

		await dialog.locator('#vc-claim-pass-none').check()
		await expect(dialog.locator('#vc-claim-pass')).toBeDisabled()
		await expect(dialog.getByText('Anyone who gets the link can open it before the person you meant.')).toBeVisible()

		await dialog.getByRole('button', { name: 'Create link' }).click()
		const ready = page.getByRole('dialog', { name: 'Link ready' })
		await expect(ready).toBeVisible()
		// waived: no passphrase row in the link dialog
		await expect(ready.getByLabel('Passphrase')).toHaveCount(0)
		const url = await ready.getByLabel('One-time link').inputValue()
		const claimId = new URL(url).pathname.split('/').pop()
		await ready.getByRole('button', { name: 'Done' }).click()

		const info = await api(page.context().request, user, 'GET', `/apps/vaultcheck/api/v1/claims/${claimId}/info`)
		expect(info.status).toBe(200)
		expect(info.body.pass_required).toBe(false)
	})

	test('API omission is a loud 422; form-encoded "false" does not waive', async ({ page }) => {
		const req = page.context().request
		const base = {
			mode: 'send',
			payload_kind: 'text',
			ciphertext: 'AAAA',
			sealed_cek: 'AAAA',
		}
		const omitted = await api(req, user, 'POST', '/apps/vaultcheck/api/v1/claims', base)
		expect(omitted.status).toBe(422)
		expect(omitted.body.error).toBe('claim_pass_required')

		const falseString = await api(req, user, 'POST', '/apps/vaultcheck/api/v1/claims', {
			...base, no_passphrase: 'false',
		})
		expect(falseString.status).toBe(422)
		expect(falseString.body.error).toBe('claim_pass_required')
	})
})
