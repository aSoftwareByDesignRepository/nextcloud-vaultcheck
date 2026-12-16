// @ts-check
'use strict'
const { test, expect } = require('@playwright/test')
const { provisionUser, deprovisionUser, login, initVault, unlockWithPassphrase } = require('./helpers/vault')

/**
 * VC-14a sshkey detail: public key + fingerprint always visible; the
 * private key stays masked and its reveal is behind a re-auth gate
 * (current passphrase re-entry) — wrong passphrase keeps it hidden.
 */
const passphrase = 'sshkey vault passphrase 42!'
const privateKey = '-----BEGIN OPENSSH PRIVATE KEY-----\nmock-private-secret\n-----END OPENSSH PRIVATE KEY-----'

test.describe.serial('sshkey detail (VC-14a)', () => {
	let user

	test.beforeAll(() => { user = provisionUser('en') })
	test.afterAll(() => deprovisionUser(user && user.uid))

	test.beforeEach(async ({ page }) => {
		await login(page, user)
		await page.goto('/apps/vaultcheck/', { waitUntil: 'domcontentloaded' })
	})

	test('init and create sshkey item', async ({ page }) => {
		await initVault(page, passphrase)
		await page.getByRole('button', { name: 'Add item' }).click()
		await page.getByRole('button', { name: 'SSH key' }).click()
		await page.getByLabel('Title').fill('Deploy key')
		await page.getByLabel('Public key').fill('ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMockPubkey')
		await page.getByLabel('Private key').fill(privateKey)
		await page.getByLabel('Fingerprint').fill('SHA256:mockfingerprint42')
		await page.getByRole('button', { name: 'Save item' }).click()
		await expect(page.getByRole('heading', { name: 'Deploy key' })).toBeVisible()
	})

	test('pubkey + fingerprint visible, private key masked behind re-auth', async ({ page }) => {
		await unlockWithPassphrase(page, passphrase)
		await page.getByRole('button', { name: /Deploy key/ }).click() // i18n: fixture locale is explicitly pinned or this is test-created entity copy, not translated chrome
		await expect(page.locator('#app-content')).toContainText('ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMockPubkey')
		await expect(page.locator('#app-content')).toContainText('SHA256:mockfingerprint42')
		let text = await page.locator('#app-content').innerText()
		expect(text).not.toContain('mock-private-secret')

		await page.getByRole('button', { name: /Reveal Private key/i }).click() // i18n: fixture locale is explicitly pinned or this is test-created entity copy, not translated chrome
		const dialog = page.getByRole('dialog', { name: 'Reveal private key' })
		await expect(dialog).toBeVisible()
		await dialog.getByLabel('Current passphrase').fill('not the vault passphrase')
		await dialog.getByRole('button', { name: 'Reveal', exact: true }).click()
		await expect(dialog).toBeVisible()
		text = await page.locator('#app-content').innerText()
		expect(text).not.toContain('mock-private-secret')
		await dialog.getByRole('button', { name: 'Cancel', exact: true }).click()

		await page.getByRole('button', { name: /Reveal Private key/i }).click() // i18n: fixture locale is explicitly pinned or this is test-created entity copy, not translated chrome
		const dialog2 = page.getByRole('dialog', { name: 'Reveal private key' })
		await dialog2.getByLabel('Current passphrase').fill(passphrase)
		await dialog2.getByRole('button', { name: 'Reveal', exact: true }).click()
		await expect(dialog2).toBeHidden()
		await expect(page.locator('#app-content')).toContainText('mock-private-secret')
		await page.getByRole('button', { name: /Hide Private key/i }).click() // i18n: fixture locale is explicitly pinned or this is test-created entity copy, not translated chrome
		text = await page.locator('#app-content').innerText()
		expect(text).not.toContain('mock-private-secret')
	})
})
