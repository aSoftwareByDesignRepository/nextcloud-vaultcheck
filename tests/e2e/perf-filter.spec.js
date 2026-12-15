// @ts-check
'use strict'
const { test, expect } = require('@playwright/test')
const { provisionUser, deprovisionUser, login, initVault } = require('./helpers/vault')

/**
 * VC-16 benchmark (SPEC §VC-16): filtering 500 items must complete
 * in <300ms. Measured in-page against the frozen VaultCrypto core:
 * encrypt 500 items, then decrypt+tag-filter scan timed separately.
 */
const passphrase = 'perf filter vault passphrase 42!'

test.describe.serial('VC-16 perf benchmark', () => {
	let user

	test.beforeAll(() => { user = provisionUser('en') })
	test.afterAll(() => deprovisionUser(user && user.uid))

	test.beforeEach(async ({ page }) => {
		await login(page, user)
		await page.goto('/apps/vaultcheck/', { waitUntil: 'domcontentloaded' })
	})

	test('500-item decrypt+filter <300ms', async ({ page }) => {
		await initVault(page, passphrase)
		const ms = await page.evaluate(async () => {
			const VC = window.VaultCrypto
			if (!VC) throw new Error('VaultCrypto missing')
			const vmk = await VC.randomBytes(32)
			const items = []
			const t0 = performance.now()
			for (let i = 0; i < 500; i++) {
				const pt = JSON.stringify({ schema: 1, type: 'login', title: 'Item ' + i, tags: [i % 7 === 0 ? 'fav' : 'misc'], favorite: i % 7 === 0 })
				items.push(await VC.encryptItem(pt, vmk, '11111111-2222-4333-8444-555555555555', 1))
			}
			const encMs = performance.now() - t0
			const t1 = performance.now()
			let hits = 0
			for (const it of items) {
				const dec = await VC.decryptItem(it.ciphertext, it.wrappedCek, vmk, '11111111-2222-4333-8444-555555555555', 1)
				const o = JSON.parse(dec)
				if (o.tags && o.tags.includes('fav')) hits++
			}
			return { encMs: Math.round(encMs), scanMs: Math.round(performance.now() - t1), hits }
		})
		console.log('BENCH', JSON.stringify(ms))
		expect(ms.hits).toBe(72)
		expect(ms.scanMs, '500-item decrypt+filter <300ms').toBeLessThan(300)
	})
})
