// @ts-check
'use strict'
const { test, expect } = require('@playwright/test')
const { provisionUser, deprovisionUser, login, initVault, unlockWithPassphrase } = require('./helpers/vault')

/**
 * NFR: unlock p95 <3s @1k items under 4x CPU throttle.
 * Seeds 1000 real server rows via the app's own in-page crypto + API
 * (VMK never leaves the page), throttles CPU 4x via CDP, then measures
 * unlock→first-item-rendered across rounds. Reported: median + p95.
 */
const passphrase = 'nfr perf vault passphrase 42!'
const ITEMS = 1000

test.describe.serial('NFR unlock perf @1k items', () => {
	let user
	test.beforeAll(() => { user = provisionUser('en') })
	test.afterAll(() => deprovisionUser(user && user.uid))

	test('seed 1000 items via the live API', async ({ page }) => {
		test.setTimeout(300_000)
		await login(page, user)
		await page.goto('/apps/vaultcheck/', { waitUntil: 'domcontentloaded' })
		await initVault(page, passphrase)
		const r = await page.evaluate(async ({ N, pass }) => {
			const VC = window.VaultCrypto
			const rt = (window.OC && OC.requestToken) || document.body.dataset.requesttoken
			const base = window.location.origin + (window.VC && window.VC.appBase ? window.VC.appBase() : '/apps/vaultcheck') + '/api/v1'
			const blob = await (await fetch(base + '/vault', { headers: { 'Accept': 'application/json', 'requesttoken': rt }, credentials: 'same-origin' })).json()
			const res = await VC.unlockVault(blob, pass)
			if (!res || !res.vmk) throw new Error('unlockVault returned no vmk')
			const uuid = () => 'xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx'.replace(/[xy]/g, c => {
				const r = Math.random() * 16 | 0; return (c === 'x' ? r : (r & 0x3 | 0x8)).toString(16)
			})
			let ok = 0; const errs = []
			const CHUNK = 25
			for (let i = 0; i < N; i += CHUNK) {
				await Promise.all(Array.from({ length: Math.min(CHUNK, N - i) }, async (_, j) => {
					const n = i + j
					const iid = uuid()
					const pt = JSON.stringify({ schema: 1, type: 'login', title: 'Perf ' + n, username: 'u' + n })
					const enc = await VC.encryptItem(pt, res.vmk, iid, 1)
					const resp = await fetch(base + '/items', {
						method: 'POST', credentials: 'same-origin',
						headers: { 'Content-Type': 'application/json', 'Accept': 'application/json', 'requesttoken': rt },
						body: JSON.stringify({ item_id: iid, ciphertext: enc.ciphertext, wrapped_cek: enc.wrappedCek }),
					})
					if (resp.ok) ok++; else errs.push(resp.status)
				}))
			}
			return { ok, errs: errs.slice(0, 5) }
		}, { N: ITEMS, pass: passphrase })
		console.log('SEED', JSON.stringify(r))
		expect(r.ok, `seeded ${ITEMS} items, errs=${JSON.stringify(r.errs)}`).toBe(ITEMS)
	})

	test('unlock→render p95 <3s @1k items @4x throttle', async ({ page }) => {
		test.setTimeout(300_000)
		const cdp = await page.context().newCDPSession(page)
		await login(page, user)
		await page.goto('/apps/vaultcheck/', { waitUntil: 'domcontentloaded' })
		const samples = []
		for (let round = 0; round < 5; round++) {
			// App is in the locked state here (fresh page load, or just
			// locked at the end of the prior round).
			await cdp.send('Emulation.setCPUThrottlingRate', { rate: 4 })
			const t0 = await page.evaluate(() => performance.now())
			await page.getByLabel('Vault passphrase').fill(passphrase)
			await page.getByRole('button', { name: 'Unlock', exact: true }).click()
			await expect(page.getByRole('button', { name: /Perf 0\b/ }).first()).toBeVisible({ timeout: 120_000 }) // i18n: fixture locale is explicitly pinned or this is test-created entity copy, not translated chrome
			const ms = await page.evaluate((t) => performance.now() - t, t0)
			samples.push(Math.round(ms))
			console.log(`unlock round ${round}: ${Math.round(ms)}ms`)
			await cdp.send('Emulation.setCPUThrottlingRate', { rate: 1 })
			await page.getByRole('button', { name: 'Lock vault' }).click()
			await expect(page.getByLabel('Vault passphrase')).toBeVisible()
		}
		samples.sort((a, b) => a - b)
		const p95 = samples[Math.min(samples.length - 1, Math.ceil(samples.length * 0.95) - 1)]
		console.log('SAMPLES', JSON.stringify(samples), 'p95=', p95)
		// Spec gate: p95 < 3s. Reported regardless; assert recorded so a
		// regression trips the suite rather than staying invisible.
		expect(p95, `unlock p95 ${p95}ms @1k items 4x throttle`).toBeLessThan(3000)
	})
})
