// @ts-check
'use strict'
const { test, expect } = require('@playwright/test')
const { provisionUser, deprovisionUser, login, initVault, unlockWithPassphrase } = require('./helpers/vault')

/**
 * ATLAS Lens 1+2 on the OTP import surfaces: real concurrent writers and a
 * real second user, with the server row as ground truth (never an HTTP
 * response alone).
 *
 * - two concurrent PUTs at one base version -> exactly one 200, one 409,
 *   stored version 2, stored plaintext is one of the writers (CAS holds);
 * - two concurrent creates with one item_id -> exactly one server row
 *   (idempotent create, no duplicate, no 500 from a unique-constraint race);
 * - a foreign user neither sees nor deletes another user's item (uniform
 *   404, item intact afterwards).
 */
const PASS = 'correct horse battery staple 42!'
const SECRET = 'JBSWY3DPEHPK3PXP'

function plainWith(title) {
	return { schema: 1, type: 'login', title, username: '', password: '', notes: '', totp: { secret: SECRET, algo: 'sha1', digits: 6, period: 30 } }
}

test.describe.serial('OTP concurrency + authorization ground truth', () => {
	let alice
	let bob
	let itemId

	test.beforeAll(() => {
		alice = provisionUser('en')
		bob = provisionUser('en')
	})
	test.afterAll(() => {
		deprovisionUser(alice && alice.uid)
		deprovisionUser(bob && bob.uid)
	})

	test('setup: alice vault + one seeded item', async ({ page }) => {
		await login(page, alice)
		await page.goto('/apps/vaultcheck/', { waitUntil: 'domcontentloaded' })
		await initVault(page, PASS)
		itemId = await page.evaluate(async ({ pass, plain }) => {
			const VC = window.VaultCrypto
			const headers = { requesttoken: window.OC.requestToken, Accept: 'application/json', 'Content-Type': 'application/json' }
			const blob = await (await fetch('/apps/vaultcheck/api/v1/vault', { headers, credentials: 'same-origin' })).json()
			const unlocked = await VC.unlockVault(blob, pass)
			const id = crypto.randomUUID()
			const env = await VC.encryptItem(JSON.stringify(plain), unlocked.vmk, id, 1)
			const res = await fetch('/apps/vaultcheck/api/v1/items', {
				method: 'POST', headers, credentials: 'same-origin',
				body: JSON.stringify({ item_id: id, ciphertext: env.ciphertext, wrapped_cek: env.wrappedCek }),
			})
			VC.wipe(unlocked.vmk)
			if (!res.ok) throw new Error('seed create failed: HTTP ' + res.status)
			return id
		}, { pass: PASS, plain: plainWith('concurrency fixture') })
		expect(itemId).toMatch(/[0-9a-f-]{36}/)
	})

	test('two concurrent writes at one base version: one wins, CAS keeps version 2', async ({ page }) => {
		await login(page, alice)
		await page.goto('/apps/vaultcheck/', { waitUntil: 'domcontentloaded' })
		await unlockWithPassphrase(page, PASS)
		const out = await page.evaluate(async ({ pass, id }) => {
			const VC = window.VaultCrypto
			const headers = { requesttoken: window.OC.requestToken, Accept: 'application/json', 'Content-Type': 'application/json' }
			const blob = await (await fetch('/apps/vaultcheck/api/v1/vault', { headers, credentials: 'same-origin' })).json()
			const unlocked = await VC.unlockVault(blob, pass)
			const idx = await (await fetch('/apps/vaultcheck/api/v1/items', { headers, credentials: 'same-origin' })).json()
			const row = idx.items.find((r) => r.item_id === id)
			const mk = async (title) => {
				const env = await VC.encryptItem(JSON.stringify(plainWithTitle(title)), unlocked.vmk, id, row.version + 1)
				return { base_version: row.version, ciphertext: env.ciphertext, wrapped_cek: env.wrappedCek }
			}
			function plainWithTitle(title) {
				return { schema: 1, type: 'login', title, username: '', password: '', notes: '', totp: { secret: 'JBSWY3DPEHPK3PXP', algo: 'sha1', digits: 6, period: 30 } }
			}
			const bodies = [await mk('writer A'), await mk('writer B')]
			const put = (body) => fetch('/apps/vaultcheck/api/v1/items/' + encodeURIComponent(id), {
				method: 'PUT', headers, credentials: 'same-origin', body: JSON.stringify(body),
			})
			const responses = await Promise.all(bodies.map(put))
			const idx2 = await (await fetch('/apps/vaultcheck/api/v1/items', { headers, credentials: 'same-origin' })).json()
			const row2 = idx2.items.find((r) => r.item_id === id)
			const pt = await VC.decryptItem(row2.ciphertext, row2.wrapped_cek, unlocked.vmk, id, row2.version)
			VC.wipe(unlocked.vmk)
			return {
				statuses: responses.map((r) => r.status).sort(),
				version: row2.version,
				title: JSON.parse(pt).title,
			}
		}, { pass: PASS, id: itemId })
		expect(out.statuses, 'exactly one CAS winner').toEqual([200, 409])
		expect(out.version, 'stored version advanced exactly once').toBe(2)
		expect(['writer A', 'writer B']).toContain(out.title)
	})

	test('two concurrent creates with one item_id leave exactly one row', async ({ page }) => {
		await login(page, alice)
		await page.goto('/apps/vaultcheck/', { waitUntil: 'domcontentloaded' })
		await unlockWithPassphrase(page, PASS)
		const out = await page.evaluate(async (pass) => {
			const VC = window.VaultCrypto
			const headers = { requesttoken: window.OC.requestToken, Accept: 'application/json', 'Content-Type': 'application/json' }
			const blob = await (await fetch('/apps/vaultcheck/api/v1/vault', { headers, credentials: 'same-origin' })).json()
			const unlocked = await VC.unlockVault(blob, pass)
			const id = crypto.randomUUID()
			const plain = { schema: 1, type: 'login', title: 'idempotent create', username: '', password: '', notes: '', totp: { secret: 'JBSWY3DPEHPK3PXP', algo: 'sha1', digits: 6, period: 30 } }
			const env = await VC.encryptItem(JSON.stringify(plain), unlocked.vmk, id, 1)
			const body = JSON.stringify({ item_id: id, ciphertext: env.ciphertext, wrapped_cek: env.wrappedCek })
			const post = () => fetch('/apps/vaultcheck/api/v1/items', { method: 'POST', headers, credentials: 'same-origin', body })
			const responses = await Promise.all([post(), post()])
			const idx = await (await fetch('/apps/vaultcheck/api/v1/items', { headers, credentials: 'same-origin' })).json()
			VC.wipe(unlocked.vmk)
			return {
				statuses: responses.map((r) => r.status),
				rows: (idx.items || []).filter((r) => r.item_id === id).length,
			}
		}, PASS)
		expect(out.rows, 'one row, no duplicate from the race').toBe(1)
		expect(out.statuses.filter((s) => s >= 500), 'no 500 from a unique-constraint race').toEqual([])
	})

	test('a foreign user cannot see or delete the item (uniform 404)', async ({ page, browser }) => {
		await login(page, alice)
		await page.goto('/apps/vaultcheck/', { waitUntil: 'domcontentloaded' })
		await unlockWithPassphrase(page, PASS)
		const ctx = await browser.newContext()
		try {
			const p2 = await ctx.newPage()
			await login(p2, bob)
			const seen = await p2.evaluate(async (id) => {
				const headers = { requesttoken: window.OC.requestToken, Accept: 'application/json' }
				const idx = await (await fetch('/apps/vaultcheck/api/v1/items', { headers, credentials: 'same-origin' })).json()
				const del = await fetch('/apps/vaultcheck/api/v1/items/' + encodeURIComponent(id), {
					method: 'DELETE', headers, credentials: 'same-origin',
				})
				return { listed: (idx.items || []).some((r) => r.item_id === id), deleteStatus: del.status }
			}, itemId)
			expect(seen.listed, 'foreign item never listed').toBe(false)
			expect(seen.deleteStatus, 'foreign delete is a uniform 404').toBe(404)
		} finally {
			await ctx.close()
		}
		const stillThere = await page.evaluate(async (id) => {
			const headers = { requesttoken: window.OC.requestToken, Accept: 'application/json' }
			const idx = await (await fetch('/apps/vaultcheck/api/v1/items', { headers, credentials: 'same-origin' })).json()
			return (idx.items || []).some((r) => r.item_id === id)
		}, itemId)
		expect(stillThere, 'item intact after the foreign delete attempt').toBe(true)
	})
})
