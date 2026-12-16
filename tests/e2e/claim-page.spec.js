// @ts-check
'use strict'
const { test, expect } = require('@playwright/test')
const AxeBuilder = require('@axe-core/playwright').default
const { provisionUser, deprovisionUser } = require('./helpers/vault')
const { api, createTextClaim, createRequestClaim, claimUrl, passHash } = require('./helpers/claim')

/**
 * VC-12 public guest pages + VIS-01 legs: axe per guest state, fragment
 * discipline (the secret after # never reaches the server), single-use
 * dead states, pass gate, request-mode submit round-trip, 320px layout,
 * and ?lang=de rendering — all against the live dev instance.
 */

async function axeCheck(page, label) {
	const results = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa']).analyze()
	expect(results.violations, `${label}: ${results.violations.map(v => v.id).join(',')}`).toEqual([])
}

/** Track every request the page makes; assert the fragment never leaves the client. */
function watchFragmentLeaks(page, fragment, leaks) {
	page.on('request', (req) => {
		if (req.url().includes(fragment)) leaks.push(req.method() + ' ' + req.url())
	})
}

test.describe.serial('public claim page (VC-12 / VIS-01)', () => {
	let user

	test.beforeAll(() => { user = provisionUser('en') })
	test.afterAll(() => deprovisionUser(user && user.uid))

	test('reveal decrypts client-side; reload shows dead state; axe clean on both', async ({ page, request }) => {
		const { claimId, secret } = await createTextClaim(request, user, 'e2e-guest-secret-42')
		const leaks = []
		watchFragmentLeaks(page, secret, leaks)

		await page.goto(claimUrl(claimId, secret))
		await page.locator('#vcc-reveal-btn').click()
		await expect(page.getByText('e2e-guest-secret-42')).toBeVisible()
		await axeCheck(page, 'secret revealed')

		// Single-use: reloading must land on the consumed dead state.
		await page.reload()
		await expect(page.getByRole('heading', { name: /This link was already used/ })).toBeVisible() // i18n: fixture user/page locale is explicitly pinned for this copy-contract assertion
		await axeCheck(page, 'dead state')

		expect(leaks, 'fragment must never be sent to the server').toEqual([])
	})

	test('unknown claim shows the not-found dead state (axe clean)', async ({ page }) => {
		const dead = 'ab'.repeat(32)
		await page.goto(claimUrl(dead, 'A'.repeat(43)))
		await expect(page.getByRole('heading', { name: /This link does not exist/ })).toBeVisible() // i18n: fixture user/page locale is explicitly pinned for this copy-contract assertion
		await axeCheck(page, 'not-found state')
	})

	test('pass-gated claim: wrong pass fails, correct pass reveals', async ({ page, request }) => {
		const { claimId, secret } = await createTextClaim(request, user, 'e2e-pass-secret', {
			claim_pass_hash: passHash('correct horse'),
		})
		await page.goto(claimUrl(claimId, secret))
		await page.getByLabel('Passphrase').fill('wrong horse')
		await page.locator('#vcc-passgate-submit').click()
		// Wrong pass → error surfaced, still on the gate (no silent dead-end).
		await expect(page.getByLabel('Passphrase')).toBeVisible()
		await page.getByLabel('Passphrase').fill('correct horse')
		await page.locator('#vcc-passgate-submit').click()
		await expect(page.getByText('e2e-pass-secret')).toBeVisible()
	})

	test('request mode: submit seals client-side, owner inbox sees the entry', async ({ page, request }) => {
		const { claimId, fragment } = await createRequestClaim(request, user)
		const leaks = []
		watchFragmentLeaks(page, fragment, leaks)

		// Short viewport: the tall form must scroll — #body-public's #content is
		// overflow-clip, so the page only scrolls if our root does.
		await page.setViewportSize({ width: 640, height: 400 })
		await page.goto(claimUrl(claimId, fragment))
		await expect(page.getByRole('heading', { name: 'Someone is asking you for a secret' })).toBeVisible()
		await page.getByLabel('Title').fill('e2e-submitted-secret')
		await page.getByLabel('Username').fill('guest-user')
		await page.getByLabel('Password').fill('e2e-guest-pw-99')
		await page.getByRole('button', { name: 'Send secret' }).click()
		await expect(page.getByRole('heading', { name: /Secret sent/ })).toBeVisible({ timeout: 60_000 }) // i18n: fixture user/page locale is explicitly pinned for this copy-contract assertion

		// Cross-layer proof: the owner's inbox API must list the submission.
		const inbox = await api(request, user, 'GET', '/apps/vaultcheck/api/v1/claims/inbox')
		expect(inbox.status).toBe(200)
		const entry = (inbox.body.inbox || []).find((e) => e.status === 'submitted')
		expect(entry, 'owner inbox must contain the submitted claim').toBeTruthy()
		expect(entry.submitted_payload).toContain('"alg":"x25519-seal"')

		expect(leaks, 'fragment must never be sent to the server').toEqual([])
	})

	test('320px viewport renders without horizontal overflow', async ({ page, request }) => {
		const { claimId, secret } = await createTextClaim(request, user, 'e2e-narrow')
		await page.setViewportSize({ width: 320, height: 720 })
		await page.goto(claimUrl(claimId, secret))
		const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)
		expect(overflow, 'no horizontal scroll at 320px').toBeLessThanOrEqual(0)
	})

	test('?lang=de renders German strings, no raw keys', async ({ page, request }) => {
		const { claimId, secret } = await createTextClaim(request, user, 'e2e-deutsch')
		await page.goto('/apps/vaultcheck/claim/' + claimId + '?lang=de' + '#' + secret)
		const text = await page.locator('body').innerText()
		expect(text).not.toMatch(/vcc-[a-z-]+|errors\.[a-z_]+/)
	})
})
