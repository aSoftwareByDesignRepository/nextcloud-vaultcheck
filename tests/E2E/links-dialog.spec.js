// @ts-check
'use strict'
const { test, expect } = require('@playwright/test')
const AxeBuilder = require('@axe-core/playwright').default
const { provisionUser, deprovisionUser, login, initVault } = require('./helpers/vault')

/**
 * One-time links dialog (VC-12): the action row must actually be styled
 * on the main page. Regression: `.vc-claim__actions` styles live in
 * vaultcheck-claim.css, which templates/main.php did not load — the
 * three create buttons rendered butt-joined with no gap and no 48px
 * target height, and no E2E covered this dialog.
 */
const PASS = 'correct horse battery staple 42!'

test.describe.serial('one-time links dialog', () => {
	let alice

	test.beforeAll(() => { alice = provisionUser('en') })
	test.afterAll(() => { deprovisionUser(alice && alice.uid) })

	test('action buttons are spaced, primary-owned, and axe-clean', async ({ page }) => {
		await login(page, alice)
		await page.goto('/apps/vaultcheck/', { waitUntil: 'domcontentloaded' })
		await initVault(page, PASS)
		await page.getByRole('link', { name: 'Share a secret once' }).first().click()

		const dialog = page.getByRole('dialog', { name: 'One-time links' })
		await expect(dialog).toBeVisible()
		await expect(dialog).toContainText('No links yet.')

		// the row is a styled flex row with a real gap — buttons never touch
		const first = dialog.getByRole('button', { name: 'Share text or file' })
		const second = dialog.getByRole('button', { name: 'Request a secret' })
		const box1 = await first.boundingBox()
		const box2 = await second.boundingBox()
		expect(box1, 'first action button has a box').toBeTruthy()
		expect(box2, 'second action button has a box').toBeTruthy()
		if (box1.y === box2.y) {
			expect(box2.x - (box1.x + box1.width), 'horizontal gap between buttons').toBeGreaterThanOrEqual(8)
		} else {
			expect(box2.y - (box1.y + box1.height), 'vertical gap between buttons').toBeGreaterThanOrEqual(8)
		}
		// claim.css loaded on the main page: 48px touch target applies
		expect(box1.height, 'action button height (48px claim floor)').toBeGreaterThanOrEqual(48)

		// one primary owner for the dialog's main job
		await expect(first).toHaveClass(/vc-btn--primary/)

		const results = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa']).analyze()
		expect(results.violations, `links dialog: ${results.violations.map(v => v.id).join(',')}`).toEqual([])
	})
})
