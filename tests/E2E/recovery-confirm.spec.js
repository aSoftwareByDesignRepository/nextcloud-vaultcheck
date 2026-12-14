// @ts-check
'use strict'
const { test, expect } = require('@playwright/test')
const AxeBuilder = require('@axe-core/playwright').default
const { provisionUser, deprovisionUser, login } = require('./helpers/vault')

/**
 * Recovery-key confirm ceremony (OC-1, UX fix 2026-12-14): the field asks
 * for "Group N" — N must be visible on the box itself and that exact box
 * highlighted, so nobody has to count boxes in a 4×2 grid. The re-type
 * proof still gates vault creation: a wrong group is rejected with a
 * sentence naming the group; the right group (any case) completes init.
 */
const passphrase = 'recovery confirm passphrase 42!'

test.describe.serial('recovery-key confirm points at its box', () => {
	let user

	test.beforeAll(() => { user = provisionUser('en') })
	test.afterAll(() => deprovisionUser(user && user.uid))

	test('numbered + highlighted group, wrong rejected, right accepted', async ({ page }) => {
		await login(page, user)
		await page.goto('/apps/vaultcheck/', { waitUntil: 'domcontentloaded' })
		await page.getByLabel('Passphrase', { exact: true }).fill(passphrase)
		await page.getByLabel('Repeat passphrase').fill(passphrase)
		await page.getByRole('button', { name: 'Create vault' }).click()
		await expect(page.getByRole('heading', { name: 'Save your recovery key' })).toBeVisible()

		// Every box is numbered 1..8 in reading order; the values are 4 chars.
		const nums = (await page.locator('.vc-recovery__group-num').allInnerTexts()).map(t => t.trim())
		expect(nums).toEqual(['1', '2', '3', '4', '5', '6', '7', '8'])
		const groups = (await page.locator('.vc-recovery__group-value').allInnerTexts()).map(t => t.trim())
		expect(groups).toHaveLength(8)
		for (const g of groups) expect(g).toMatch(/^[A-Z2-9]{4}$/)

		// The label names one group; exactly that box is highlighted/current.
		const labelText = await page.locator('#vc-recovery-confirm-label').innerText()
		const match = labelText.match(/Group (\d+)/)
		expect(match, `label must name a group: ${labelText}`).not.toBeNull()
		const n = Number(match[1])
		const requested = page.locator(`.vc-recovery__group[data-vc-group="${n}"]`)
		await expect(page.locator('.vc-recovery__group.is-requested')).toHaveCount(1)
		await expect(requested).toHaveClass(/is-requested/)
		await expect(requested).toHaveAttribute('aria-current', 'true')
		await expect(requested.locator('.vc-recovery__group-value')).toHaveText(groups[n - 1])

		// Hint + input wiring say the same, in words.
		await expect(page.locator('#vc-recovery-confirm-hint')).toContainText(`group ${n}`)
		await expect(page.locator('#vc-recovery-confirm-hint')).toContainText('highlighted')
		await expect(page.locator('#vc-recovery-confirm-input')).toHaveAttribute('aria-describedby', 'vc-recovery-confirm-hint')

		// Accessibility tree on this surface: numbered boxes + aria-current.
		const results = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa']).analyze()
		expect(results.violations, results.violations.map(v => v.id).join(',')).toEqual([])

		// Wrong group (a different box's value) is rejected, naming the group,
		// field marked invalid, vault NOT created.
		const wrong = groups.find(g => g !== groups[n - 1]) || '0000'
		const input = page.locator('#vc-recovery-confirm-input')
		await input.fill(wrong)
		await page.getByRole('button', { name: 'I have saved my recovery key' }).click()
		await expect(page.locator('#vc-init-recovery-error')).toBeVisible()
		await expect(page.locator('#vc-init-recovery-error')).toContainText(`group ${n}`)
		await expect(page.locator('#vc-init-recovery-error')).toContainText('highlighted box')
		await expect(input).toHaveAttribute('aria-invalid', 'true')
		await expect(page.getByRole('heading', { name: 'Save your recovery key' })).toBeVisible()

		// Right group, lower-case (forgiving input) completes the ceremony.
		await input.fill(groups[n - 1].toLowerCase())
		await page.getByRole('button', { name: 'I have saved my recovery key' }).click()
		await expect(page.locator('#vc-vault').getByRole('heading', { name: 'My Vault' })).toBeVisible()
	})
})
