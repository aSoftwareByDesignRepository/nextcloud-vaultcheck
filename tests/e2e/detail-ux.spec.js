// @ts-check
'use strict'
const { test, expect } = require('@playwright/test')
const AxeBuilder = require('@axe-core/playwright').default
const { provisionUser, deprovisionUser, login, initVault, unlockWithPassphrase, detailAction } = require('./helpers/vault')

/**
 * Detail dialog anatomy contract (20261217 UX pass — competitor recipe).
 *
 * Head: badge + exactly ONE visible forward CTA (Edit) + one ⋮ "Actions"
 * overflow. Secondary and destructive actions are menuitems (Delete last,
 * marked danger) — never a ragged wrap of same-weight buttons.
 *
 * Fields: hairline-separated rows; every `.vc-secret__row` pins its icon
 * actions to ONE shared trailing edge on the same visual line as the
 * value (no wrap-under). Copy/Reveal are 44×44 `.vc-icon-btn` glyph
 * controls whose aria-label keeps the spoken contract ("Copy Username",
 * "Reveal Password") and whose title shows the same text as tooltip.
 * The TOTP row copies the live code.
 *
 * 375px: identical anatomy, no horizontal overflow, axe clean.
 */
const PASS = 'detail ux passphrase 42!'

async function unlock(page, user) {
	await login(page, user)
	await page.goto('/apps/vaultcheck/', { waitUntil: 'domcontentloaded' })
	await unlockWithPassphrase(page, PASS)
}

async function axeDetail(page) {
	const res = await new AxeBuilder({ page }).include('#vc-detail').withTags(['wcag2a', 'wcag2aa']).analyze()
	expect(res.violations, `axe: ${res.violations.map(v => `${v.id}×${v.nodes.length}`).join(', ')}`).toEqual([])
}

test.describe.serial('detail dialog: competitor anatomy + aligned actions', () => {
	let user
	test.beforeAll(() => { user = provisionUser('en') })
	test.afterAll(() => deprovisionUser(user && user.uid))

	test('setup: init vault + one fully-populated login item', async ({ page }) => {
		await login(page, user)
		await page.goto('/apps/vaultcheck/', { waitUntil: 'domcontentloaded' })
		await initVault(page, PASS)
		await page.getByRole('button', { name: 'Add item' }).click()
		await page.getByRole('button', { name: 'Login', exact: true }).click()
		await page.getByLabel('Title').fill('Detail login')
		await page.getByLabel('Username').fill('detail@example.com')
		await page.getByLabel('Password', { exact: true }).fill('detail-secret-42')
		await page.getByText('More options').click()
		await page.getByLabel('Website').fill('https://detail.example.com')
		await page.getByLabel(/TOTP secret/).fill('JBSWY3DPEHPK3PXP')
		await page.getByRole('button', { name: 'Save item' }).click()
		await expect(page.locator('#vc-detail')).toBeVisible()
	})

	test('head: one CTA + one ⋮ overflow holding every secondary action', async ({ page }) => {
		await unlock(page, user)
		await page.locator('#vc-item-list .vc-item-row').first().click()
		const detail = page.locator('#vc-detail')
		await expect(detail).toBeVisible()

		const actions = detail.locator('.vc-detail__actions')
		// :visible — the collapsed kebab menu keeps hidden menuitem buttons
		// inside the same container and must not count.
		await expect(actions.locator('button:visible')).toHaveCount(2)
		await expect(actions.getByRole('button', { name: 'Edit', exact: true })).toBeVisible()

		const kebab = actions.getByRole('button', { name: 'Actions', exact: true })
		await expect(kebab).toHaveAttribute('aria-haspopup', 'menu')
		// not hover-gated: permanently discoverable on pointer:fine too
		expect(await kebab.evaluate((el) => getComputedStyle(el).opacity)).toBe('1')

		await kebab.click()
		await expect(kebab).toHaveAttribute('aria-expanded', 'true')
		const items = detail.getByRole('menuitem')
		const labels = (await items.allTextContents()).map((t) => t.trim())
		// OTP-bearing items expose the per-item URI reveal and the backup-code
		// note action in the same overflow (AIM-14/AIM-17).
		expect(labels).toEqual(['History', 'Share', 'Share via link', 'Agent access', 'Add backup codes', 'Show otpauth URI', 'Delete'])

		// Escape collapses the menu and returns focus to the trigger.
		await page.keyboard.press('Escape')
		await expect(kebab).toHaveAttribute('aria-expanded', 'false')
		await expect(kebab).toBeFocused()
		await expect(detail.getByRole('menuitem')).toHaveCount(0)
	})

	test('field rows: actions share one trailing edge on one line, ≥44px', async ({ page }) => {
		await unlock(page, user)
		await page.locator('#vc-item-list .vc-item-row').first().click()
		const detail = page.locator('#vc-detail')
		await expect(detail).toBeVisible()

		const metrics = await detail.evaluate(() => {
			return [...document.querySelectorAll('#vc-detail .vc-secret__row')].map((row) => {
				const acts = row.querySelector('.vc-secret__actions')
				const r = acts ? acts.getBoundingClientRect() : null
				const btns = acts ? [...acts.querySelectorAll('button')].map((b) => {
					const br = b.getBoundingClientRect()
					return { w: br.width, h: br.height, top: br.top, hasSvg: !!b.querySelector('svg'), title: b.title }
				}) : []
				return {
					right: r ? r.right : null,
					overflowX: row.scrollWidth > row.clientWidth + 1,
					btns,
				}
			})
		})
		// username, password, website, one-time code
		expect(metrics.length).toBeGreaterThanOrEqual(4)
		const right0 = metrics[0].right
		for (const m of metrics) {
			expect(m.overflowX, 'row must not overflow horizontally').toBe(false)
			expect(m.right).not.toBeNull()
			expect(Math.abs(m.right - right0)).toBeLessThanOrEqual(1)
			const tops = [...new Set(m.btns.map((b) => Math.round(b.top)))]
			expect(tops.length, 'all actions on one visual line').toBe(1)
			for (const b of m.btns) {
				expect(b.w).toBeGreaterThanOrEqual(44)
				expect(b.h).toBeGreaterThanOrEqual(44)
				expect(b.hasSvg, 'icon action carries a glyph').toBe(true)
				expect(b.title.length, 'icon action carries a tooltip').toBeGreaterThan(0)
			}
		}
	})

	test('icon actions keep the spoken contract + TOTP copies the live code', async ({ page }) => {
		await unlock(page, user)
		await page.evaluate(() => {
			navigator.clipboard.writeText = async (t) => { window.__copiedSecret = t }
		})
		await page.locator('#vc-item-list .vc-item-row').first().click()
		const detail = page.locator('#vc-detail')
		await expect(detail).toBeVisible()

		await detail.getByRole('button', { name: 'Copy Username' }).click()
		await expect.poll(async () => page.evaluate(() => window.__copiedSecret)).toBe('detail@example.com')

		// reveal toggles the eye, keeps the name contract, exposes pressed state
		const reveal = detail.getByRole('button', { name: 'Reveal Password' })
		await expect(reveal).toHaveAttribute('aria-pressed', 'false')
		await reveal.click()
		await expect(detail).toContainText('detail-secret-42')
		const hide = detail.getByRole('button', { name: 'Hide Password' })
		await expect(hide).toHaveAttribute('aria-pressed', 'true')
		await hide.click()
		await expect(detail).not.toContainText('detail-secret-42')

		// TOTP: the current 6-digit code is copyable straight off the row
		await expect.poll(async () => detail.locator('.vc-totp__code').innerText()).toMatch(/^\d{6}$/)
		await detail.getByRole('button', { name: 'Copy One-time code' }).click()
		await expect.poll(async () => page.evaluate(() => window.__copiedSecret)).toMatch(/^\d{6}$/)
	})

	test('kebab pick still opens the target dialog (no dead ends)', async ({ page }) => {
		await unlock(page, user)
		await page.locator('#vc-item-list .vc-item-row').first().click()
		const detail = page.locator('#vc-detail')
		await expect(detail).toBeVisible()
		await detailAction(page, 'History')
		const hist = page.getByRole('dialog', { name: 'Item history' })
		await expect(hist).toBeVisible()
		// menu collapsed itself on pick — only the new dialog is on top
		await expect(detail.getByRole('menuitem')).toHaveCount(0)
	})

	test('375px: same anatomy, no overflow, axe clean', async ({ page }) => {
		await unlock(page, user)
		await page.setViewportSize({ width: 375, height: 700 })
		await page.locator('#vc-item-list .vc-item-row').first().click()
		const detail = page.locator('#vc-detail')
		await expect(detail).toBeVisible({ timeout: 15_000 })

		const fit = await detail.evaluate((d) => ({
			overflowX: d.scrollWidth > d.clientWidth + 1,
			headButtons: [...d.querySelectorAll('.vc-detail__actions button')]
				.filter((b) => b.offsetParent !== null).length,
		}))
		expect(fit.overflowX).toBe(false)
		expect(fit.headButtons).toBe(2) // Edit + Actions

		// rows still align at 375
		const metrics = await detail.evaluate(() => {
			return [...document.querySelectorAll('#vc-detail .vc-secret__row')].map((row) => {
				const acts = row.querySelector('.vc-secret__actions')
				return { right: acts ? acts.getBoundingClientRect().right : null, overflowX: row.scrollWidth > row.clientWidth + 1 }
			})
		})
		const right0 = metrics[0].right
		for (const m of metrics) {
			expect(m.overflowX).toBe(false)
			expect(Math.abs(m.right - right0)).toBeLessThanOrEqual(1)
		}
		await axeDetail(page)
	})
})
