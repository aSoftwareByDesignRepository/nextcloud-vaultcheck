// @ts-check
'use strict'
const { test, expect } = require('@playwright/test')
const AxeBuilder = require('@axe-core/playwright').default
const { provisionUser, deprovisionUser, login, initVault, unlockWithPassphrase } = require('./helpers/vault')

/**
 * Dialog sweep regressions (2026-12-14 gauntlet):
 * - read-only dialogs expose exactly ONE exit (no Done+Close / Cancel+Close
 *   duplicate pairs that both just close);
 * - every radio/checkbox choice row is a >=44px label target with a >=24px
 *   native control (never a bare 19px input);
 * - every field-level select carries a real <label> (axe select-name);
 * - topmost dialog of any stack passes axe wcag2a/aa, no horizontal
 *   overflow, footer inside the viewport — desktop and 375px mobile.
 */
const PASS = 'dialog sweep passphrase 42!'

async function unlock(page, user) {
	await login(page, user)
	await page.goto('/apps/vaultcheck/', { waitUntil: 'domcontentloaded' })
	await unlockWithPassphrase(page, PASS)
}

async function openSweepItem(page) {
	await page.getByRole('button', { name: /Sweep login/ }).click() // i18n: fixture user/page locale is explicitly pinned for this copy-contract assertion
	await expect(page.getByRole('heading', { name: 'Sweep login' })).toBeVisible()
}

async function axeTop(page) {
	await page.evaluate(() => {
		const open = [...document.querySelectorAll('dialog.vc-dialog')].filter(x => x.open)
		const d = open[open.length - 1]
		if (d) d.id = 'vc-probe-dialog'
	})
	const res = await new AxeBuilder({ page }).include('#vc-probe-dialog').withTags(['wcag2a', 'wcag2aa']).analyze()
	expect(res.violations, `axe: ${res.violations.map(v => `${v.id}×${v.nodes.length}`).join(', ')}`).toEqual([])
}

async function closeTop(page) {
	await page.evaluate(() => {
		const open = [...document.querySelectorAll('dialog.vc-dialog')].filter(x => x.open)
		const d = open[open.length - 1]
		if (!d) return
		const btn = d.querySelector('.vc-dialog__actions .vc-btn--secondary') || d.querySelector('.vc-dialog__close')
		if (btn) btn.click()
	})
	await expect(page.locator('dialog.vc-dialog[open]')).toHaveCount(0, { timeout: 10_000 }).catch(async () => {
		// stacked dialogs: unwind once more
		await page.evaluate(() => {
			const open = [...document.querySelectorAll('dialog.vc-dialog')].filter(x => x.open)
			const d = open[open.length - 1]
			const btn = d && (d.querySelector('.vc-dialog__actions .vc-btn--secondary') || d.querySelector('.vc-dialog__close'))
			if (btn) btn.click()
		})
	})
}

async function choiceGeometry(page) {
	return page.evaluate(() => {
		const open = [...document.querySelectorAll('dialog.vc-dialog')].filter(x => x.open)
		const d = open[open.length - 1]
		if (!d) return { labels: [], inputs: [] }
		const labels = [...d.querySelectorAll('label:has(> input[type="radio"]), label:has(> input[type="checkbox"])')]
			.map(l => Math.round(l.getBoundingClientRect().height))
		const inputs = [...d.querySelectorAll('input[type="radio"], input[type="checkbox"]')]
			.map(i => Math.round(i.getBoundingClientRect().height)).filter(h => h > 0)
		return { labels, inputs }
	})
}

async function expectGiantChoices(page) {
	const g = await choiceGeometry(page)
	expect(g.labels.length, 'choice rows present').toBeGreaterThan(0)
	for (const h of g.labels) expect(h, `choice label row ${h}px`).toBeGreaterThanOrEqual(44)
	for (const h of g.inputs) expect(h, `choice input ${h}px`).toBeGreaterThanOrEqual(24)
}

async function expectSingleExit(dialog) {
	const foot = dialog.locator('.vc-dialog__actions')
	await expect(foot.locator('.vc-btn')).toHaveCount(1)
	// the sole exit keeps the dialog's established label: "Done" for the
	// former Done/Close dialogs, "Close" for Activity/History. (The × head
	// button also carries aria-label "Close", hence the footer scoping.)
	const name = ((await foot.locator('.vc-btn').textContent()) || '').trim()
	expect(['Close', 'Done']).toContain(name)
	await expect(dialog.getByRole('button', { name: 'Cancel', exact: true })).toHaveCount(0)
}

test.describe.serial('dialog sweep: every modal, one obvious exit, giant targets', () => {
	let user
	test.beforeAll(() => { user = provisionUser('en') })
	test.afterAll(() => { deprovisionUser(user && user.uid) })

	test('setup: init vault + one login item', async ({ page }) => {
		await login(page, user)
		await page.goto('/apps/vaultcheck/', { waitUntil: 'domcontentloaded' })
		await initVault(page, PASS)
		await page.getByRole('button', { name: 'Add item' }).click()
		await page.getByRole('button', { name: 'Login', exact: true }).click()
		await page.getByLabel('Title').fill('Sweep login')
		await page.getByLabel('Username').fill('sweep@example.com')
		await page.getByRole('button', { name: 'Save item' }).click()
		await expect(page.getByRole('heading', { name: 'Sweep login' })).toBeVisible()
	})

	test('share item: move/copy choices are giant labelled rows', async ({ page }) => {
		await unlock(page, user)
		await openSweepItem(page)
		await page.getByRole('button', { name: 'Share', exact: true }).click()
		const dialog = page.getByRole('dialog', { name: 'Share item' })
		await expect(dialog).toBeVisible()
		await expectGiantChoices(page)
		await axeTop(page)
		await closeTop(page)
	})

	test('item history: exactly one exit, no Cancel/Close pair', async ({ page }) => {
		await unlock(page, user)
		await openSweepItem(page)
		await page.getByRole('button', { name: 'History' }).click()
		const dialog = page.getByRole('dialog', { name: 'Item history' })
		await expect(dialog).toBeVisible()
		await expectSingleExit(dialog)
		await axeTop(page)
		await closeTop(page)
		await expect(page.locator('dialog.vc-dialog[open]')).toHaveCount(0)
	})

	test('grant agent access: every field select is labelled', async ({ page }) => {
		await unlock(page, user)
		await openSweepItem(page)
		await page.getByRole('button', { name: 'Agent access' }).click()
		const dialog = page.getByRole('dialog', { name: 'Grant agent access' })
		await expect(dialog).toBeVisible()
		// axe previously failed here with select-name ×6
		await axeTop(page)
		await expect(dialog.getByLabel('password', { exact: true })).toBeVisible()
		await expect(dialog.getByLabel('username', { exact: true })).toBeVisible()
		await closeTop(page)
	})

	test('vault health: one exit + giant HIBP consent row', async ({ page }) => {
		await unlock(page, user)
		await page.locator('#app-navigation a.vc-nav__link[href$="#health"]').click()
		const dialog = page.getByRole('dialog', { name: 'Vault health' })
		await expect(dialog).toBeVisible()
		await expectSingleExit(dialog)
		await expectGiantChoices(page)
		await axeTop(page)
		await closeTop(page)
		await expect(page.locator('dialog.vc-dialog[open]')).toHaveCount(0)
	})

	test('export: giant backup toggle row, axe clean', async ({ page }) => {
		await unlock(page, user)
		await page.locator('#app-navigation a.vc-nav__link[href$="#export"]').click()
		const dialog = page.getByRole('dialog', { name: 'Export and backups' })
		await expect(dialog).toBeVisible()
		await expectGiantChoices(page)
		await axeTop(page)
		await closeTop(page)
	})

	test('change passphrase + freeze confirm: axe clean', async ({ page }) => {
		await unlock(page, user)
		await page.locator('#app-navigation a.vc-nav__link[href$="#passphrase"]').click()
		await expect(page.getByRole('dialog', { name: 'Change passphrase' })).toBeVisible()
		await axeTop(page)
		await closeTop(page)
		await page.locator('#app-navigation a.vc-nav__link[href$="#freeze"]').click()
		const freeze = page.getByRole('dialog', { name: 'Freeze this vault?' })
		await expect(freeze).toBeVisible()
		await axeTop(page)
		await freeze.getByRole('button', { name: 'Cancel' }).click()
	})

	test('collections stack: shared → manage → activity, one exit each', async ({ page }) => {
		await unlock(page, user)
		await page.getByRole('button', { name: /New shared vault/ }).click() // i18n: fixture user/page locale is explicitly pinned for this copy-contract assertion
		const list = page.getByRole('dialog', { name: 'Shared vaults' })
		await expect(list).toBeVisible()
		await expectSingleExit(list)
		await axeTop(page)
		await list.getByLabel('New vault name').fill('SweepColl')
		await list.getByRole('button', { name: 'Create vault' }).click()
		const manage = page.getByRole('dialog', { name: 'Manage shared vault' })
		await expect(manage).toBeVisible()
		await page.waitForTimeout(800)
		await axeTop(page)
		await manage.getByRole('button', { name: 'Activity' }).click()
		const activity = page.getByRole('dialog', { name: 'Activity' })
		await expect(activity).toBeVisible()
		await expectSingleExit(activity)
		await axeTop(page)
		await closeTop(page) // activity (its sole footer Close)
		await closeTop(page) // manage
		await closeTop(page) // shared list underneath
		await expect(page.locator('dialog.vc-dialog[open]')).toHaveCount(0)
	})

	test('one-time links: one exit; share-via-link consent row is giant', async ({ page }) => {
		await unlock(page, user)
		await page.locator('#app-navigation a.vc-nav__link[href$="#links"]').click()
		const links = page.getByRole('dialog', { name: 'One-time links' })
		await expect(links).toBeVisible()
		await expectSingleExit(links)
		await links.getByRole('button', { name: 'Share text or file' }).click()
		const share = page.getByRole('dialog', { name: 'Share via link' })
		await expect(share).toBeVisible()
		await expectGiantChoices(page)
		await axeTop(page)
		await closeTop(page) // share-via-link (Cancel)
		await closeTop(page) // one-time links (Close)
		await expect(page.locator('dialog.vc-dialog[open]')).toHaveCount(0)
	})

	test('trusted handover + agent access list: one exit each', async ({ page }) => {
		await unlock(page, user)
		await page.locator('#app-navigation a.vc-nav__link[href$="#handover"]').click()
		const handover = page.getByRole('dialog', { name: 'Trusted handover' })
		await expect(handover).toBeVisible()
		await page.waitForTimeout(600)
		await expectSingleExit(handover)
		await axeTop(page)
		await closeTop(page)
		await page.locator('#app-navigation a.vc-nav__link[href$="#links"]').click()
		await expect(page.getByRole('dialog', { name: 'One-time links' })).toBeVisible()
		await page.getByRole('button', { name: 'Agent access' }).click()
		const agents = page.getByRole('dialog', { name: 'Agent access' })
		await expect(agents).toBeVisible()
		await expectSingleExit(agents)
		await axeTop(page)
		await closeTop(page)
		await closeTop(page)
		await expect(page.locator('dialog.vc-dialog[open]')).toHaveCount(0)
	})

	test('delete confirm keeps Cancel + danger action, axe clean', async ({ page }) => {
		await unlock(page, user)
		await openSweepItem(page)
		await page.getByRole('button', { name: 'Delete', exact: true }).click()
		const dialog = page.getByRole('dialog', { name: 'Delete this item?' })
		await expect(dialog).toBeVisible()
		await axeTop(page)
		await dialog.getByRole('button', { name: 'Cancel' }).click()
		await closeTop(page) // the item detail dialog underneath
		await expect(page.locator('dialog.vc-dialog[open]')).toHaveCount(0)
	})

	test('mobile 375px: share dialog fits, footer in view, choices giant', async ({ page }) => {
		await unlock(page, user)
		await page.setViewportSize({ width: 375, height: 700 })
		await page.evaluate(() => {
			const row = document.querySelector('.vc-item-row')
			if (row) row.click()
		})
		await page.waitForTimeout(800)
		await page.evaluate(() => {
			const btns = [...document.querySelectorAll('button')]
			const share = btns.find(b => b.textContent.trim() === 'Share')
			if (share) share.click()
		})
		const dialog = page.getByRole('dialog', { name: 'Share item' })
		await expect(dialog).toBeVisible({ timeout: 15_000 })
		const fit = await page.evaluate(() => {
			// topmost = last in DOM order (the item detail stays open below)
			const open = [...document.querySelectorAll('dialog.vc-dialog[open]')]
			const d = open[open.length - 1]
			const foot = d && d.querySelector('.vc-dialog__actions')
			const fr = foot ? foot.getBoundingClientRect() : null
			return {
				overflowX: d ? d.scrollWidth > d.clientWidth + 1 : true,
				footInView: fr ? (fr.bottom <= window.innerHeight + 1 && fr.top >= 0) : false,
			}
		})
		expect(fit.overflowX).toBe(false)
		expect(fit.footInView).toBe(true)
		await expectGiantChoices(page)
		await axeTop(page)
		await closeTop(page)
		await page.setViewportSize({ width: 1280, height: 800 })
	})
})
