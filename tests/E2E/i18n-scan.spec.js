// @ts-check
'use strict'
const { test, expect } = require('@playwright/test')
const fs = require('node:fs')
const path = require('node:path')
const { provisionUser, deprovisionUser, login } = require('./helpers/vault')

/**
 * L5 gates: en/de catalog parity (0 missing in either locale), all shipped
 * catalogs at en key parity with per-locale plural arity, and a rendered
 * raw-key scan — no msgid keys, placeholders (%s/%n) or error codes may
 * ever reach the DOM, in en, de (formal Sie) and ru.
 */
function readCatalog(lang) {
	const file = path.resolve(__dirname, '..', '..', 'l10n', `${lang}.json`)
	return JSON.parse(fs.readFileSync(file, 'utf8'))
}

async function assertNoRawKeys(page) {
	const text = await page.locator('#app-content').innerText()
	expect(text, 'raw errors.* key leaked').not.toMatch(/errors\.[a-z_]+/)
	expect(text, 'raw plural: key leaked').not.toContain('plural:')
	expect(text, 'unsubstituted %s leaked').not.toContain('%s')
	expect(text, 'unsubstituted %n leaked').not.toContain('%n')
	return text
}

test('en/de catalogs are at parity with plural forms', () => {
	const en = readCatalog('en')
	const de = readCatalog('de')
	const enKeys = Object.keys(en.translations).sort()
	const deKeys = Object.keys(de.translations).sort()
	expect(deKeys).toEqual(enKeys)
	for (const [key, value] of Object.entries(en.translations)) {
		if (key.startsWith('_')) {
			expect(Array.isArray(value), `plural ${key}`).toBe(true)
			expect(value).toHaveLength(2)
			expect(Array.isArray(de.translations[key])).toBe(true)
			expect(de.translations[key]).toHaveLength(2)
		} else {
			expect(typeof value === 'string' && value.length > 0, `en ${key}`).toBe(true)
			const deVal = de.translations[key]
			expect(typeof deVal === 'string' && deVal.length > 0, `de ${key}`).toBe(true)
		}
	}
	// Error sentences exist for the frozen code set (errors.<code>).
	for (const sentence of [
		'Wrong passphrase or corrupted vault. Please check your passphrase and try again.',
		'Something went wrong. Please try again.',
	]) {
		expect(en.translations[sentence], `en sentence: ${sentence}`).toBeTruthy()
		expect(de.translations[sentence], `de sentence: ${sentence}`).toBeTruthy()
	}
})

test('all shipped catalogs at en parity with correct plural arity', () => {
	const en = readCatalog('en')
	const enKeys = Object.keys(en.translations).sort()
	const l10nDir = path.resolve(__dirname, '..', '..', 'l10n')
	const locales = fs.readdirSync(l10nDir)
		.filter((f) => f.endsWith('.json') && f !== 'en.json')
		.map((f) => f.slice(0, -5))
	expect(locales.sort()).toEqual([
		'da', 'de', 'es', 'fr', 'it', 'nb', 'nl', 'pl', 'pt', 'pt_BR', 'ru', 'sv', 'tr', 'zh_CN', 'zh_TW',
	])
	for (const lang of locales) {
		const cat = readCatalog(lang)
		const nplurals = Number((cat.pluralForm || '').match(/nplurals=(\d+)/)?.[1])
		expect(nplurals, `${lang} pluralForm header`).toBeGreaterThan(0)
		const keys = Object.keys(cat.translations).sort()
		expect(keys, `${lang} key parity`).toEqual(enKeys)
		for (const [key, value] of Object.entries(cat.translations)) {
			if (key.startsWith('_')) {
				expect(Array.isArray(value), `${lang} plural ${key}`).toBe(true)
				expect(value, `${lang} plural arity ${key}`).toHaveLength(nplurals)
				for (const form of value) {
					expect(typeof form === 'string' && form.length > 0, `${lang} empty form ${key}`).toBe(true)
				}
			} else {
				expect(typeof value === 'string' && value.length > 0, `${lang} ${key}`).toBe(true)
			}
		}
	}
})

test.describe.serial('rendered i18n scan', () => {
	let user

	test.beforeAll(() => { user = provisionUser('en') })
	test.afterAll(() => deprovisionUser(user && user.uid))

	test('en init surface: English copy, meter valuetext, no raw keys', async ({ page }) => {
		await login(page, user)
		await page.goto('/apps/vaultcheck/', { waitUntil: 'domcontentloaded' })
		await expect(page.getByRole('heading', { name: 'Create your vault' })).toBeVisible()
		const meterText = await page.evaluate(() => {
			const m = document.getElementById('vc-meter')
			return m ? m.getAttribute('aria-valuetext') : ''
		})
		expect(meterText).toBe('Weak')
		await assertNoRawKeys(page)
	})

	test('ru init surface: no raw keys leak into the DOM', async ({ page }) => {
		const ruUser = provisionUser('ru')
		try {
			await login(page, ruUser)
			await page.goto('/apps/vaultcheck/', { waitUntil: 'domcontentloaded' })
			const ru = readCatalog('ru')
			await expect(page.getByRole('heading', { name: ru.translations['Create your vault'] })).toBeVisible()
			await assertNoRawKeys(page)
		} finally {
			deprovisionUser(ruUser.uid)
		}
	})

	test('de init surface: German Sie copy, no raw keys', async ({ page }) => {
		// Dedicated de user via the shared helper — no spec-local occ copy.
		const deUser = provisionUser('de')
		try {
			await login(page, deUser)
			await page.goto('/apps/vaultcheck/', { waitUntil: 'domcontentloaded' })
			const de = readCatalog('de')
			const heading = de.translations['Create your vault']
			await expect(page.getByRole('heading', { name: heading })).toBeVisible()
			const text = await assertNoRawKeys(page)
			// Formal Sie spot-check (L5-04): the init hint addresses the user as Sie.
			expect(text).toContain('Sie')
			const meterText = await page.evaluate(() => {
				const m = document.getElementById('vc-meter')
				return m ? m.getAttribute('aria-valuetext') : ''
			})
			expect(meterText).toBe(de.translations['Weak'])
		} finally {
			deprovisionUser(deUser.uid)
		}
	})
})
