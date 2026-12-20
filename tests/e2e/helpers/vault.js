// @ts-check
'use strict'
const { execFileSync } = require('node:child_process')
const { randomBytes } = require('node:crypto')
const path = require('node:path')

const composeDir = path.resolve(__dirname, '..', '..', '..', '..', '..')

/**
 * Run `php occ ...` in the dev stack (nextcloud/ dir, service `nextcloud`).
 * @param {string[]} args
 * @param {Record<string,string>} [env]
 */
function occ(args, env = {}) {
	const envFlags = Object.entries(env).flatMap(([k, v]) => ['-e', `${k}=${v}`])
	try {
		return execFileSync(
			'docker',
			['compose', 'exec', '-T', ...envFlags, '-u', 'www-data', 'nextcloud', 'php', 'occ', ...args],
			{ cwd: composeDir, stdio: 'pipe', timeout: 60_000, encoding: 'utf8' },
		)
	} catch (e) {
		return execFileSync(
			'docker',
			['exec', ...envFlags, '-u', 'www-data', 'nextcloud-app', 'php', 'occ', ...args],
			{ cwd: composeDir, stdio: 'pipe', timeout: 60_000, encoding: 'utf8' },
		)
	}
}

/**
 * Fresh throwaway NC user with pinned language — never a shared fixture.
 * @param {string} [lang]
 * @returns {{ uid: string, password: string }}
 */
function provisionUser(lang = 'en') {
	const uid = 'vce2e' + randomBytes(5).toString('hex')
	const password = 'VcE2e-' + randomBytes(8).toString('hex')
	occ(['user:add', '--password-from-env', uid], { OC_PASS: password })
	occ(['user:setting', uid, 'core', 'lang', lang])
	return { uid, password }
}

function deprovisionUser(uid) {
	if (!uid) return
	try { occ(['user:delete', uid]) } catch { /* already gone */ }
}

/** @param {string} uid @param {string} themesJson e.g. '["dark"]' */
function setUserTheme(uid, themesJson) {
	occ(['user:setting', uid, 'theming', 'enabled-themes', themesJson])
}

/** @param {import('@playwright/test').Page} page */
async function assertNotServerUpdater(page) {
	const heading = page.getByRole('heading', { name: /Update needed/i })
	if (await heading.isVisible().catch(() => false)) {
		throw new Error('Nextcloud is showing the server updater. Run: docker compose exec -u www-data nextcloud php occ upgrade')
	}
}

/**
 * POST /login through the browser context so the session cookie lands in
 * the page jar (Chromium>=151 breaks the classic form redirect chain).
 * @param {import('@playwright/test').Page} page
 * @param {{ username: string, password: string }} creds
 */
async function login(page, creds) {
	const username = creds.username || creds.uid
	const password = creds.password
	await page.goto('/apps/vaultcheck/', { waitUntil: 'domcontentloaded' }).catch(() => {})
	const request = page.context().request
	const loginPage = await request.get('/login')
	const html = await loginPage.text()
	const tokenMatch = html.match(/data-requesttoken="([^"]+)"/)
	if (!tokenMatch) throw new Error('login page without requesttoken')
	const requesttoken = decodeURIComponent(tokenMatch[1])
	const origin = new URL(page.url()).origin
	const res = await request.post('/login', {
		form: { user: username, password, requesttoken },
		headers: { Origin: origin },
		maxRedirects: 0,
	})
	const location = res.headers()['location'] || ''
	const target = location ? new URL(location, origin).pathname : ''
	if (res.status() !== 303 || target.startsWith('/login')) {
		throw new Error(`Login rejected for user "${username}"`)
	}
	await page.goto('/apps/vaultcheck/', { waitUntil: 'domcontentloaded' })
	await assertNotServerUpdater(page)
}

/** Ceremony labels per shipped locale — VC-03 de@320 leg. */
const LABELS = {
	en: {
		createHeading: 'Create your vault',
		passphrase: 'Passphrase',
		repeatPassphrase: 'Repeat passphrase',
		createButton: 'Create vault',
		recoveryHeading: 'Save your recovery key',
		recoveryGroup: 'Recovery key',
		groupLabel: /Group \d+/,
		recoveryDone: 'I have saved my recovery key',
		vaultHeading: 'My Vault',
		vaultPassphrase: 'Vault passphrase',
		unlock: 'Unlock',
		lock: 'Lock vault',
	},
	de: {
		createHeading: 'Erstellen Sie Ihren Tresor',
		passphrase: 'Passphrase',
		repeatPassphrase: 'Passphrase wiederholen',
		createButton: 'Tresor erstellen',
		recoveryHeading: 'Speichern Sie Ihren Wiederherstellungs-Schlüssel',
		recoveryGroup: 'Wiederherstellungs-Schlüssel',
		groupLabel: /Gruppe \d+/,
		recoveryDone: 'Ich habe meinen Wiederherstellungs-Schlüssel gespeichert',
		vaultHeading: 'Mein Tresor',
		vaultPassphrase: 'Tresor-Passphrase',
		unlock: 'Entsperren',
		lock: 'Tresor sperren',
	},
}

/**
 * Full init ceremony (OC-1): passphrase + strength meter, then re-type
 * the requested recovery group. Returns the recovery display string.
 * @param {import('@playwright/test').Page} page
 * @param {string} passphrase
 * @param {keyof typeof LABELS} [lang]
 * @returns {Promise<string>}
 */
async function initVault(page, passphrase, lang = 'en') {
	const { expect } = require('@playwright/test')
	const L = LABELS[lang]
	await expect(page.getByRole('heading', { name: L.createHeading })).toBeVisible()
	await page.getByLabel(L.passphrase, { exact: true }).fill(passphrase)
	await page.getByLabel(L.repeatPassphrase).fill(passphrase)
	await page.getByRole('button', { name: L.createButton }).click()
	await expect(page.getByRole('heading', { name: L.recoveryHeading })).toBeVisible()
	// Numbered boxes: "Group N" must name a visible, numbered box — and
	// exactly that box is highlighted (aria-current) as the one to re-type.
	const boxes = page.locator('.vc-recovery__group')
	await expect(boxes).toHaveCount(8)
	const groups = (await page.locator('.vc-recovery__group-value').allInnerTexts()).map(t => t.trim())
	if (groups.length !== 8) throw new Error(`expected 8 recovery groups, got ${groups.length}: ${groups.join(',')}`)
	const nums = (await page.locator('.vc-recovery__group-num').allInnerTexts()).map(t => t.trim())
	if (nums.join(',') !== '1,2,3,4,5,6,7,8') throw new Error(`recovery groups not numbered 1..8 in order: ${nums.join(',')}`)
	const labelText = await page.evaluate(() => {
		const el = document.getElementById('vc-recovery-confirm-label')
		return el ? el.textContent : ''
	})
	const match = labelText.match(/(\d+)/)
	if (!match) throw new Error(`cannot parse recovery group label: ${labelText}`)
	const requestedNum = Number(match[1])
	const requested = page.locator(`.vc-recovery__group[data-vc-group="${requestedNum}"]`)
	await expect(requested).toHaveClass(/is-requested/)
	await expect(requested).toHaveAttribute('aria-current', 'true')
	await expect(page.locator('.vc-recovery__group.is-requested')).toHaveCount(1)
	const group = groups[requestedNum - 1]
	if ((await requested.locator('.vc-recovery__group-value').innerText()).trim() !== group) {
		throw new Error(`highlighted box ${requestedNum} does not hold label group ${group}`)
	}
	await page.getByLabel(L.groupLabel).fill(group)
	await page.getByRole('button', { name: L.recoveryDone }).click()
	// Scope to #vc-vault: the sidebar nav also has a "My Vault" heading
	// (always visible), which would satisfy an unscoped locator before
	// the unlock/init actually completes.
	await expect(page.locator('#vc-vault')).toBeVisible()
	await expect(page.getByRole('button', { name: L.lock })).toBeVisible()
	return groups.join('-')
}

/**
 * @param {import('@playwright/test').Page} page
 * @param {string} passphrase
 * @param {keyof typeof LABELS} [lang]
 */
async function unlockWithPassphrase(page, passphrase, lang = 'en') {
	const { expect } = require('@playwright/test')
	const L = LABELS[lang]
	// Tab-session restore (pass-22): after a reload in the same tab the
	// vault may already be unlocked and the passphrase field stays
	// hidden forever — accept either end state (restored silently, or
	// type the passphrase). Lock/fresh contexts always take the field.
	const passField = page.getByLabel(L.vaultPassphrase)
	const lockBtn = page.getByRole('button', { name: L.lock })
	const firstState = await new Promise((resolve) => {
		let done = false
		const finish = (value) => {
			if (!done) {
				done = true
				resolve(value)
			}
		}
		passField.waitFor({ state: 'visible', timeout: 20_000 }).then(() => finish('field'), () => {})
		lockBtn.waitFor({ state: 'visible', timeout: 20_000 }).then(() => finish('restore'), () => {})
		setTimeout(() => finish(null), 20_500)
	})
	if (firstState === 'field') {
		try {
			await passField.fill(passphrase)
			await page.getByRole('button', { name: L.unlock, exact: true }).click()
		} catch (e) {
			if (!(await lockBtn.isVisible().catch(() => false))) throw e
		}
	} else if (firstState === null) {
		throw new Error('vault unlock surface neither restored nor showed a passphrase field')
	}
	// Scope to #vc-vault (see initVault): unscoped "My Vault" matches the
	// sidebar nav heading and returns while the KDF unlock is still running.
	await expect(page.locator('#vc-vault')).toBeVisible()
	await expect(page.getByRole('button', { name: L.lock })).toBeVisible()
}

/** Lock via the page-actions button (visible only while unlocked). */
async function lockVault(page, lang = 'en') {
	const { expect } = require('@playwright/test')
	const L = LABELS[lang]
	await page.getByRole('button', { name: L.lock }).click()
	await expect(page.getByLabel(L.vaultPassphrase)).toBeVisible()
}

/**
 * Pick an action out of the item detail dialog's ⋮ overflow (§3.20a —
 * the only visible head buttons are Edit + the Actions kebab).
 * @param {import('@playwright/test').Page} page
 * @param {string} name exact English menuitem label
 */
async function detailAction(page, name) {
	const detail = page.locator('#vc-detail')
	await detail.getByRole('button', { name: 'Actions', exact: true }).click()
	await detail.getByRole('menuitem', { name, exact: true }).click()
}

module.exports = {
	occ,
	LABELS,
	provisionUser,
	deprovisionUser,
	setUserTheme,
	assertNotServerUpdater,
	login,
	initVault,
	unlockWithPassphrase,
	lockVault,
	detailAction,
}
