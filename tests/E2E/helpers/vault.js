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

/**
 * Full init ceremony (OC-1): passphrase + strength meter, then re-type
 * the requested recovery group. Returns the recovery display string.
 * @param {import('@playwright/test').Page} page
 * @param {string} passphrase
 * @returns {Promise<string>}
 */
async function initVault(page, passphrase) {
	const { expect } = require('@playwright/test')
	await expect(page.getByRole('heading', { name: 'Create your vault' })).toBeVisible()
	await page.getByLabel('Passphrase', { exact: true }).fill(passphrase)
	await page.getByLabel('Repeat passphrase').fill(passphrase)
	await page.getByRole('button', { name: 'Create vault' }).click()
	await expect(page.getByRole('heading', { name: 'Save your recovery key' })).toBeVisible()
	const groupsText = await page.getByRole('group', { name: 'Recovery key' }).innerText()
	const groups = groupsText.trim().split(/\s+/).filter(Boolean)
	if (groups.length !== 8) throw new Error(`expected 8 recovery groups, got ${groups.length}: ${groupsText}`)
	const labelText = await page.evaluate(() => {
		const el = document.getElementById('vc-recovery-confirm-label')
		return el ? el.textContent : ''
	})
	const match = labelText.match(/(\d+)/)
	if (!match) throw new Error(`cannot parse recovery group label: ${labelText}`)
	const group = groups[Number(match[1]) - 1]
	await page.getByLabel(/Group \d+/).fill(group)
	await page.getByRole('button', { name: 'I have saved my recovery key' }).click()
	// Scope to #vc-vault: the sidebar nav also has a "My Vault" heading
	// (always visible), which would satisfy an unscoped locator before
	// the unlock/init actually completes.
	await expect(page.locator('#vc-vault').getByRole('heading', { name: 'My Vault' })).toBeVisible()
	return groups.join('-')
}

/**
 * @param {import('@playwright/test').Page} page
 * @param {string} passphrase
 */
async function unlockWithPassphrase(page, passphrase) {
	const { expect } = require('@playwright/test')
	await page.getByLabel('Vault passphrase').fill(passphrase)
	await page.getByRole('button', { name: 'Unlock', exact: true }).click()
	// Scope to #vc-vault (see initVault): unscoped "My Vault" matches the
	// sidebar nav heading and returns while the KDF unlock is still running.
	await expect(page.locator('#vc-vault').getByRole('heading', { name: 'My Vault' })).toBeVisible()
}

/** Lock via the page-actions button (visible only while unlocked). */
async function lockVault(page) {
	const { expect } = require('@playwright/test')
	await page.getByRole('button', { name: 'Lock vault' }).click()
	await expect(page.getByLabel('Vault passphrase')).toBeVisible()
}

module.exports = {
	occ,
	provisionUser,
	deprovisionUser,
	setUserTheme,
	assertNotServerUpdater,
	login,
	initVault,
	unlockWithPassphrase,
	lockVault,
}
