// @ts-check
'use strict'
const { test, expect } = require('@playwright/test')
const { execFileSync } = require('node:child_process')
const { provisionUser, deprovisionUser, login, initVault, unlockWithPassphrase, occ } = require('./helpers/vault')

/**
 * VC-20.1 persona cell: the unseated collection member.
 *
 * The dev instance runs with a live VCK2 license (mobile_seats=5) and
 * `coll_gate_grace_until=0`, so a collection member without a seat row is
 * genuinely gated — no config flips needed. Seat state is flipped by
 * inserting/deleting the `oc_vc_mobile_seat` row directly (DB ground
 * truth; the assign-seat admin API is separately covered by VM-01
 * probes). Gate reads hit the DB, not APCu, so the flip is instant.
 *
 * Persona legs asserted:
 *  - unseated member: `GET /items` withholds collection rows with an
 *    honest `seat` block; single-read/PUT/revisions are uniform-404;
 *    collection write is 403 `seat_required` (bob is editor — membership
 *    checks pass, the seat gate is what fires); export withholds;
 *    `license/status` reports has_seat=false + portal_url.
 *  - UI: `#vc-seat-banner` renders the withheld count + license CTA;
 *    shared item absent, personal item present (NN-01 untouched).
 *  - grant: first post-grant pull reports has_seat=true + one forced
 *    `sync_reset` (0→1 flip), previously withheld row delivered and
 *    decryptable in the UI.
 *  - revoke mid-session: next pull withholds again, no sync_reset,
 *    banner returns.
 */
const PASS = 'correct horse battery staple 42!'

/**
 * SQL against the dev DB via the app container's PDO, using the
 * credentials Nextcloud itself runs with (config.php). The mariadb
 * container's creation-time env predates the 2026-12-15 password
 * rotation, and its loopback account is a different grant than the
 * bridge '%' account the app uses — config.php is the one source
 * that is always in sync with the live grants. The query rides in
 * an env var (argv, never a shell), and no credential is printed.
 */
function sql(query) {
	const script = [
		'include "/var/www/html/config/config.php";',
		'$pdo = new PDO("mysql:host={$CONFIG["dbhost"]};dbname={$CONFIG["dbname"]}", $CONFIG["dbuser"], $CONFIG["dbpassword"]);',
		'$pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);',
		'$pdo->exec(getenv("VC_SEAT_SQL"));',
	].join(' ')
	return execFileSync(
		'docker',
		['exec', '-e', `VC_SEAT_SQL=${query}`, 'nextcloud-app', 'php', '-r', script],
		{ stdio: 'pipe', timeout: 30_000, encoding: 'utf8' },
	)
}

function sqlRows(query) {
	const script = [
		'include "/var/www/html/config/config.php";',
		'$pdo = new PDO("mysql:host={$CONFIG["dbhost"]};dbname={$CONFIG["dbname"]}", $CONFIG["dbuser"], $CONFIG["dbpassword"]);',
		'$pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);',
		'echo json_encode($pdo->query(getenv("VC_SEAT_SQL"))->fetchAll(PDO::FETCH_ASSOC));',
	].join(' ')
	const out = execFileSync(
		'docker',
		['exec', '-e', `VC_SEAT_SQL=${query}`, 'nextcloud-app', 'php', '-r', script],
		{ stdio: 'pipe', timeout: 30_000, encoding: 'utf8' },
	)
	return JSON.parse(out || '[]')
}

function grantSeat(uid) {
	sql(`INSERT INTO oc_vc_mobile_seat (uid, assigned_at, assigned_by) VALUES ('${uid}', UNIX_TIMESTAMP(), 'e2e-seatgate') ON DUPLICATE KEY UPDATE uid=uid`)
}

function revokeSeat(uid) {
	if (!uid) return
	sql(`DELETE FROM oc_vc_mobile_seat WHERE uid='${uid}'`)
}

/** Strict-envelope fabricator — valid shape/lengths, no real crypto needed
 *  to reach the gate (envelope validation runs before assertWriteAllowed). */
function env(cBytes) {
	return JSON.stringify({
		v: 1,
		alg: 'xchacha20poly1305-ietf',
		n: Buffer.alloc(24).toString('base64'),
		c: Buffer.alloc(cBytes).toString('base64'),
	})
}

async function api(page, method, p, body) {
	return page.evaluate(async ([m, path, b]) => {
		const res = await fetch('/apps/vaultcheck/api/v1' + path, {
			method: m,
			headers: {
				requesttoken: window.OC.requestToken,
				Accept: 'application/json',
				...(b !== undefined ? { 'Content-Type': 'application/json' } : {}),
			},
			credentials: 'same-origin',
			...(b !== undefined ? { body: JSON.stringify(b) } : {}),
		})
		return { status: res.status, body: await res.json().catch(() => ({})) }
	}, [method, p, body])
}

async function setupAs(page, user) {
	await login(page, user)
	await page.goto('/apps/vaultcheck/', { waitUntil: 'domcontentloaded' })
}

test.describe.serial('unseated collection member (VC-20.1)', () => {
	let alice
	let bob
	let collId = 0
	let sharedItemId = ''
	let priorGraceUntil = ''
	let seededLicense = false

	test.beforeAll(() => {
		alice = provisionUser('en')
		bob = provisionUser('en')
		revokeSeat(bob.uid) // clean slate — no stale row from a killed run
		seededLicense = sqlRows('SELECT id FROM oc_vc_license_state').length === 0
		if (seededLicense) {
			const payloadB64 = Buffer.from(JSON.stringify({
				v: 2,
				product: 'vaultcheck',
				customerId: 'e2e-seatgate',
				issuedAt: '2026-01-01',
				validUntil: '2099-12-31',
				mobileSeats: 5,
				agentTokens: 0,
			})).toString('base64url')
			sql(`INSERT INTO oc_vc_license_state (customer_id, issued_at, valid_until, mobile_seats, agent_tokens, payload_b64, signature_b64, applied_at, applied_by) VALUES ('e2e-seatgate', '2026-01-01', '2099-12-31', 5, 0, '${payloadB64}', '${'Z'.repeat(86)}', UNIX_TIMESTAMP(), 'e2e-seatgate')`)
		}
		grantSeat(alice.uid) // owner/manager needs a seat for her own collection writes
		// Hermetic gate state: the upgrade grace window is a global product
		// feature, not noise. Disarm it for this persona cell and restore the
		// instance value afterwards. Reading it through the seated owner is
		// vacuous (a seated user never reports grace), which is why the earlier
		// precondition passed while unseated Bob was still legally in-grace.
		try {
			priorGraceUntil = occ(['config:app:get', 'vaultcheck', 'coll_gate_grace_until']).trim()
		} catch {
			priorGraceUntil = ''
		}
		occ(['config:app:set', 'vaultcheck', 'coll_gate_grace_until', '--value=0'])
	})
	test.afterAll(() => {
		revokeSeat(alice && alice.uid)
		revokeSeat(bob && bob.uid)
		if (seededLicense) {
			try { sql("DELETE FROM oc_vc_license_state WHERE customer_id='e2e-seatgate' AND applied_by='e2e-seatgate'") } catch { /* cleanup must never mask the test result */ }
		}
		deprovisionUser(alice && alice.uid)
		deprovisionUser(bob && bob.uid)
		try {
			occ(['config:app:set', 'vaultcheck', 'coll_gate_grace_until', `--value=${priorGraceUntil === '' ? '0' : priorGraceUntil}`])
		} catch { /* cleanup must never mask the test result */ }
	})

	test('setup: both vaults, collection + bob as editor, shared item', async ({ page }) => {
		test.setTimeout(300_000)
		// Env precondition: the 90-day upgrade grace must be disarmed or
		// nothing is ever withheld — EnsureVaultCheckDefaults re-arms it on
		// re-activation when collections exist (see bugs/20261215-grace-
		// window-rearms-e2e-precondition). Disarm = occ set 0 + restart.
		await setupAs(page, alice)
		const pre = await api(page, 'GET', '/license/status')
		expect(pre.body.seat == null || pre.body.seat.grace_until == null,
			'coll_gate_grace_until is armed — disarm it (occ set 0) and restart the container').toBe(true)
		await initVault(page, PASS)
		await page.context().clearCookies()
		await setupAs(page, bob)
		await initVault(page, PASS)
		await page.context().clearCookies()

		await setupAs(page, alice)
		await unlockWithPassphrase(page, PASS)
		await page.getByRole('button', { name: /New shared vault/ }).click() // i18n: fixture locale is explicitly pinned or this is test-created entity copy, not translated chrome
		await expect(page.getByRole('dialog', { name: 'Shared vaults' })).toBeVisible()
		await page.getByLabel('New vault name').fill('Seatgate vault')
		await page.getByRole('button', { name: 'Create vault' }).click()
		const manage = page.getByRole('dialog', { name: 'Manage shared vault' })
		await expect(manage).toBeVisible()
		await page.locator('#vc-coll-add-people').fill(bob.uid)
		await page.locator('.vc-picker__result').first().click()
		await manage.getByRole('button', { name: 'Add people' }).click()
		await expect(manage).toContainText(bob.uid)
		const colls = await api(page, 'GET', '/collections')
		collId = (colls.body.collections || [])[0].collection_id
		expect(collId).toBeGreaterThan(0)
		// bump bob viewer → editor so his write reaches the seat gate
		// (role checks run before assertWriteAllowed)
		const role = await api(page, 'PUT', `/collections/${collId}/members/${bob.uid}`, { role: 'editor' })
		expect(role.status).toBe(200)
		const members = await api(page, 'GET', `/collections/${collId}/members`)
		const bobRow = (members.body.members || []).find((m) => m.uid === bob.uid)
		expect(bobRow && bobRow.role).toBe('editor')

		// shared item into the collection — close the manage + collections
		// dialogs via their Done/Close buttons (Escape is not wired for
		// these dialogs; a reload would re-lock the vault)
		await manage.getByRole('button', { name: 'Done' }).click()
		await expect(manage).toBeHidden()
		const collsDlg = page.getByRole('dialog', { name: 'Shared vaults' })
		if (await collsDlg.isVisible()) {
			await collsDlg.getByRole('button', { name: 'Done' }).click()
			await expect(collsDlg).toBeHidden()
		}
		// empty vault renders 'Add item' in the empty state
		await page.getByRole('button', { name: 'Add item' }).click()
		await page.getByRole('button', { name: 'Login', exact: true }).click()
		await page.getByLabel('Title').fill('Gated team login')
		await page.getByLabel('Username').fill('team@example.com')
		await page.getByLabel('Password', { exact: true }).fill('shared-secret-42')
		await page.getByLabel('Save to').selectOption({ label: 'Seatgate vault' })
		await page.getByRole('button', { name: 'Save item' }).click()
		await expect(page.getByRole('heading', { name: 'Gated team login' })).toBeVisible()
		const items = await api(page, 'GET', '/items')
		const shared = (items.body.items || []).find((i) => i.collection_id)
		expect(shared).toBeTruthy()
		sharedItemId = shared.item_id

		// alice's client must fulfil bob's wrap (editor+ seals CK for the
		// pending member) — that runs on her collections load, so re-unlock
		// and poll until bob has_wrap (screenshot-proven: add alone leaves
		// him 'Invitation pending').
		await page.reload({ waitUntil: 'domcontentloaded' })
		await unlockWithPassphrase(page, PASS)
		await expect.poll(async () => {
			const r = await api(page, 'GET', `/collections/${collId}/members`)
			const m = (r.body.members || []).find((x) => x.uid === bob.uid)
			return m && m.has_wrap
		}, { timeout: 30_000 }).toBe(true)

		// bob: unlock → auto-ack pending wrap → active member → gated
		await page.context().clearCookies()
		await setupAs(page, bob)
		await unlockWithPassphrase(page, PASS)
		await expect.poll(async () => {
			const r = await api(page, 'GET', `/collections/${collId}/members`)
			const m = (r.body.members || []).find((x) => x.uid === bob.uid)
			return m && m.status === 'active'
		}, { timeout: 30_000 }).toBe(true)
		await expect.poll(async () => {
			const r = await api(page, 'GET', '/license/status')
			return r.body.seat && r.body.seat.requires_seat
		}, { timeout: 30_000 }).toBe(true)
	})

	test('unseated: API withholds honestly, uniform-404 reads, seat_required writes', async ({ page }) => {
		await setupAs(page, bob)
		await unlockWithPassphrase(page, PASS)

		// list: collection row withheld, honest seat block, no reset yet
		const list = await api(page, 'GET', '/items')
		expect(list.status).toBe(200)
		expect(list.body.seat.requires_seat).toBe(true)
		expect(list.body.seat.has_seat).toBe(false)
		expect(list.body.seat.withheld).toBe(1)
		expect(list.body.items.find((i) => i.item_id === sharedItemId)).toBeUndefined()
		expect(list.body.items.every((i) => i.collection_id === null)).toBe(true)

		// uniform-404 on update + revisions — indistinguishable from a truly
		// absent item (withheld ≠ existence oracle). There is deliberately no
		// GET /items/{id} route (the list+?since stream is the read model),
		// so the read leg is the withholding asserted above.
		for (const [m, p, b] of [
			['PUT', `/items/${sharedItemId}`, { base_version: 1 }],
			['GET', `/items/${sharedItemId}/revisions`, undefined],
		]) {
			const r = await api(page, m, p, b)
			expect(r.status, `${m} ${p}`).toBe(404)
		}

		// write into the collection: membership fine (editor), seat is not —
		// envelope is valid, so the 403 is the seat gate, not validation
		const write = await api(page, 'POST', '/items', {
			item_id: 'a1b2c3d4-1111-4111-8111-111111111111',
			collection_id: collId,
			ciphertext: env(64),
			wrapped_cek: env(48),
		})
		expect(write.status).toBe(403)
		expect(write.body.error).toBe('seat_required')

		// export withholds the same row (NN-02 route enumeration)
		const exp = await api(page, 'GET', '/export')
		expect(exp.status).toBe(200)
		expect(JSON.stringify(exp.body)).not.toContain(sharedItemId)

		// status surface feeds the CTA
		const status = await api(page, 'GET', '/license/status')
		expect(status.body.seat.has_seat).toBe(false)
		expect(status.body.portal_url).toContain('/apps/vaultcheck/license')
	})

	test('unseated: UI renders withheld banner, hides shared row, personal unaffected', async ({ page }) => {
		await setupAs(page, bob)
		await unlockWithPassphrase(page, PASS)
		// bob adds a personal item — free surface, never gated (NN-01).
		// His list is empty (shared row withheld) → 'Add item' empty state.
		await page.getByRole('button', { name: 'Add item' }).click()
		await page.getByRole('button', { name: 'Login', exact: true }).click()
		await page.getByLabel('Title').fill('Bob personal login')
		await page.getByLabel('Username').fill('bob@example.com')
		await page.getByLabel('Password', { exact: true }).fill('bob-secret-42')
		await page.getByRole('button', { name: 'Save item' }).click()
		await expect(page.getByRole('heading', { name: 'Bob personal login' })).toBeVisible()

		const banner = page.locator('#vc-seat-banner')
		await expect(banner).toBeVisible()
		await expect(banner).toHaveAttribute('role', 'status')
		await expect(page.locator('#vc-seat-banner-title')).toHaveText('Shared items hidden')
		await expect(page.locator('#vc-seat-banner-body')).toContainText('1')
		const cta = page.locator('#vc-seat-banner-link')
		await expect(cta).toBeVisible()
		await expect(cta).toHaveAttribute('href', /\/apps\/vaultcheck\/license/)

		// withheld row absent, personal row present and opens
		await expect(page.getByRole('button', { name: /Gated team login/ })).toHaveCount(0) // i18n: fixture locale is explicitly pinned or this is test-created entity copy, not translated chrome
		await page.getByRole('button', { name: /Bob personal login/ }).click() // i18n: fixture locale is explicitly pinned or this is test-created entity copy, not translated chrome
		await expect(page.getByRole('heading', { name: 'Bob personal login' })).toBeVisible()
	})

	test('grant: seat flip forces one sync_reset and delivers the withheld row', async ({ page }) => {
		grantSeat(bob.uid)
		await setupAs(page, bob) // logged in but still locked — no pull yet

		// first post-grant pull: the 0→1 flip emits exactly one sync_reset
		const first = await api(page, 'GET', '/items')
		expect(first.body.seat.has_seat).toBe(true)
		expect(first.body.seat.withheld).toBe(0)
		expect(first.body.sync_reset).toBe(true)
		expect(first.body.items.find((i) => i.item_id === sharedItemId)).toBeTruthy()
		const second = await api(page, 'GET', '/items')
		expect(second.body.sync_reset).toBe(false)

		// UI: banner gone, shared row decrypts
		await unlockWithPassphrase(page, PASS)
		await expect(page.locator('#vc-seat-banner')).toBeHidden()
		await page.getByRole('button', { name: /Gated team login/ }).click() // i18n: fixture locale is explicitly pinned or this is test-created entity copy, not translated chrome
		await expect(page.getByRole('heading', { name: 'Gated team login' })).toBeVisible()
	})

	test('revoke mid-session: next pull withholds again without a reset', async ({ page }) => {
		revokeSeat(bob.uid)
		await setupAs(page, bob)
		await unlockWithPassphrase(page, PASS)

		const list = await api(page, 'GET', '/items')
		expect(list.body.seat.has_seat).toBe(false)
		expect(list.body.seat.withheld).toBe(1)
		expect(list.body.sync_reset).toBe(false) // 1→0 keeps cache, hides rows
		expect(list.body.items.find((i) => i.item_id === sharedItemId)).toBeUndefined()

		await expect(page.locator('#vc-seat-banner')).toBeVisible()
		await expect(page.getByRole('button', { name: /Gated team login/ })).toHaveCount(0) // i18n: fixture locale is explicitly pinned or this is test-created entity copy, not translated chrome
		// personal item still served — the gate never touches it
		await expect(page.getByRole('button', { name: /Bob personal login/ })).toBeVisible() // i18n: fixture locale is explicitly pinned or this is test-created entity copy, not translated chrome
	})
})
