// @ts-check
'use strict'
const { test, expect } = require('@playwright/test')
const { execFileSync } = require('node:child_process')
const { provisionUser, deprovisionUser, login, initVault, unlockWithPassphrase, occ } = require('./helpers/vault')


function sql(query) {
	const script = 'include "/var/www/html/config/config.php";' +
		'$pdo = new PDO("mysql:host={$CONFIG[\"dbhost\"]};dbname={$CONFIG[\"dbname\"]}", $CONFIG["dbuser"], $CONFIG["dbpassword"]);' +
		'$pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);' +
		'$pdo->exec(getenv("VC_MATRIX_SQL"));'
	return execFileSync('docker', ['exec', '-e', `VC_MATRIX_SQL=${query}`, 'nextcloud-app', 'php', '-r', script], { stdio: 'pipe', timeout: 30_000, encoding: 'utf8' })
}

/** Focused rendered proof for matrix rows not otherwise owned by a journey spec. */
const PASS = 'correct horse battery staple 42!'

test.describe.serial('matrix UI proof', () => {
	let user
	let admin
	let gid

	test.beforeAll(() => {
		user = provisionUser('en')
		admin = provisionUser('en')
		gid = 'vcgui' + user.uid.slice(-8)
		occ(['group:add', gid])
		occ(['group:adduser', 'admin', admin.uid])
	})
	test.afterAll(() => {
		deprovisionUser(user && user.uid)
		deprovisionUser(admin && admin.uid)
		try { occ(['group:delete', gid]) } catch { /* best-effort fixture cleanup */ }
	})

	test('tag/favorite filters, export settings form, collection delete confirm', async ({ page }) => {
		await login(page, user)
		await initVault(page, PASS)

		async function addLogin(title, tags, favorite) {
			const addBtn = page.getByRole('button', { name: 'Add item' })
			if (await addBtn.isVisible().catch(() => false)) await addBtn.click()
			else await page.getByRole('button', { name: 'New item' }).click()
			await page.getByRole('button', { name: 'Login', exact: true }).click()
			const editor = page.getByRole('dialog', { name: 'New item' })
			await editor.getByLabel('Title').fill(title)
			await editor.getByLabel('Username').fill(title.toLowerCase() + '@example.com')
			await editor.getByLabel('Password', { exact: true }).fill('correct horse battery staple!')
			await editor.getByText('More options', { exact: true }).click()
			await editor.getByLabel('Tags (comma separated)').fill(tags)
			if (favorite) await editor.getByLabel('Mark as favorite').check()
			await editor.getByRole('button', { name: 'Save item' }).click()
			await expect(page.getByRole('heading', { name: title })).toBeVisible()
			await page.keyboard.press('Escape')
		}
		await addLogin('Tagged Mail', 'mail, personal', true)
		await addLogin('Tagged Bank', 'finance', false)

		const rows = page.locator('#vc-item-list .vc-item-row')
		await expect(rows).toHaveCount(2)
		await page.locator('#vc-filter-tag').selectOption('mail')
		await expect(rows).toHaveCount(1)
		await expect(rows.first()).toContainText('Tagged Mail')
		await page.locator('#vc-filter-tag').selectOption('')
		await page.locator('#vc-filter-favorite').check()
		await expect(rows).toHaveCount(1)
		await expect(rows.first()).toContainText('Tagged Mail')
		await page.locator('#vc-filter-favorite').uncheck()
		await expect(rows).toHaveCount(2)

		await page.goto('/apps/vaultcheck/#export', { waitUntil: 'domcontentloaded' })
		await unlockWithPassphrase(page, PASS)
		const exportDialog = page.getByRole('dialog', { name: 'Export and backups' })
		await expect(exportDialog).toBeVisible()
		await expect(exportDialog.locator('#vc-backup-enabled')).toBeVisible()
		await exportDialog.locator('#vc-backup-enabled').check()
		await exportDialog.locator('#vc-backup-interval').fill('25')
		await exportDialog.locator('#vc-backup-path').fill('Vault matrix backups')
		const putSettings = page.waitForResponse((r) => r.url().includes('/api/v1/settings') && r.request().method() === 'PUT')
		await exportDialog.getByRole('button', { name: 'Save settings' }).click()
		await putSettings
		await page.evaluate(() => { window.location.hash = '#vault-all' })
		await page.locator('#app-navigation a[href$="#export"]').click()
		const exportDialog2 = page.getByRole('dialog', { name: 'Export and backups' })
		await expect(exportDialog2.locator('#vc-backup-enabled')).toBeChecked()
		await expect(exportDialog2.locator('#vc-backup-interval')).toHaveValue('25')
		await expect(exportDialog2.locator('#vc-backup-path')).toHaveValue('Vault matrix backups')
		await page.keyboard.press('Escape')

		await page.getByRole('button', { name: /New shared vault/ }).click() // i18n: fixture locale is explicitly pinned to English
		await page.getByLabel('New vault name').fill('Delete proof vault')
		await page.getByRole('button', { name: 'Create vault' }).click()
		const manage = page.getByRole('dialog', { name: 'Manage shared vault' })
		await expect(manage).toBeVisible()
		await manage.locator('#vc-coll-add-people').fill(gid)
		await manage.locator('.vc-picker__result').first().click()
		await manage.getByRole('button', { name: 'Add people' }).click()
		await expect(manage).toContainText(gid)
		await expect(page.locator('#vc-status-live')).toContainText('Group linked')
		await manage.getByRole('button', { name: 'Delete shared vault' }).click()
		const confirm = page.getByRole('dialog', { name: 'Delete this shared vault?' })
		await expect(confirm).toBeVisible()
		await confirm.getByRole('button', { name: 'Delete shared vault' }).click()
		await expect(manage).toBeHidden()
		await expect(page.locator('#vc-status-live')).toContainText('Shared vault deleted')
	})

	test('access/license forms reject safely and trustee handover completes release-claim', async ({ page }) => {
		await login(page, admin)
		await page.goto('/apps/vaultcheck/#access', { waitUntil: 'domcontentloaded' })
		const access = page.getByRole('dialog', { name: 'App access' })
		await expect(access).toBeVisible()
		await expect(access.locator('#vc-access-open')).toBeVisible()
		await expect(access.locator('#vc-access-users')).toBeVisible()
		await expect(access.locator('#vc-access-groups')).toBeVisible()
		await expect(access.locator('#vc-access-admins')).toBeVisible()
		await page.keyboard.press('Escape')

		await page.goto('/apps/vaultcheck/license', { waitUntil: 'domcontentloaded' })
		const keyInput = page.locator('#vc-license-key-input')
		await expect(keyInput).toBeVisible()
		await keyInput.fill('VCK2.invalid.invalid')
		const postLicense = page.waitForResponse((r) => r.url().includes('/api/v1/license') && r.request().method() === 'POST')
		await page.locator('#vc-license-save').click()
		await postLicense
		await expect(page.locator('#vc-license-feedback')).toContainText(/invalid|format/i)
		await expect(page.locator('#vc-license-key-input')).toHaveValue('VCK2.invalid.invalid')

		await page.goto('/apps/vaultcheck/', { waitUntil: 'domcontentloaded' })
		const recovery = await initVault(page, PASS)
		await page.locator('#app-navigation a.vc-nav__link[href$="#handover"]').click()
		const handover = page.getByRole('dialog', { name: 'Trusted handover' })
		await expect(handover).toBeVisible()
		await handover.getByRole('button', { name: 'Enable trusted handover' }).click()
		await expect(handover).toContainText('Armed', { timeout: 15000 })
		await handover.getByRole('button', { name: 'Add trustee' }).click()
		const seal = page.getByRole('dialog', { name: 'Seal trustee package' })
		await expect(seal).toBeVisible()
		await expect(seal.locator('#vc-dms-trustee')).toBeVisible()
		await expect(seal.locator('#vc-dms-recovery')).toBeVisible()
		await seal.locator('#vc-dms-trustee').fill(user.uid)
		await seal.locator('.vc-picker__result').first().click()
		await seal.locator('#vc-dms-recovery').fill(recovery)
		const sealPost = page.waitForResponse((r) => r.url().includes('/api/v1/dms/trustees') && r.request().method() === 'POST')
		await seal.getByRole('button', { name: 'Seal and store' }).click()
		await sealPost
		await expect(page.locator('#vc-status-live')).toContainText('Trustee package sealed', { timeout: 15000 })

		// The browser journey cannot wait days for the cron-owned release window.
		// Flip only the persisted state machine fixture after the real UI seal;
		// the trustee then exercises the real released→claim→items HTTP+rendered path.
		sql(`UPDATE oc_vc_dms SET state='released', pending_since=NULL, updated_at=UTC_TIMESTAMP() WHERE owner_uid='${admin.uid}'`)
		sql(`UPDATE oc_vc_handover SET state='released', released_at=UTC_TIMESTAMP(), updated_at=UTC_TIMESTAMP() WHERE owner_uid='${admin.uid}' AND trustee_uid='${user.uid}'`)

		await page.context().clearCookies()
		await login(page, user)
		await unlockWithPassphrase(page, PASS)
		await page.locator('#app-navigation a.vc-nav__link[href$="#handover"]').click()
		const trusteeView = page.getByRole('dialog', { name: 'Trusted handover' })
		await expect(trusteeView).toBeVisible()
		await expect(trusteeView).toContainText(/released/i)
		await trusteeView.getByRole('button', { name: 'Claim handover' }).click()
		const claimDialog = page.getByRole('dialog', { name: 'Claim handover' })
		await expect(claimDialog).toBeVisible()
		const claimPost = page.waitForResponse((r) => r.url().includes('/api/v1/dms/handovers/') && r.url().endsWith('/claim') && r.request().method() === 'POST')
		const itemsGet = page.waitForResponse((r) => r.url().includes('/api/v1/dms/handovers/') && r.url().endsWith('/items') && r.request().method() === 'GET')
		await claimDialog.getByRole('button', { name: 'Claim and import' }).click()
		await claimPost
		await itemsGet
		await expect(page.locator('#vc-status-live')).toContainText('Import finished', { timeout: 15000 })
		await expect(trusteeView).toContainText(/claimed/i, { timeout: 15000 })
	})
})
