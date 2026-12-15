// @ts-check
'use strict'
/**
 * FOCUS_PRESERVATION_CONTRACT — VaultCheck permanent probe.
 * DOM surgery exercises the exact rebuild/leave/decoy classes without
 * depending on seeded vault content; the observer is mutation-driven.
 */
const { test } = require('@playwright/test')
const {
	assertRebuildPreservesFocus,
	assertLeaveThenWipeDoesNotSteal,
	assertInterimDecoyDoesNotEndRescue,
	assertUniqueLandmarks,
} = require('../../../_shared/e2e/focus-preservation-contract')
const { provisionUser, deprovisionUser, login } = require('./helpers/vault')

const FOCUSABLE = 'button, summary, [href], input, select, textarea, [tabindex]:not([tabindex="-1"])'
const TARGET = `#app-content :is(${FOCUSABLE})`
const SURGERY_CONTAINER = `a.closest('form, ul, ol, section, .vc-card, .vc-empty') || a.parentElement`
const REBUILD = `(() => {
	const a = document.activeElement;
	const container = ${SURGERY_CONTAINER};
	if (!container) return false;
	const clone = container.cloneNode(true);
	container.replaceWith(clone);
	return true;
})()`

test.describe('FOCUS_PRESERVATION_CONTRACT', () => {
	let user
	test.beforeAll(() => { user = provisionUser('en') })
	test.afterAll(() => deprovisionUser(user && user.uid))
	test.beforeEach(async ({ page }) => {
		await login(page, user)
		await page.goto('/apps/vaultcheck/', { waitUntil: 'domcontentloaded' })
		await page.waitForSelector('#app-content', { timeout: 30_000 })
		await page.waitForTimeout(1000)
	})

	test('rebuild under focus rescues to rebuilt equivalent (never body)', async ({ page }) => {
		await assertRebuildPreservesFocus(page, {
			target: TARGET,
			rebuild: () => page.evaluate(REBUILD),
		})
	})

	test('genuine leave then wipe does not steal focus back', async ({ page }) => {
		await assertLeaveThenWipeDoesNotSteal(page, {
			target: TARGET,
			leave: async () => {
				await page.mouse.click(10, 8)
				await page.waitForTimeout(150)
			},
			rebuild: () => page.evaluate(REBUILD),
		})
	})

	test('interim decoy inside wiped hood does not end the rescue', async ({ page }) => {
		const sig = await page.evaluate(`(() => {
			const el = document.querySelector(${JSON.stringify(TARGET)});
			if (!el) return null;
			el.focus();
			return el.getAttribute('aria-label') || (el.textContent || '').trim().slice(0, 80) || el.id || el.name;
		})()`)
		test.skip(!sig, 'no focusable target in main content')
		await assertInterimDecoyDoesNotEndRescue(page, {
			target: TARGET,
			wipe: () => page.evaluate(`(() => {
				const a = document.activeElement;
				const container = ${SURGERY_CONTAINER};
				if (!container) return false;
				window.__vcProbeClone = container.cloneNode(true);
				window.__vcProbeContainer = container;
				container.textContent = '';
				return true;
			})()`),
			paintInterim: () => page.evaluate(`(() => {
				const decoy = document.createElement('button');
				decoy.textContent = 'Loading…';
				decoy.setAttribute('aria-label', 'probe decoy');
				window.__vcProbeContainer.appendChild(decoy);
				return true;
			})()`),
			rebuild: () => page.evaluate(`(() => {
				window.__vcProbeContainer.replaceChildren(...window.__vcProbeClone.childNodes);
				return true;
			})()`),
			expectSignature: sig,
		})
	})

	test('landmark uniqueness: no in-app banner, no top-level footer', async ({ page }) => {
		await assertUniqueLandmarks(page)
	})
})
