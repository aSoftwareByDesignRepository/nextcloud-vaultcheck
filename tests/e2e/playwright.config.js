// @ts-check
const { defineConfig, devices } = require('@playwright/test')

/**
 * VaultCheck slice-1 E2E. Config lives in the owned tests/e2e tree;
 * invoke from the app dir:
 *   npx playwright test -c tests/e2e/playwright.config.js
 * @playwright/test resolves from a sibling app's node_modules when this
 * app has none yet (NODE_PATH) — see the slice report.
 */
const baseURL = process.env.NC_BASE_URL || 'http://localhost:8081'

module.exports = defineConfig({
	testDir: '.',
	outputDir: './test-results',
	testMatch: '**/*.spec.js',
	timeout: 180_000,
	expect: { timeout: 15_000 },
	fullyParallel: false,
	workers: 1,
	retries: 0,
	use: {
		baseURL,
		trace: 'retain-on-failure',
		screenshot: 'only-on-failure',
	},
	projects: [
		{ name: 'chromium', use: { ...devices['Desktop Chrome'] }, testIgnore: /capture-store-screenshots\.spec\.js/ },
		{
			name: 'chromium-store',
			use: {
				...devices['Desktop Chrome'],
				viewport: { width: 1920, height: 1040 },
				deviceScaleFactor: 1,
			},
			testMatch: /capture-store-screenshots\.spec\.js/,
		},
	],
})
