#!/usr/bin/env node
/**
 * Regression: HTML attribute-context escaping on the admin license page.
 *
 * MOMOS 2026-12-21: escapeAttr() delegated to escapeHtml(), which only
 * escapes `& < >` (it is a text-node serializer). A Nextcloud display name
 * may contain `"` (backend validates length only), so a seat row assembled
 * by string concatenation turned
 *     aria-label="Remove: x" onmouseover="alert(1)"
 * into a live event handler in the app-admin session.
 *
 * Run: node tests/js/license-page-attr-escape.test.cjs
 */
'use strict';

const fs = require('fs');
const path = require('path');
const vm = require('vm');

const ROOT = path.join(__dirname, '..', '..');
const SRC = fs.readFileSync(path.join(ROOT, 'js', 'common', 'license-page.js'), 'utf8');

let failures = 0;
function assert(cond, msg) {
	if (!cond) {
		failures += 1;
		process.stderr.write('FAIL: ' + msg + '\n');
	}
}

/** Minimal browser surface: boot() finds no license root and does nothing. */
function load() {
	const sandbox = {
		console,
		module: { exports: {} },
		document: {
			readyState: 'complete',
			querySelectorAll() {
				return [];
			},
			addEventListener() {},
			createElement() {
				const node = {
					_text: '',
					set textContent(v) {
						this._text = String(v);
					},
					get textContent() {
						return this._text;
					},
					get innerHTML() {
						// What a browser serializes for a text node.
						return this._text
							.replace(/&/g, '&amp;')
							.replace(/</g, '&lt;')
							.replace(/>/g, '&gt;');
					},
				};
				return node;
			},
		},
	};
	sandbox.window = sandbox;
	vm.runInNewContext(SRC, sandbox, { filename: 'license-page.js' });
	return sandbox.module.exports;
}

function main() {
	assert(SRC.includes('escapeAttr(removeLabel'), 'seat-remove aria-label still goes through escapeAttr');

	const api = load();
	assert(api && typeof api.escapeAttr === 'function', 'escapeAttr exported for tests');

	const hostile = 'x" onmouseover="alert(document.domain)';
	const escaped = api.escapeAttr(hostile);
	assert(!escaped.includes('"'), 'escapeAttr must not emit a raw double quote');
	assert(escaped.includes('&quot;'), 'escapeAttr encodes double quotes as &quot;');
	assert(!escaped.includes(' onmouseover="'), 'attribute breakout is neutralized');

	const single = api.escapeAttr("x' onfocus='alert(1)");
	assert(!single.includes("'"), 'escapeAttr must not emit a raw single quote');

	assert(api.escapeAttr('<img src=x>') === '&lt;img src=x&gt;', 'text-context characters still escaped');
	assert(api.escapeAttr('a & b') === 'a &amp; b', 'ampersand still escaped');

	if (failures > 0) {
		process.stderr.write('\n' + failures + ' failure(s)\n');
		process.exit(1);
	}
	process.stdout.write('license-page-attr-escape.test.cjs OK (vaultcheck)\n');
}

main();
