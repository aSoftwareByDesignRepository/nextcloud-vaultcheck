/*
 * SPDX-FileCopyrightText: 2026 Alexander Maeule <info@software-by-design.de>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
/**
 * VaultCheck web vault UI (VC-03 slice 1 + VC-16 filter/org + VC-14a sshkey detail).
 * Orchestrates the frozen VaultCrypto client contract; every user-facing
 * string comes from window.vcStrings (server-rendered catalog island).
 * Keys/plaintext live in module memory only — never DOM, storage or cookies.
 */
(function () {
	'use strict';

	var VC = window.VC;
	var CR = window.VaultCrypto;

	/* ---------- strings (window.vcStrings) ---------- */
	var island = {};
	try {
		var islandEl = document.getElementById('vc-strings-json');
		if (islandEl) island = JSON.parse(islandEl.textContent || '{}');
	} catch (e) { island = {}; }
	window.vcStrings = island;
	var locale = 'en';
	try {
		var appContent = document.getElementById('app-content');
		if (appContent && appContent.dataset) {
			locale = appContent.dataset.locale || appContent.dataset.vcLocale || locale;
		}
	} catch (e) { /* keep default */ }

	function S(id) {
		if (Object.prototype.hasOwnProperty.call(island, id)) return island[id];
		return VC && VC.t ? VC.t(id) : id;
	}
	function Sf(id, subs) {
		var out = String(S(id));
		var i = 0;
		return out.replace(/%s/g, function () {
			var v = (subs || [])[i++];
			return v === undefined ? '' : String(v);
		});
	}
	function fmtNum(n) {
		try { return new Intl.NumberFormat(locale).format(n); } catch (e) { return String(n); }
	}
	function N(singularMsgid, count) {
		var forms = island['plural:' + singularMsgid];
		var text;
		if (forms && forms.length) {
			var cat = 'other';
			try { cat = new Intl.PluralRules(locale).select(count); } catch (e) { /* en/de default */ }
			var idx = cat === 'one' ? 0 : Math.min(1, forms.length - 1);
			text = forms[idx];
		} else {
			text = S(singularMsgid);
		}
		return String(text).split('%n').join(fmtNum(count));
	}
	// Every server error code has an errors.<code> catalog sentence
	// (26 codes in l10n); unknown codes fall back to generic_fallback.
	var ERR_ALIAS = {};
	function errText(code) {
		var key = ERR_ALIAS[code] || code;
		var hit = S('errors.' + key);
		if (hit && hit !== 'errors.' + key) return hit;
		return S('errors.generic_fallback');
	}
	function normalizeError(e) {
		if (e && e.code && (!e.message || e.message === e.code)) {
			e.message = errText(e.code);
		}
		return e;
	}
	function reportError(e, formErrorId) {
		normalizeError(e);
		var msg = (e && e.message) || errText('generic_fallback');
		if (formErrorId) showFormError(formErrorId, msg);
		if (VC && VC.handleError) VC.handleError(e);
		else announce(msg);
		return e;
	}
	function fail(code, fields) {
		var e = new Error(errText(code));
		e.code = code;
		if (fields) e.fields = fields;
		throw e;
	}

	/* ---------- API (frozen server contract) ---------- */
	function requestToken() {
		if (window.OC && OC.requestToken) return OC.requestToken;
		if (document.body && document.body.dataset && document.body.dataset.requesttoken) {
			return document.body.dataset.requesttoken;
		}
		var meta = document.querySelector('meta[name="requesttoken"]');
		return (meta && meta.getAttribute('content')) || '';
	}
	function api(path, opts) {
		opts = opts || {};
		// NOTE: deliberately no 'OCS-APIREQUEST' header — NC 35 exempts
		// CSRF validation for OCS requests, which would make the
		// requesttoken decorative. A valid token is sent instead and
		// the framework enforces it.
		var headers = {
			'Accept': 'application/json',
			'requesttoken': requestToken()
		};
		var init = { method: opts.method || 'GET', headers: headers, credentials: 'same-origin' };
		if (opts.json !== undefined) {
			headers['Content-Type'] = 'application/json';
			init.body = JSON.stringify(opts.json);
		}
		return fetch(VC.appBase() + '/api/v1' + path, init).then(function (res) {
			return res.text().then(function (txt) {
				var body = {};
				try { body = txt ? JSON.parse(txt) : {}; } catch (e) { body = {}; }
				if (!res.ok) {
					var code = (body && (body.error_code || body.error))
						|| (res.status === 404 ? 'not_found' : 'server_error');
					var er = new Error(errText(code));
					er.code = code; er.status = res.status;
					er.fields = (body && body.fields) || null;
					throw er;
				}
				return body && body.data !== undefined ? body.data : body;
			});
		}).catch(function (e) {
			if (e && e.code) throw e;
			var er = new Error(errText('network_error'));
			er.code = 'network_error';
			throw er;
		});
	}

	/* ---------- state (memory only) ---------- */
	var IDLE_MS = 10 * 60 * 1000;
	var WARN_MS = 60 * 1000;
	var HIDDEN_LOCK_MS = 60 * 1000;
	var CLIPBOARD_CLEAR_MS = 60 * 1000;

	var state = {
		vmk: null, secretKey: null, pubkeyB64: null,
		vaultBlob: null, vaultVersion: 0,
		items: new Map(),
		selectedId: null, lastRowEl: null,
		revealed: new Set(),
		filter: { q: '', folder: '', tag: '', type: '', favorite: false },
		editorApi: null, draft: null, editingId: null,
		pendingInit: null, recoveryGroupIndex: 0,
		totpTimer: null, lockTimer: null, clipboardTimer: null,
		lastActivity: Date.now(), idleWarned: false, hiddenSince: 0,
		lockdownRetried: false
	};

	/* ---------- DOM helpers (textContent only for user data) ---------- */
	function $(id) { return document.getElementById(id); }
	function el(tag, attrs, children) {
		if (VC && VC.el) return VC.el(tag, attrs, children);
		var node = document.createElement(tag);
		if (attrs) {
			Object.keys(attrs).forEach(function (k) {
				var v = attrs[k];
				if (v === null || v === undefined || v === false) return;
				if (k === 'class') node.className = v;
				else if (k === 'text') node.textContent = v;
				else if (k.slice(0, 2) === 'on' && typeof v === 'function') node.addEventListener(k.slice(2).toLowerCase(), v);
				else node.setAttribute(k, v === true ? '' : v);
			});
		}
		(children || []).forEach(function (c) {
			if (c) node.appendChild(typeof c === 'string' ? document.createTextNode(c) : c);
		});
		return node;
	}
	function rowForItem(itemId) {
		var list = $('vc-item-list');
		if (!list || !itemId) return null;
		return list.querySelector('[data-item-id="' + itemId + '"]');
	}
	function announce(msg) {
		var node = $('vc-status-live') || $('vc-live-region');
		if (!node) return;
		node.textContent = '';
		window.setTimeout(function () { node.textContent = msg; }, 30);
	}
	function showFormError(id, text) {
		var box = $(id);
		if (!box) return;
		box.textContent = text;
		box.hidden = false;
	}
	function clearFormError(id) {
		var box = $(id);
		if (!box) return;
		box.textContent = '';
		box.hidden = true;
	}
	function setBusy(on) {
		var loading = $('vc-loading');
		if (!loading) return;
		loading.hidden = !on;
		loading.setAttribute('aria-busy', on ? 'true' : 'false');
	}
	function showState(name) {
		var map = { loading: 'vc-loading', locked: 'vc-locked', init: 'vc-init', vault: 'vc-vault' };
		Object.keys(map).forEach(function (key) {
			var node = $(map[key]);
			if (node) node.hidden = key !== name;
		});
		if (name === 'locked') {
			var pass = $('vc-unlock-passphrase');
			if (pass) pass.focus();
		}
		if (name === 'init') {
			var initPass = $('vc-init-passphrase');
			if (initPass) initPass.focus();
		}
	}

	/* ---------- vault blob helpers ---------- */
	function vaultVersionOf(blob) {
		if (!blob) return 0;
		var v = blob.version !== undefined ? blob.version : (blob.base_version || 0);
		return Number(v) || 0;
	}
	function kdfParamsOf(blob) {
		var direct = blob && (blob.kdfParams || blob.kdf_params);
		if (direct && typeof direct === 'object') {
			return { m: direct.m, t: direct.t, p: direct.p === undefined ? 1 : direct.p, outLen: direct.outLen || 32 };
		}
		var kdf = blob && blob.kdf;
		if (kdf && typeof kdf === 'object' && (kdf.m !== undefined || kdf.t !== undefined)) {
			return { m: kdf.m, t: kdf.t, p: kdf.p === undefined ? 1 : kdf.p, outLen: kdf.outLen || 32 };
		}
		return CR.KDF_SPEC;
	}
	function saltOf(blob) {
		if (!blob) return null;
		return blob.saltB64 || blob.salt || blob.salt_b64
			|| (blob.kdf && (blob.kdf.salt || blob.kdf.saltB64)) || null;
	}
	function wrappedPassOf(blob) {
		if (!blob) return null;
		return blob.wrapped_vmk_pass || blob.wrappedVmkPass || null;
	}

	/* ---------- keys ---------- */
	function wipeKeys() {
		if (state.vmk) CR.wipe(state.vmk);
		if (state.secretKey) CR.wipe(state.secretKey);
		state.vmk = null;
		state.secretKey = null;
		state.pubkeyB64 = null;
		state.items.clear();
		state.selectedId = null;
		state.revealed.clear();
		stopTotp();
	}
	function setKeys(res) {
		state.vmk = res.vmk;
		state.secretKey = res.secretKey || null;
		state.pubkeyB64 = res.pubkeyB64 || null;
	}

	/* ---------- lockdown proof (VC-01 unlock challenge) ---------- */
	// Server issues {sealed, op, expires_at}; the sealed payload is
	// {"op":"unlock","nonce":<b64>} sealed to the vault pubkey. Returns
	// the nonce_b64 (also stored as proof_of_current for PUT /vault).
	async function proveUnlockChallenge() {
		if (!state.secretKey || !state.pubkeyB64) fail('unlock_challenge_failed');
		var ch = await api('/vault/unlock-challenge');
		var sealed = (ch && ch.sealed) || null;
		if (!sealed) fail('unlock_challenge_failed');
		var pubBytes = await CR.fromB64(state.pubkeyB64);
		var plain = await CR.unsealFromPubkey(sealed, pubBytes, state.secretKey);
		if (!plain) fail('unlock_challenge_failed');
		var payload = null;
		try { payload = JSON.parse(await CR.decodeUtf8(plain)); } catch (e) { payload = null; }
		if (!payload || !payload.nonce || (payload.op && payload.op !== 'unlock')) {
			fail('unlock_challenge_failed');
		}
		await api('/vault/unlock', {
			method: 'POST',
			json: { op: payload.op || 'unlock', nonce_b64: payload.nonce }
		});
		state.proofNonceB64 = payload.nonce;
		state.vaultBlob = await api('/vault');
		state.vaultVersion = vaultVersionOf(state.vaultBlob);
		return payload.nonce;
	}

	/* ---------- unlock flows ---------- */
	async function unlockWithPassphrase(passphrase) {
		CR.assertKdfFloor(kdfParamsOf(state.vaultBlob));
		var res = await CR.unlockVault(state.vaultBlob, passphrase);
		if (!res) fail('wrong_passphrase_or_corrupt');
		return res;
	}
	async function unlockWithRecovery(input) {
		CR.assertKdfFloor(kdfParamsOf(state.vaultBlob));
		var res = await CR.unlockVaultRecovery(state.vaultBlob, input);
		if (!res) fail('invalid_recovery_key');
		return res;
	}
	async function completeUnlock(res) {
		setKeys(res);
		var blob = state.vaultBlob || {};
		var lockedDown = blob.locked_down === true
			|| (blob.lockdown_at !== undefined && blob.lockdown_at !== null
				&& blob.lockdown_at !== false && blob.lockdown_at !== 0 && blob.lockdown_at !== '');
		if (lockedDown) await proveUnlockChallenge();
		showState('loading');
		setBusy(true);
		await loadItems();
		showState('vault');
		setBusy(false);
		refreshPageActions();
		resetIdle();
		announce(S('Vault unlocked.'));
	}

	/* ---------- boot ---------- */
	async function boot() {
		bindStatic();
		if (!CR || !CR.sodiumReady) {
			showState('locked');
			showFormError('vc-unlock-error', errText('generic_fallback'));
			return;
		}
		try {
			await CR.sodiumReady();
		} catch (e) {
			showState('locked');
			return;
		}
		setBusy(true);
		try {
			state.vaultBlob = await api('/vault');
			state.vaultVersion = vaultVersionOf(state.vaultBlob);
			showState('locked');
		} catch (e) {
			if (e && (e.code === 'vault_not_found' || e.status === 404)) {
				showState('init');
			} else {
				showState('locked');
				showFormError('vc-unlock-error', e && e.message ? e.message : errText('generic_fallback'));
			}
		} finally {
			setBusy(false);
		}
	}

	/* ---------- misc helpers ---------- */
	async function newItemId() {
		if (window.crypto && window.crypto.randomUUID) return window.crypto.randomUUID();
		var b = await CR.randomBytes(16);
		b[6] = (b[6] & 0x0f) | 0x40;
		b[8] = (b[8] & 0x3f) | 0x80;
		var hex = await CR.toHex(b);
		return hex.slice(0, 8) + '-' + hex.slice(8, 12) + '-' + hex.slice(12, 16)
			+ '-' + hex.slice(16, 20) + '-' + hex.slice(20, 32);
	}
	function typeLabel(type) {
		var map = {
			login: 'Login', note: 'Secure note', card: 'Card',
			identity: 'Identity', sshkey: 'SSH key', env: 'Environment variables'
		};
		return S(map[type] || 'Login');
	}
	function fmtDateTime(iso) {
		if (!iso) return '';
		try {
			return new Intl.DateTimeFormat(locale, { dateStyle: 'medium', timeStyle: 'short' }).format(new Date(iso));
		} catch (e) { return String(iso); }
	}
	function clearClipboardTimer() {
		if (state.clipboardTimer) { clearTimeout(state.clipboardTimer); state.clipboardTimer = null; }
	}
	async function copyText(text, copiedMsgid) {
		var ok = false;
		try {
			if (navigator.clipboard && navigator.clipboard.writeText) {
				await navigator.clipboard.writeText(text);
				ok = true;
			}
		} catch (e) { ok = false; }
		if (!ok) {
			try {
				var ta = document.createElement('textarea');
				ta.value = text;
				ta.setAttribute('readonly', '');
				ta.style.position = 'fixed';
				ta.style.opacity = '0';
				document.body.appendChild(ta);
				ta.select();
				ok = document.execCommand('copy');
				ta.remove();
			} catch (e) { ok = false; }
		}
		if (!ok) fail('clipboard_unavailable');
		clearClipboardTimer();
		// Best-effort auto-clear (60 s unified, SPEC VC-03).
		state.clipboardTimer = window.setTimeout(function () {
			state.clipboardTimer = null;
			if (navigator.clipboard && navigator.clipboard.writeText) {
				navigator.clipboard.writeText('').catch(function () { /* ignored */ });
			}
			announce(S('Clipboard cleared.'));
		}, CLIPBOARD_CLEAR_MS);
		announce(S(copiedMsgid || 'Copied to clipboard. It will be cleared automatically.'));
	}
	function decodeBase32(input) {
		var alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
		var clean = String(input || '').replace(/[\s-]/g, '').toUpperCase().replace(/=+$/, '');
		var bytes = new Uint8Array(Math.floor(clean.length * 5 / 8));
		var bits = 0;
		var bitCount = 0;
		var out = 0;
		for (var i = 0; i < clean.length; i++) {
			var idx = alphabet.indexOf(clean[i]);
			if (idx < 0) return null;
			bits = (bits << 5) | idx;
			bitCount += 5;
			if (bitCount >= 8) {
				bitCount -= 8;
				bytes[out++] = (bits >>> bitCount) & 0xff;
			}
		}
		return bytes.slice(0, out);
	}

	/* ---------- items: load + decrypt ---------- */
	function plainOf(item) { return item && item.plain ? item.plain : null; }
	async function decryptRow(row) {
		var rec = {
			itemId: row.item_id || row.itemId,
			version: Number(row.version) || 1,
			ciphertext: row.ciphertext,
			wrappedCek: row.wrapped_cek || row.wrappedCek,
			createdAt: row.created_at || row.createdAt || null,
			updatedAt: row.updated_at || row.updatedAt || null,
			plain: null
		};
		try {
			var text = await CR.decryptItem(rec.ciphertext, rec.wrappedCek, state.vmk, rec.itemId, rec.version);
			if (text !== null) rec.plain = JSON.parse(text);
		} catch (e) { rec.plain = null; }
		return rec;
	}
	async function loadItems() {
		var data = await api('/items');
		var rows = (data && data.items) || [];
		state.items = new Map();
		for (var i = 0; i < rows.length; i++) {
			var row = rows[i];
			if (row.tombstone) continue;
			var rec = await decryptRow(row);
			if (rec.itemId) state.items.set(rec.itemId, rec);
		}
		refreshFilterOptions();
		renderList();
		renderDetailPlaceholder();
	}
	function upsertLocal(rec) {
		state.items.set(rec.itemId, rec);
		refreshFilterOptions();
		renderList();
	}

	/* ---------- items: filter + list (VC-16) ---------- */
	function matchesFilter(rec) {
		var f = state.filter;
		var p = plainOf(rec);
		if (!p) return !f.q && !f.type && !f.folder && !f.tag && !f.favorite;
		if (f.type && p.type !== f.type) return false;
		if (f.favorite && !p.favorite) return false;
		if (f.folder) {
			if (f.folder === '__none__') { if (p.folder) return false; }
			else if ((p.folder || '') !== f.folder) return false;
		}
		if (f.tag && (p.tags || []).indexOf(f.tag) < 0) return false;
		if (f.q) {
			var hay = [p.title || '', p.username || '', p.folder || '',
				(p.tags || []).join(' '), typeLabel(p.type || 'login')]
				.join(' ').toLowerCase();
			if (hay.indexOf(f.q.toLowerCase()) < 0) return false;
		}
		return true;
	}
	function sortedRecords() {
		var arr = Array.from(state.items.values());
		arr.sort(function (a, b) {
			var pa = plainOf(a) || {};
			var pb = plainOf(b) || {};
			if (!!pa.favorite !== !!pb.favorite) return pa.favorite ? -1 : 1;
			return String(pa.title || a.itemId).localeCompare(String(pb.title || b.itemId), locale);
		});
		return arr;
	}
	function rebuildSelect(selectEl, currentValue, entries) {
		if (!selectEl) return '';
		var keep = currentValue;
		while (selectEl.firstChild) selectEl.removeChild(selectEl.firstChild);
		entries.forEach(function (en) {
			selectEl.appendChild(el('option', { value: en.value, text: en.label }));
		});
		var values = entries.map(function (en) { return en.value; });
		if (values.indexOf(keep) < 0) keep = '';
		selectEl.value = keep;
		return keep;
	}
	function refreshFilterOptions() {
		var folders = new Set();
		var tags = new Set();
		var hasNoFolder = false;
		state.items.forEach(function (rec) {
			var p = plainOf(rec);
			if (!p) return;
			if (p.folder) folders.add(p.folder); else hasNoFolder = true;
			(p.tags || []).forEach(function (t) { tags.add(t); });
		});
		var folderEntries = [{ value: '', label: S('All folders') }];
		Array.from(folders).sort(function (a, b) { return a.localeCompare(b, locale); })
			.forEach(function (f) { folderEntries.push({ value: f, label: f }); });
		if (hasNoFolder) folderEntries.push({ value: '__none__', label: S('No folder') });
		state.filter.folder = rebuildSelect($('vc-filter-folder'), state.filter.folder, folderEntries);
		var tagEntries = [{ value: '', label: S('All tags') }];
		Array.from(tags).sort(function (a, b) { return a.localeCompare(b, locale); })
			.forEach(function (t) { tagEntries.push({ value: t, label: t }); });
		state.filter.tag = rebuildSelect($('vc-filter-tag'), state.filter.tag, tagEntries);
	}
	function renderList() {
		var list = $('vc-item-list');
		var empty = $('vc-empty');
		var countEl = $('vc-list-count');
		if (!list) return;
		while (list.firstChild) list.removeChild(list.firstChild);
		var all = sortedRecords();
		var visible = all.filter(matchesFilter);
		if (countEl) countEl.textContent = N('%n item', visible.length);
		visible.forEach(function (rec) {
			var p = plainOf(rec);
			var title = p ? String(p.title || '') : errText('decrypt_failed');
			var sub = p
				? [typeLabel(p.type || 'login'), p.username || '', p.folder || ''].filter(Boolean).join(' · ')
				: errText('decrypt_failed');
			var label = el('span', { class: 'vc-item-row__main' }, [
				el('span', { class: 'vc-item-row__title', text: title }),
				el('span', { class: 'vc-item-row__sub', text: sub })
			]);
			var children = [label];
			if (p && p.favorite) {
				children.push(el('span', { class: 'vc-item-row__fav', 'aria-label': S('Favorite'), text: '★' }));
			}
			var btn = el('button', {
				type: 'button',
				class: 'vc-item-row' + (state.selectedId === rec.itemId ? ' is-selected' : ''),
				'aria-label': Sf('Open item %s', [title]),
				'data-item-id': rec.itemId
			}, children);
			btn.addEventListener('click', function () { selectItem(rec.itemId, btn); });
			var li = el('li', {}, [btn]);
			list.appendChild(li);
		});
		if (empty) {
			var isEmptyVault = state.items.size === 0;
			empty.hidden = visible.length > 0;
			if (!empty.hidden) {
				$('vc-empty-title').textContent = isEmptyVault ? S('Your vault is empty.') : S('No items found');
				$('vc-empty-text').textContent = isEmptyVault
					? S('Add your first item to get started.')
					: S('No items match your filters. Clear the filters or add a new item.');
			}
		}
		refreshPageActions();
	}
	function currentFilterHasValues() {
		var f = state.filter;
		return !!(f.q || f.folder || f.tag || f.type || f.favorite);
	}

	/* ---------- detail pane ---------- */
	function stopTotp() {
		if (state.totpTimer) { clearInterval(state.totpTimer); state.totpTimer = null; }
	}
	function fieldNode(labelText, valueNode) {
		return el('div', { class: 'vc-detail-field' }, [
			el('span', { class: 'vc-detail-field__label', text: labelText }),
			valueNode
		]);
	}
	function copyButton(value, labelText, copiedMsgid) {
		var btn = el('button', {
			type: 'button', class: 'vc-btn vc-btn--secondary vc-btn--small',
			'aria-label': Sf('Copy %s', [labelText]), text: S('Copy')
		});
		btn.addEventListener('click', function () {
			copyText(value, copiedMsgid).catch(function (e) { reportError(e); });
		});
		return btn;
	}
	function plainField(labelText, value, mono) {
		var val = el('div', {
			class: 'vc-detail-field__value' + (mono ? ' vc-detail-field__value--mono' : ''),
			text: value === undefined || value === null ? '' : String(value)
		});
		var row = el('div', { class: 'vc-secret__row' }, [
			val,
			el('span', { class: 'vc-secret__actions' }, [copyButton(String(value || ''), labelText)])
		]);
		return fieldNode(labelText, row);
	}
	function secretField(labelText, value, opts) {
		opts = opts || {};
		var masked = '••••••';
		var val = el('span', {
			class: 'vc-secret__value', text: masked,
			'aria-label': labelText
		});
		var actions = el('span', { class: 'vc-secret__actions' });
		actions.appendChild(copyButton(String(value || ''), labelText));
		var revealed = false;
		var revealBtn = el('button', {
			type: 'button', class: 'vc-btn vc-btn--secondary vc-btn--small',
			'aria-label': Sf('Reveal %s', [labelText]), text: S('Reveal')
		});
		function setRevealed(on) {
			revealed = on;
			val.textContent = on ? String(value || '') : masked;
			revealBtn.textContent = on ? S('Hide') : S('Reveal');
			revealBtn.setAttribute('aria-label', on ? Sf('Hide %s', [labelText]) : Sf('Reveal %s', [labelText]));
			revealBtn.setAttribute('aria-pressed', on ? 'true' : 'false');
		}
		revealBtn.setAttribute('aria-pressed', 'false');
		revealBtn.addEventListener('click', function () {
			if (!revealed && opts.reauth) {
				reauthThen(function () { setRevealed(true); });
			} else {
				setRevealed(!revealed);
			}
		});
		actions.appendChild(revealBtn);
		var row = el('div', { class: 'vc-secret__row' }, [val, actions]);
		return fieldNode(labelText, row);
	}
	function reauthThen(onOk) {
		var input = el('input', {
			class: 'vc-input', id: 'vc-reauth-pass', name: 'passphrase',
			type: 'password', autocomplete: 'current-password', required: 'required'
		});
		var body = el('div', {}, [
			el('div', { class: 'vc-field' }, [
				el('label', { class: 'vc-label', 'for': 'vc-reauth-pass', text: S('Current passphrase') }),
				input
			])
		]);
		VC.openDialog({
			title: S(optsTitleReauth),
			body: body,
			submitLabel: S('Reveal'),
			cancelLabel: S('Cancel'),
			noDirtyGuard: true,
			onSubmit: async function (fd) {
				var entered = String(fd.get('passphrase') || '');
				var res = null;
				try {
					CR.assertKdfFloor(kdfParamsOf(state.vaultBlob));
					res = await CR.unlockVault(state.vaultBlob, entered);
				} catch (e) { res = null; }
				if (!res) fail('wrong_passphrase_or_corrupt');
				if (res.vmk) CR.wipe(res.vmk);
				if (res.secretKey) CR.wipe(res.secretKey);
				onOk();
			}
		});
	}
	var optsTitleReauth = 'Reveal private key';
	function totpField(plain) {
		var t = plain.totp || {};
		var codeEl = el('div', { class: 'vc-totp__code', text: '------', 'aria-hidden': 'true' });
		var wrap = el('div', { class: 'vc-totp', role: 'status',
			'aria-label': Sf('Current one-time code: %s', ['------']) }, [
			el('span', { class: 'vc-detail-field__label', text: S('One-time code') }),
			codeEl,
			el('div', { class: 'vc-totp__countdown', text: '' })
		]);
		var secretBytes = decodeBase32(t.secret || '');
		var opts = {
			algo: t.algo || (CR.totpDefault ? CR.totpDefault().algo : 'sha256'),
			digits: t.digits || 6,
			period: t.period || 30
		};
		var lastCode = null;
		var busy = false;
		function tick() {
			if (busy || !secretBytes) return;
			busy = true;
			CR.totp(secretBytes, opts).then(function (res) {
				busy = false;
				if (!document.contains(codeEl)) { stopTotp(); return; }
				codeEl.textContent = res.code;
				wrap.setAttribute('aria-label', Sf('Current one-time code: %s', [res.code]));
				var cd = wrap.querySelector('.vc-totp__countdown');
				if (cd) cd.textContent = N('New code in %n second.', res.expiresIn);
				if (lastCode !== res.code) {
					lastCode = res.code;
					announce(Sf('Current one-time code: %s', [res.code]));
				}
			}).catch(function () { busy = false; });
		}
		tick();
		stopTotp();
		state.totpTimer = window.setInterval(tick, 1000);
		return fieldNode(S('One-time code'), wrap);
	}
	function renderDetailPlaceholder() {
		stopTotp();
		state.selectedId = null;
		var body = $('vc-detail-body');
		if (!body) return;
		while (body.firstChild) body.removeChild(body.firstChild);
		body.appendChild(el('p', { class: 'vc-detail__placeholder', text: S('Select an item to view its details.') }));
		var pane = $('vc-detail');
		if (pane) pane.classList.remove('is-open');
	}
	function closeDetail(returnFocus) {
		var id = state.selectedId;
		renderDetailPlaceholder();
		renderList();
		if (returnFocus) {
			var row = rowForItem(id) || state.lastRowEl;
			state.lastRowEl = row || null;
			if (row) row.focus();
		}
	}
	function selectItem(itemId, rowEl) {
		var rec = state.items.get(itemId);
		if (!rec) return;
		state.selectedId = itemId;
		state.lastRowEl = rowEl || null;
		state.revealed.clear();
		stopTotp();
		renderDetail(rec);
		renderList();
		state.lastRowEl = rowForItem(itemId) || rowEl || null;
		var pane = $('vc-detail');
		if (pane) pane.classList.add('is-open');
		var heading = $('vc-detail-title');
		if (heading) heading.focus();
	}
	function renderDetail(rec) {
		var body = $('vc-detail-body');
		if (!body) return;
		while (body.firstChild) body.removeChild(body.firstChild);
		var p = plainOf(rec);
		if (!p) {
			body.appendChild(el('p', { class: 'vc-auth__error', role: 'alert', text: errText('decrypt_failed') }));
			return;
		}
		var backBtn = el('button', {
			type: 'button', class: 'vc-btn vc-btn--secondary vc-back-btn', text: S('Back to list')
		});
		backBtn.addEventListener('click', function () { closeDetail(true); });
		var titleEl = el('h2', {
			class: 'vc-detail__title', id: 'vc-detail-title', tabindex: '-1',
			text: String(p.title || '')
		});
		var editBtn = el('button', { type: 'button', class: 'vc-btn vc-btn--secondary', text: S('Edit') });
		editBtn.addEventListener('click', function () { openEditor(p.type || 'login', rec); });
		var delBtn = el('button', { type: 'button', class: 'vc-btn vc-btn--danger', text: S('Delete') });
		delBtn.addEventListener('click', function () { deleteItem(rec); });
		var head = el('div', { class: 'vc-detail__head' }, [
			backBtn,
			titleEl,
			el('span', { class: 'vc-badge vc-badge--neutral' }, [
				el('span', { class: 'vc-badge__label', text: typeLabel(p.type || 'login') })
			]),
			el('span', { class: 'vc-detail__actions' }, [editBtn, delBtn])
		]);
		body.appendChild(head);
		var metaBits = [];
		if (rec.createdAt) metaBits.push(S('Created') + ': ' + fmtDateTime(rec.createdAt));
		if (rec.updatedAt) metaBits.push(S('Updated') + ': ' + fmtDateTime(rec.updatedAt));
		if (p.folder) metaBits.push(S('Folder') + ': ' + p.folder);
		if (p.tags && p.tags.length) metaBits.push(S('Tag') + ': ' + p.tags.join(', '));
		if (p.favorite) metaBits.push(S('Favorite'));
		body.appendChild(el('p', { class: 'vc-detail__meta', text: metaBits.join(' · ') }));
		var fields = el('div', { class: 'vc-detail-fields' });
		var type = p.type || 'login';
		if (type === 'login') {
			if (p.username) fields.appendChild(plainField(S('Username'), p.username));
			fields.appendChild(secretField(S('Password'), p.password || ''));
			if (p.website) fields.appendChild(plainField(S('Website'), p.website));
			if (p.totp && p.totp.secret) fields.appendChild(totpField(p));
			if (p.notes) fields.appendChild(plainField(S('Notes'), p.notes));
		} else if (type === 'note') {
			fields.appendChild(plainField(S('Body'), p.body || ''));
			if (p.notes) fields.appendChild(plainField(S('Notes'), p.notes));
		} else if (type === 'card') {
			if (p.holder) fields.appendChild(plainField(S('Card holder'), p.holder));
			fields.appendChild(secretField(S('Card number'), p.number || ''));
			if (p.expiry) fields.appendChild(plainField(S('Expiry (MM/YY)'), p.expiry));
			fields.appendChild(secretField(S('Security code (CVV)'), p.cvv || ''));
			if (p.notes) fields.appendChild(plainField(S('Notes'), p.notes));
		} else if (type === 'identity') {
			if (p.full_name) fields.appendChild(plainField(S('Full name'), p.full_name));
			if (p.email) fields.appendChild(plainField(S('Email'), p.email));
			if (p.phone) fields.appendChild(plainField(S('Phone'), p.phone));
			if (p.date_of_birth) fields.appendChild(plainField(S('Date of birth'), p.date_of_birth));
			if (p.address) fields.appendChild(plainField(S('Address'), p.address));
			if (p.notes) fields.appendChild(plainField(S('Notes'), p.notes));
		} else if (type === 'sshkey') {
			// VC-14a: public key + fingerprint always visible; private key gated.
			fields.appendChild(plainField(S('Public key'), p.public_key || '', true));
			fields.appendChild(plainField(S('Fingerprint'), p.fingerprint || '', true));
			fields.appendChild(secretField(S('Private key'), p.private_key || '', { reauth: true }));
		} else if (type === 'env') {
			(p.variables || []).forEach(function (v) {
				fields.appendChild(secretField(String(v.key || ''), v.value || ''));
			});
		}
		body.appendChild(fields);
	}
	async function deleteItem(rec) {
		var ok = await VC.confirmDialog(S('Delete this item?'),
			S('This item will be permanently removed from your vault.'),
			{ confirmLabel: S('Delete item'), danger: true });
		if (!ok) return;
		try {
			await api('/items/' + encodeURIComponent(rec.itemId), { method: 'DELETE' });
			state.items.delete(rec.itemId);
			if (state.selectedId === rec.itemId) state.selectedId = null;
			renderList();
			renderDetailPlaceholder();
			announce(S('Item deleted.'));
			var search = $('vc-filter-q');
			if (search) search.focus();
		} catch (e) { reportError(e); }
	}

	/* ---------- editor (create/edit, F7 plaintext inside ciphertext) ---------- */
	function textField(id, labelText, value, attrs) {
		attrs = attrs || {};
		var input = el('input', Object.assign({
			class: 'vc-input', id: id, name: id, type: 'text',
			autocomplete: 'off'
		}, attrs));
		input.value = value || '';
		return {
			node: el('div', { class: 'vc-field' }, [
				el('label', { class: 'vc-label', 'for': id, text: labelText }),
				input
			]),
			input: input
		};
	}
	function areaField(id, labelText, value, attrs) {
		var area = el('textarea', Object.assign({
			class: 'vc-textarea', id: id, name: id, rows: '4', autocomplete: 'off'
		}, attrs || {}));
		area.value = value || '';
		return {
			node: el('div', { class: 'vc-field' }, [
				el('label', { class: 'vc-label', 'for': id, text: labelText }),
				area
			]),
			input: area
		};
	}
	function addEnvRow(container, keyVal, valVal) {
		var keyInput = el('input', { class: 'vc-input', type: 'text', autocomplete: 'off', 'data-env-key': '1', 'aria-label': S('Key') });
		keyInput.value = keyVal || '';
		var valInput = el('input', { class: 'vc-input', type: 'password', autocomplete: 'off', 'data-env-value': '1', 'aria-label': S('Value') });
		valInput.value = valVal || '';
		var removeBtn = el('button', {
			type: 'button', class: 'vc-btn vc-btn--secondary vc-btn--small',
			'aria-label': S('Remove variable'), text: S('Remove variable')
		});
		var row = el('div', { class: 'vc-env-row' }, [
			el('div', { class: 'vc-field' }, [el('label', { class: 'vc-label', text: S('Key') }), keyInput]),
			el('div', { class: 'vc-field' }, [el('label', { class: 'vc-label', text: S('Value') }), valInput]),
			removeBtn
		]);
		removeBtn.addEventListener('click', function () { row.remove(); });
		container.appendChild(row);
		return row;
	}
	function openEditor(type, existingRec) {
		if (!state.vmk) { announce(errText('session_expired')); return; }
		var p = existingRec ? (plainOf(existingRec) || {}) : {};
		var body = el('div', {});
		var titleF = textField('vc-ed-title', S('Title'), p.title || '');
		titleF.input.required = true;
		body.appendChild(titleF.node);
		var fields = {};
		function keep(name, f) { fields[name] = f; body.appendChild(f.node); return f; }
		if (type === 'login') {
			keep('username', textField('vc-ed-username', S('Username'), p.username || '', { autocomplete: 'username' }));
			var pw = keep('password', textField('vc-ed-password', S('Password'), p.password || '', { type: 'password', autocomplete: 'new-password' }));
			var genPw = el('button', { type: 'button', class: 'vc-btn vc-btn--secondary vc-btn--small', text: S('Generate password') });
			genPw.addEventListener('click', function () {
				CR.generatePassword(20).then(function (v) { pw.input.value = v; }).catch(function (e) { reportError(e); });
			});
			body.appendChild(el('div', { class: 'vc-gen-row' }, [genPw]));
			keep('website', textField('vc-ed-website', S('Website'), p.website || '', { type: 'url' }));
			keep('totp', textField('vc-ed-totp', S('TOTP secret (Base32, optional)'),
				(p.totp && p.totp.secret) || '', { autocapitalize: 'characters', spellcheck: 'false' }));
			keep('notes', areaField('vc-ed-notes', S('Notes'), p.notes || ''));
		} else if (type === 'note') {
			keep('body', areaField('vc-ed-body', S('Body'), p.body || ''));
		} else if (type === 'card') {
			keep('holder', textField('vc-ed-holder', S('Card holder'), p.holder || ''));
			keep('number', textField('vc-ed-number', S('Card number'), p.number || '', { inputmode: 'numeric' }));
			keep('expiry', textField('vc-ed-expiry', S('Expiry (MM/YY)'), p.expiry || '', { placeholder: 'MM/YY' }));
			var cvv = keep('cvv', textField('vc-ed-cvv', S('Security code (CVV)'), p.cvv || '', { type: 'password', inputmode: 'numeric' }));
			var genPin = el('button', { type: 'button', class: 'vc-btn vc-btn--secondary vc-btn--small', text: S('Generate PIN') });
			genPin.addEventListener('click', function () {
				CR.generatePin(3).then(function (v) { cvv.input.value = v; }).catch(function (e) { reportError(e); });
			});
			body.appendChild(el('div', { class: 'vc-gen-row' }, [genPin]));
			keep('notes', areaField('vc-ed-notes', S('Notes'), p.notes || ''));
		} else if (type === 'identity') {
			keep('full_name', textField('vc-ed-fullname', S('Full name'), p.full_name || ''));
			keep('email', textField('vc-ed-email', S('Email'), p.email || '', { type: 'email' }));
			keep('phone', textField('vc-ed-phone', S('Phone'), p.phone || '', { type: 'tel' }));
			keep('date_of_birth', textField('vc-ed-dob', S('Date of birth'), p.date_of_birth || ''));
			keep('address', areaField('vc-ed-address', S('Address'), p.address || ''));
			keep('notes', areaField('vc-ed-notes', S('Notes'), p.notes || ''));
		} else if (type === 'sshkey') {
			keep('public_key', areaField('vc-ed-public', S('Public key'), p.public_key || '', { rows: '3', spellcheck: 'false' }));
			keep('private_key', areaField('vc-ed-private', S('Private key'), p.private_key || '', { rows: '6', spellcheck: 'false' }));
			keep('fingerprint', textField('vc-ed-fingerprint', S('Fingerprint'), p.fingerprint || '', { spellcheck: 'false' }));
		} else if (type === 'env') {
			var envBox = el('div', { id: 'vc-ed-env-rows' });
			(p.variables || []).forEach(function (v) { addEnvRow(envBox, v.key || '', v.value || ''); });
			if (!envBox.firstChild) addEnvRow(envBox, '', '');
			var addVar = el('button', { type: 'button', class: 'vc-btn vc-btn--secondary vc-btn--small', text: S('Add variable') });
			addVar.addEventListener('click', function () { addEnvRow(envBox, '', ''); });
			body.appendChild(envBox);
			body.appendChild(el('div', { class: 'vc-gen-row' }, [addVar]));
		}
		var folderF = keep('folder', textField('vc-ed-folder', S('Folder'), p.folder || ''));
		var tagsF = keep('tags', textField('vc-ed-tags', S('Tags (comma separated)'), (p.tags || []).join(', ')));
		var favInput = el('input', { type: 'checkbox', id: 'vc-ed-favorite', name: 'vc-ed-favorite' });
		favInput.checked = !!p.favorite;
		body.appendChild(el('div', { class: 'vc-field vc-switch-field' }, [
			el('label', { 'for': 'vc-ed-favorite' }, [favInput, document.createTextNode(' ' + S('Mark as favorite'))])
		]));
		var dialogApi = VC.openDialog({
			title: existingRec ? S('Edit item') : S('New item'),
			body: body,
			submitLabel: S('Save item'),
			cancelLabel: S('Cancel'),
			wide: true,
			onSubmit: async function () {
				var title = titleF.input.value.trim();
				if (!title) {
					if (VC.markFieldError) VC.markFieldError(titleF.input, S('Item title is required.'));
					var terr = new Error(S('Item title is required.'));
					terr.code = 'invalid_payload';
					throw terr;
				}
				var plain = { schema: 1, type: type, title: title };
				function val(name) { return fields[name] ? fields[name].input.value.trim() : ''; }
				if (type === 'login') {
					plain.username = val('username');
					plain.password = fields.password.input.value;
					plain.website = val('website');
					plain.notes = val('notes');
					var totpSecret = val('totp');
					if (totpSecret) {
						var dflt = CR.totpDefault ? CR.totpDefault() : { algo: 'sha256', digits: 6, period: 30 };
						plain.totp = { secret: totpSecret.toUpperCase().replace(/[\s-]/g, ''), algo: 'sha256', digits: dflt.digits, period: dflt.period };
					}
				} else if (type === 'note') {
					plain.body = fields.body.input.value;
				} else if (type === 'card') {
					plain.holder = val('holder');
					plain.number = val('number').replace(/[\s-]/g, '');
					plain.expiry = val('expiry');
					plain.cvv = val('cvv');
					plain.notes = val('notes');
				} else if (type === 'identity') {
					plain.full_name = val('full_name');
					plain.email = val('email');
					plain.phone = val('phone');
					plain.date_of_birth = val('date_of_birth');
					plain.address = fields.address.input.value;
					plain.notes = val('notes');
				} else if (type === 'sshkey') {
					plain.public_key = fields.public_key.input.value.trim();
					plain.private_key = fields.private_key.input.value;
					plain.fingerprint = val('fingerprint');
				} else if (type === 'env') {
					var vars = [];
					body.querySelectorAll('.vc-env-row').forEach(function (row) {
						var k = row.querySelector('[data-env-key]').value.trim();
						var v = row.querySelector('[data-env-value]').value;
						if (k) vars.push({ key: k, value: v });
					});
					plain.variables = vars;
				}
				plain.folder = folderF.input.value.trim();
				plain.tags = tagsF.input.value.split(',').map(function (t) { return t.trim(); }).filter(Boolean);
				plain.favorite = favInput.checked;
				var itemId = existingRec ? existingRec.itemId : await newItemId();
				var newVersion = existingRec ? (existingRec.version + 1) : 1;
				var enc = await CR.encryptItem(JSON.stringify(plain), state.vmk, itemId, newVersion);
				var saved;
				if (existingRec) {
					saved = await api('/items/' + encodeURIComponent(itemId), {
						method: 'PUT',
						json: { base_version: existingRec.version, ciphertext: enc.ciphertext, wrapped_cek: enc.wrappedCek }
					});
				} else {
					var created = await api('/items', {
						method: 'POST',
						json: { item_id: itemId, ciphertext: enc.ciphertext, wrapped_cek: enc.wrappedCek }
					});
					saved = (created && created.item) || created;
				}
				var rec = {
					itemId: itemId,
					version: Number(saved.version) || newVersion,
					ciphertext: saved.ciphertext || enc.ciphertext,
					wrappedCek: saved.wrapped_cek || saved.wrappedCek || enc.wrappedCek,
					createdAt: existingRec ? existingRec.createdAt : (saved.created_at || null),
					updatedAt: saved.updated_at || null,
					plain: plain
				};
				upsertLocal(rec);
				selectItem(itemId, state.lastRowEl);
				announce(S('Item saved.'));
			}
		});
		state.editorApi = dialogApi;
		dialogApi.dialog.addEventListener('close', function () {
			if (state.editorApi === dialogApi) state.editorApi = null;
		});
	}
	function openNewItem() {
		if (!state.vmk) { announce(errText('session_expired')); return; }
		var list = el('div', { class: 'vc-gen-row' });
		var picker = null;
		['login', 'note', 'card', 'identity', 'sshkey', 'env'].forEach(function (t) {
			var btn = el('button', { type: 'button', class: 'vc-btn vc-btn--secondary', text: typeLabel(t) });
			btn.addEventListener('click', function () {
				if (picker) picker.close();
				openEditor(t, null);
			});
			list.appendChild(btn);
		});
		picker = VC.openDialog({
			title: S('New item'),
			body: list,
			submitLabel: S('Add item'),
			cancelLabel: S('Cancel')
		});
		state.editorApi = picker;
		picker.dialog.addEventListener('close', function () {
			if (state.editorApi === picker) state.editorApi = null;
		});
	}

	/* ---------- page actions / lock / idle ---------- */
	function refreshPageActions() {
		if (!VC || !VC.pageActions) return;
		var vaultEl = $('vc-vault');
		var unlocked = !!state.vmk && vaultEl && !vaultEl.hidden;
		var defs = [];
		if (unlocked && state.items.size > 0) {
			defs.push({ id: 'vc-page-new', label: S('New item'), primary: true, onClick: function () { openNewItem(); } });
		}
		if (unlocked) {
			defs.push({ id: 'vc-page-lock', label: S('Lock vault'), onClick: function () { lockVault('manual'); } });
		}
		VC.pageActions(defs);
	}
	function clearUnlockedDom() {
		var list = $('vc-item-list');
		if (list) while (list.firstChild) list.removeChild(list.firstChild);
		var q = $('vc-filter-q');
		if (q) q.value = '';
		var count = $('vc-list-count');
		if (count) count.textContent = '';
		var empty = $('vc-empty');
		if (empty) empty.hidden = true;
		renderDetailPlaceholder();
	}
	function lockVault(reason) {
		if (state.editorApi) {
			try { state.editorApi.close(); } catch (e) { /* already closed */ }
			state.editorApi = null;
		}
		clearClipboardTimer();
		if (navigator.clipboard && navigator.clipboard.writeText) {
			navigator.clipboard.writeText('').catch(function () { /* ignored */ });
		}
		if (state.lockTimer) clearTimeout(state.lockTimer);
		if (state.lockTimerWarn) clearTimeout(state.lockTimerWarn);
		wipeKeys();
		clearUnlockedDom();
		state.filter = { q: '', folder: '', tag: '', type: '', favorite: false };
		refreshFilterOptions();
		var passForm = $('vc-unlock-form');
		var recForm = $('vc-unlock-recovery-form');
		if (passForm) passForm.hidden = false;
		if (recForm) recForm.hidden = true;
		var up = $('vc-unlock-passphrase');
		if (up) up.value = '';
		var rk = $('vc-unlock-recovery-key');
		if (rk) rk.value = '';
		showState('locked');
		announce(reason === 'idle'
			? S('Your vault locked automatically due to inactivity.')
			: S('Vault locked. Unlock to continue.'));
		refreshPageActions();
	}
	function resetIdle() {
		if (state.lockTimer) clearTimeout(state.lockTimer);
		if (state.lockTimerWarn) clearTimeout(state.lockTimerWarn);
		if (!state.vmk) return;
		state.lastActivity = Date.now();
		state.idleWarned = false;
		state.lockTimerWarn = window.setTimeout(function () {
			if (!state.vmk) return;
			announce(N('Your vault will lock in %n second.', Math.round(WARN_MS / 1000)));
			state.idleWarned = true;
		}, Math.max(0, IDLE_MS - WARN_MS));
		state.lockTimer = window.setTimeout(function () { lockVault('idle'); }, IDLE_MS);
	}
	function onActivity() {
		if (!state.vmk) return;
		if (Date.now() - state.lastActivity < 5000) return;
		resetIdle();
	}
	function wipeOnUnload() {
		clearClipboardTimer();
		stopTotp();
		if (!CR) { state.vmk = null; state.secretKey = null; return; }
		if (state.vmk) CR.wipe(state.vmk);
		if (state.secretKey) CR.wipe(state.secretKey);
		state.vmk = null;
		state.secretKey = null;
	}

	/* ---------- security: passphrase change + freeze ---------- */
	function openChangePassphrase() {
		if (!state.vmk) { announce(errText('session_expired')); return; }
		var cur = textField('vc-cp-current', S('Current passphrase'), '', { type: 'password', autocomplete: 'current-password' });
		var nw = textField('vc-cp-new', S('New passphrase'), '', { type: 'password', autocomplete: 'new-password' });
		var rep = textField('vc-cp-repeat', S('Repeat new passphrase'), '', { type: 'password', autocomplete: 'new-password' });
		var body = el('div', {}, [
			el('p', { class: 'vc-auth__hint', text: S('Your items stay encrypted with the same vault key; only the passphrase changes.') }),
			cur.node, nw.node, rep.node
		]);
		VC.openDialog({
			title: S('Change passphrase'),
			body: body,
			submitLabel: S('Save'),
			cancelLabel: S('Cancel'),
			onSubmit: async function () {
				var current = cur.input.value;
				var next = nw.input.value;
				var repeat = rep.input.value;
				function dialogFail(input, msgid) {
					if (VC.markFieldError) VC.markFieldError(input, S(msgid));
					var e = new Error(S(msgid));
					e.code = 'invalid_payload';
					throw e;
				}
				if (next.length < 12) dialogFail(nw.input, 'Passphrase is too short. Use at least 12 characters.');
				if (next !== repeat) dialogFail(rep.input, 'Passphrases do not match.');
				CR.assertKdfFloor(kdfParamsOf(state.vaultBlob));
				var check = await CR.unlockVault(state.vaultBlob, current);
				if (!check) fail('wrong_passphrase_or_corrupt');
				if (check.vmk) CR.wipe(check.vmk);
				if (check.secretKey) CR.wipe(check.secretKey);
				var params = kdfParamsOf(state.vaultBlob);
				CR.assertKdfFloor(params);
				var salt = saltOf(state.vaultBlob);
				if (!salt) fail('generic_fallback');
				var kek = await CR.deriveKek(next, salt, params);
				var wrapped = await CR.wrapKey(state.vmk, kek, 'vc-vmk-pass-v1');
				CR.wipe(kek);
				var proof = state.proofNonceB64 || await proveUnlockChallenge();
				state.vaultBlob = await api('/vault', {
					method: 'PUT',
					json: { base_version: state.vaultVersion, proof_of_current: proof, wrapped_vmk_pass: wrapped }
				});
				state.vaultVersion = vaultVersionOf(state.vaultBlob);
				announce(S('Passphrase changed.'));
			}
		});
	}
	async function freezeVault() {
		var ok = await VC.confirmDialog(S('Freeze this vault?'),
			S('Freezing blocks agent tokens, claim links and key handovers until you verify your key again. Item reads still work.'),
			{ confirmLabel: S('Freeze'), danger: true });
		if (!ok) return;
		try {
			state.vaultBlob = await api('/vault/lockdown', { method: 'POST', json: {} });
			state.vaultVersion = vaultVersionOf(state.vaultBlob);
			announce(S('Vault frozen.'));
		} catch (e) { reportError(e); }
	}

	/* ---------- strength meter (VIS-08) ---------- */
	function passphraseScore(value) {
		if (!value) return 0;
		var score = 0;
		if (value.length >= 12) score++;
		var classes = 0;
		if (/[a-z]/.test(value)) classes++;
		if (/[A-Z]/.test(value)) classes++;
		if (/[0-9]/.test(value)) classes++;
		if (/[^A-Za-z0-9]/.test(value)) classes++;
		if (value.length >= 16 || classes >= 3) score++;
		if (value.length >= 20 && classes >= 4) score++;
		return Math.min(3, score);
	}
	function updateMeter() {
		var input = $('vc-init-passphrase');
		var meter = $('vc-meter');
		var label = $('vc-meter-label');
		if (!input || !meter) return;
		var score = passphraseScore(input.value);
		var word = score >= 3 ? S('Strong') : (score === 2 ? S('Fair') : S('Weak'));
		meter.setAttribute('aria-valuenow', String(score));
		meter.setAttribute('aria-valuetext', word);
		if (label) label.textContent = Sf('Strength: %s', [word]);
		var on = Math.max(1, score);
		Array.prototype.forEach.call(meter.querySelectorAll('[data-vc-seg]'), function (seg, i) {
			seg.classList.toggle('is-on', i < on);
		});
	}

	/* ---------- init ceremony (OC-1) ---------- */
	async function startInit(ev) {
		ev.preventDefault();
		clearFormError('vc-init-error');
		var pass = $('vc-init-passphrase').value;
		var confirm = $('vc-init-passphrase-confirm').value;
		if (pass.length < 12) {
			showFormError('vc-init-error', S('Passphrase is too short. Use at least 12 characters.'));
			$('vc-init-passphrase').focus();
			return;
		}
		if (pass !== confirm) {
			showFormError('vc-init-error', S('Passphrases do not match.'));
			$('vc-init-passphrase-confirm').focus();
			return;
		}
		var btn = $('vc-init-submit');
		if (btn) btn.disabled = true;
		setBusy(true);
		try {
			CR.assertKdfFloor(CR.KDF_SPEC);
			var pending = await CR.initVault(pass);
			state.pendingInit = pending;
			state.recoveryGroups = String(pending.recoveryDisplay).split('-');
			state.recoveryGroupIndex = await CR.randomIntBelow(8);
			var groupsEl = $('vc-recovery-groups');
			while (groupsEl.firstChild) groupsEl.removeChild(groupsEl.firstChild);
			state.recoveryGroups.forEach(function (g) {
				groupsEl.appendChild(el('span', { class: 'vc-recovery__group', text: g }));
			});
			$('vc-recovery-confirm-label').textContent = Sf('Group %s', [state.recoveryGroupIndex + 1]);
			$('vc-init-form').hidden = true;
			$('vc-init-recovery').hidden = false;
			clearFormError('vc-init-recovery-error');
			$('vc-recovery-copy').focus();
		} catch (e) {
			reportError(e, 'vc-init-error');
		} finally {
			if (btn) btn.disabled = false;
			setBusy(false);
		}
	}
	async function confirmInitRecovery(ev) {
		ev.preventDefault();
		clearFormError('vc-init-recovery-error');
		var pending = state.pendingInit;
		if (!pending) return;
		var entered = $('vc-recovery-confirm-input').value.replace(/[\s-]/g, '').toUpperCase();
		var expected = String(state.recoveryGroups[state.recoveryGroupIndex] || '').toUpperCase();
		if (entered !== expected) {
			showFormError('vc-init-recovery-error', S('That group does not match. Please check your saved recovery key.'));
			$('vc-recovery-confirm-input').focus();
			return;
		}
		var btn = $('vc-recovery-confirm-submit');
		if (btn) btn.disabled = true;
		setBusy(true);
		try {
			var secretKey = await CR.unwrapKey(pending.wrappedSk, pending.vmk, 'vc-sk-v1');
			var created = await api('/vault', {
				method: 'POST',
				json: {
					kdf: { algo: 'argon2id', m: CR.KDF_SPEC.m, t: CR.KDF_SPEC.t, p: CR.KDF_SPEC.p, outLen: 32 },
					salt: pending.saltB64,
					salt2: pending.salt2B64,
					pubkey: pending.pubkeyB64,
					wrapped_vmk_pass: pending.wrappedVmkPass,
					wrapped_vmk_recovery: pending.wrappedVmkRecovery,
					wrapped_sk: pending.wrappedSk
				}
			});
			state.vaultBlob = created;
			state.vaultVersion = vaultVersionOf(created);
			setKeys({ vmk: pending.vmk, secretKey: secretKey, pubkeyB64: pending.pubkeyB64 });
			if (pending.kekPass) CR.wipe(pending.kekPass);
			if (pending.kekRec) CR.wipe(pending.kekRec);
			state.pendingInit = null;
			var groupsEl = $('vc-recovery-groups');
			while (groupsEl.firstChild) groupsEl.removeChild(groupsEl.firstChild);
			$('vc-init-passphrase').value = '';
			$('vc-init-passphrase-confirm').value = '';
			$('vc-recovery-confirm-input').value = '';
			$('vc-init-recovery').hidden = true;
			$('vc-init-form').hidden = false;
			await loadItems();
			showState('vault');
			resetIdle();
			announce(S('Vault created.'));
			refreshPageActions();
		} catch (e) {
			reportError(e, 'vc-init-recovery-error');
		} finally {
			if (btn) btn.disabled = false;
			setBusy(false);
		}
	}

	/* ---------- unlock forms ---------- */
	function switchUnlockForm(toRecovery) {
		$('vc-unlock-form').hidden = toRecovery;
		$('vc-unlock-recovery-form').hidden = !toRecovery;
		var target = toRecovery ? $('vc-unlock-recovery-key') : $('vc-unlock-passphrase');
		if (target) target.focus();
	}
	async function submitUnlock(ev) {
		ev.preventDefault();
		clearFormError('vc-unlock-error');
		var input = $('vc-unlock-passphrase');
		var btn = $('vc-unlock-submit');
		if (btn) btn.disabled = true;
		try {
			var res = await unlockWithPassphrase(input.value);
			input.value = '';
			await completeUnlock(res);
		} catch (e) { reportError(e, 'vc-unlock-error'); }
		finally { if (btn) btn.disabled = false; }
	}
	async function submitUnlockRecovery(ev) {
		ev.preventDefault();
		clearFormError('vc-unlock-recovery-error');
		var input = $('vc-unlock-recovery-key');
		var btn = $('vc-unlock-recovery-submit');
		if (btn) btn.disabled = true;
		try {
			var res = await unlockWithRecovery(input.value);
			input.value = '';
			await completeUnlock(res);
		} catch (e) { reportError(e, 'vc-unlock-recovery-error'); }
		finally { if (btn) btn.disabled = false; }
	}

	/* ---------- filter wiring (VC-16) ---------- */
	function readFilterControls() {
		state.filter.q = ($('vc-filter-q').value || '').trim();
		state.filter.type = $('vc-filter-type').value || '';
		state.filter.folder = $('vc-filter-folder').value || '';
		state.filter.tag = $('vc-filter-tag').value || '';
		state.filter.favorite = !!$('vc-filter-favorite').checked;
	}
	function clearFilterControls() {
		$('vc-filter-q').value = '';
		$('vc-filter-type').value = '';
		$('vc-filter-folder').value = '';
		$('vc-filter-tag').value = '';
		$('vc-filter-favorite').checked = false;
		state.filter = { q: '', folder: '', tag: '', type: '', favorite: false };
		refreshFilterOptions();
	}

	/* ---------- static bindings ---------- */
	function bindStatic() {
		$('vc-unlock-form').addEventListener('submit', submitUnlock);
		$('vc-unlock-recovery-form').addEventListener('submit', submitUnlockRecovery);
		$('vc-switch-to-recovery').addEventListener('click', function () { switchUnlockForm(true); });
		$('vc-switch-to-passphrase').addEventListener('click', function () { switchUnlockForm(false); });
		$('vc-init-form').addEventListener('submit', startInit);
		$('vc-init-passphrase').addEventListener('input', updateMeter);
		$('vc-recovery-copy').addEventListener('click', function () {
			if (!state.pendingInit) return;
			copyText(state.pendingInit.recoveryDisplay, 'Recovery key copied.').catch(function (e) { reportError(e); });
		});
		$('vc-init-recovery-form').addEventListener('submit', confirmInitRecovery);
		var filterForm = $('vc-filter-form');
		filterForm.addEventListener('submit', function (ev) {
			ev.preventDefault();
			readFilterControls();
			renderList();
		});
		var clearBtn = $('vc-filter-clear');
		if (clearBtn) {
			clearBtn.addEventListener('click', function (ev) {
				ev.preventDefault();
				clearFilterControls();
				renderList();
			});
		}
		var searchDebounce = null;
		$('vc-filter-q').addEventListener('input', function () {
			if (searchDebounce) clearTimeout(searchDebounce);
			searchDebounce = setTimeout(function () {
				state.filter.q = ($('vc-filter-q').value || '').trim();
				renderList();
			}, 300);
		});
		['vc-filter-type', 'vc-filter-folder', 'vc-filter-tag', 'vc-filter-favorite'].forEach(function (id) {
			var node = $(id);
			if (node) node.addEventListener('change', function () {
				readFilterControls();
				renderList();
			});
		});
		$('vc-empty-add').addEventListener('click', function () { openNewItem(); });
		$('vc-change-passphrase-btn').addEventListener('click', function () { openChangePassphrase(); });
		$('vc-freeze-btn').addEventListener('click', function () { freezeVault(); });
		document.addEventListener('keydown', function (ev) {
			onActivity();
			if (ev.key === 'Escape' && state.selectedId
				&& !document.querySelector('dialog[open]')) {
				closeDetail(true);
			}
		});
		document.addEventListener('pointerdown', onActivity);
		document.addEventListener('visibilitychange', function () {
			if (document.hidden) {
				state.hiddenSince = Date.now();
			} else {
				if (state.hiddenSince && Date.now() - state.hiddenSince > HIDDEN_LOCK_MS && state.vmk) {
					lockVault('idle');
				} else if (state.vmk) {
					resetIdle();
				}
				state.hiddenSince = 0;
			}
		});
		window.addEventListener('beforeunload', wipeOnUnload);
		window.addEventListener('pagehide', wipeOnUnload);
		updateMeter();
	}

	if (document.readyState === 'loading') {
		document.addEventListener('DOMContentLoaded', boot);
	} else {
		boot();
	}
})();
