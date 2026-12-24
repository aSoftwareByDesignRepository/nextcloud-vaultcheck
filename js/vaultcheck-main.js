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
		return out.replace(/%(\d+)\$s|%s/g, function (_m, pos) {
			var v = (subs || [])[pos ? parseInt(pos, 10) - 1 : i++];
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
		filter: { q: '', folder: '', tag: '', type: '', favorite: false, sort: 'fav' },
		/* Vault scope (vaults-first slice 2026-12-15): 'all' | 'mine' |
		   collectionId. Presentation only — server authz unchanged. */
		vaultScope: 'all',
		editorApi: null, draft: null, editingId: null,
		pendingInit: null, recoveryGroupIndex: 0,
		totpTimer: null, lockTimer: null, clipboardTimer: null,
		lastActivity: Date.now(), idleWarned: false, hiddenSince: 0,
		lockdownRetried: false,
		collections: new Map(),
		rotating: new Set(),
		settings: null,
		/* AIM-04/AIM-12/AIM-16: import dialog handle, keyed dedupe index
		   (session key + digest map) and the last import for Undo. */
		otp: { importApi: null, dedupeKey: null, dedupeMap: null, lastImport: null }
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
		state.collections.forEach(function (c) { if (c.ck) CR.wipe(c.ck); });
		state.collections.clear();
		state.vmk = null;
		state.secretKey = null;
		state.pubkeyB64 = null;
		state.items.clear();
		state.selectedId = null;
		state.revealed.clear();
		stopTotp();
		wipeOtpSession();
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

	/* ---------- tab-session key wrap (navigation-safe unlock) ----------
	   Owner decision 2026-12-15: passphrase once per TAB session. The
	   VMK/SK are AES-GCM-wrapped under a non-extractable WebCrypto key
	   held in IndexedDB; wrapped blobs live in sessionStorage (per-tab,
	   dies with the tab). Reload/navigation in the same tab restores
	   silently via completeUnlock; every lockVault path (manual /
	   idle / hidden-tab) clears the record first. Mirrors the
	   extension's chrome.storage.session model. Any storage failure
	   degrades to the previous memory-only behaviour. */
	var SESSION_KEY = 'vc.session.v1';
	var SESSION_AAD = new TextEncoder().encode('vc-web-session-v1');
	function sessionStorageGet() {
		try { return window.sessionStorage; } catch (e) { return null; }
	}
	function sessionWrapClear() {
		var s = sessionStorageGet();
		if (s) { try { s.removeItem(SESSION_KEY); } catch (e) { /* ignored */ } }
	}
	function idbOpen() {
		return new Promise(function (resolve, reject) {
			if (!window.indexedDB) { reject(new Error('idb_unavailable')); return; }
			var rq = window.indexedDB.open('vaultcheck-web-session', 1);
			rq.onupgradeneeded = function () { rq.result.createObjectStore('kv'); };
			rq.onsuccess = function () { resolve(rq.result); };
			rq.onerror = function () { reject(rq.error); };
		});
	}
	async function sessionWrapKey() {
		var db = await idbOpen();
		var existing = await new Promise(function (resolve, reject) {
			var rq = db.transaction('kv', 'readonly').objectStore('kv').get('wrap');
			rq.onsuccess = function () { resolve(rq.result || null); };
			rq.onerror = function () { reject(rq.error); };
		});
		if (existing) return existing;
		var key = await window.crypto.subtle.generateKey(
			{ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
		await new Promise(function (resolve, reject) {
			var tx = db.transaction('kv', 'readwrite');
			tx.objectStore('kv').put(key, 'wrap');
			tx.oncomplete = function () { resolve(); };
			tx.onerror = function () { reject(tx.error); };
		});
		return key;
	}
	async function wrapBytesForSession(key, bytes) {
		var iv = window.crypto.getRandomValues(new Uint8Array(12));
		var ct = new Uint8Array(await window.crypto.subtle.encrypt(
			{ name: 'AES-GCM', iv: iv, additionalData: SESSION_AAD }, key, bytes));
		return { iv: await CR.toB64(iv), ct: await CR.toB64(ct) };
	}
	async function unwrapBytesForSession(key, env) {
		var iv = await CR.fromB64(env.iv);
		var ct = await CR.fromB64(env.ct);
		return new Uint8Array(await window.crypto.subtle.decrypt(
			{ name: 'AES-GCM', iv: iv, additionalData: SESSION_AAD }, key, ct));
	}
	async function sessionWrapPersist() {
		try {
			var s = sessionStorageGet();
			if (!s || !state.vmk || !window.crypto || !window.crypto.subtle) return;
			var key = await sessionWrapKey();
			var rec = {
				v: 1,
				ver: state.vaultVersion,
				pub: state.pubkeyB64,
				vmk: await wrapBytesForSession(key, state.vmk),
				sk: state.secretKey ? await wrapBytesForSession(key, state.secretKey) : null
			};
			s.setItem(SESSION_KEY, JSON.stringify(rec));
		} catch (e) { /* degrade: memory-only unlock */ }
	}
	async function sessionWrapRestore() {
		var s = sessionStorageGet();
		if (!s) return null;
		var raw = null;
		try { raw = s.getItem(SESSION_KEY); } catch (e) { return null; }
		if (!raw) return null;
		try {
			var rec = JSON.parse(raw);
			var blob = state.vaultBlob || {};
			var pub = blob.pubkeyB64 || blob.pubkey || null;
			if (!rec || rec.v !== 1 || rec.ver !== state.vaultVersion
				|| rec.pub !== pub || !rec.vmk) {
				sessionWrapClear();
				return null;
			}
			var key = await sessionWrapKey();
			var vmk = await unwrapBytesForSession(key, rec.vmk);
			var sk = rec.sk ? await unwrapBytesForSession(key, rec.sk) : null;
			return { vmk: vmk, secretKey: sk, pubkeyB64: pub };
		} catch (e) {
			sessionWrapClear();
			return null;
		}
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
		await sessionWrapPersist();
		showState('loading');
		setBusy(true);
		await loadItems();
		renderVaultNav();
		dispatchNavHash();
		showState('vault');
		setBusy(false);
		refreshPageActions();
		resetIdle();
		announce(S('Vault unlocked.'));
		maybeAutoBackup();
		dmsSchedulePoll();
	}

	/* ---------- VC-19 dead man's switch (trusted handover) ---------- */
	// Alive proofs are cryptographic only: unseal the op='alive'
	// challenge, post the nonce. Ambient traffic never touches the
	// timer — SEC-B11 polls only READ the server-known state.
	async function dmsCheckIn() {
		if (!state.secretKey || !state.pubkeyB64) fail('unlock_challenge_failed');
		var ch = await api('/vault/alive-challenge');
		var sealed = (ch && ch.sealed) || null;
		if (!sealed) fail('unlock_challenge_failed');
		var pubBytes = await CR.fromB64(state.pubkeyB64);
		var plain = await CR.unsealFromPubkey(sealed, pubBytes, state.secretKey);
		var payload = null;
		try { payload = JSON.parse(await CR.decodeUtf8(plain)); } catch (e) { payload = null; }
		if (!payload || !payload.nonce || payload.op !== 'alive') {
			fail('unlock_challenge_failed');
		}
		return api('/vault/alive', {
			method: 'POST',
			json: { op: 'alive', nonce_b64: payload.nonce }
		});
	}
	var DMS_POLL_MS = 60000;
	function dmsSchedulePoll() {
		if (state.dmsTimer) return;
		state.dmsTimer = setInterval(dmsPoll, DMS_POLL_MS);
		dmsPoll();
	}
	async function dmsPoll() {
		if (!state.vmk) return;
		try {
			var fresh = await api('/dms');
			var prev = state.dms;
			// Hostile-server suppression is detectable because the
			// server returns last_alive_at — a suppressed switch would
			// show a stale timer the client itself refreshed.
			if (fresh && fresh.state === 'pending_release'
				&& (!prev || prev.state !== 'pending_release')) {
				announce(S('Your vault check-in was missed — the handover veto window is now open.'));
			}
		} catch (e) { /* poll failures are silent; the dialog re-loads */ }
	}

	function dmsStateLabel(dms) {
		if (!dms || !dms.configured) return S('Not configured');
		switch (dms.state) {
			case 'armed': return S('Armed — watching for check-ins');
			case 'pending_release': return S('Check-in missed — veto window open');
			case 'released': return S('Released — trustees can claim');
			default: return dms.state;
		}
	}
	function dmsSoleManagedCollections() {
		// Candidates: collections the owner manages and holds the CK
		// for. Sole-manager is enforced server-side; the client shows
		// the candidate set only.
		var out = [];
		state.collections.forEach(function (coll) {
			if (coll.role === 'manager' && coll.ck) out.push(coll);
		});
		return out;
	}
	function openDmsDialog() {
		if (!state.vmk) { announce(errText('session_expired')); return; }
		var body = el('div', {});
		VC.openDialog({
			title: S('Trusted handover'),
			body: body,
			hideSubmit: true,
			cancelLabel: S('Done'),
			noDirtyGuard: true,
			wide: true
		});
		renderDms(body);
	}
	async function renderDms(body) {
		while (body.firstChild) body.removeChild(body.firstChild);
		body.appendChild(el('p', { class: 'vc-auth__hint', text: S('Loading…') }));
		var dms = null;
		try {
			dms = await api('/dms');
			state.dms = dms;
		} catch (e) {
			while (body.firstChild) body.removeChild(body.firstChild);
			body.appendChild(el('p', { class: 'vc-field-error', role: 'alert', text: e.message }));
			return;
		}
		while (body.firstChild) body.removeChild(body.firstChild);

		// Legal honesty — the switch cannot testify to death.
		body.appendChild(el('p', { class: 'vc-callout vc-callout--info', text: S('The handover checks for silence, not for death. It releases when you stop checking in — illness, a lost account or a forgotten passphrase trigger it too. Choose an interval you can keep.') }));

		// ── status ──────────────────────────────────────────────────
		var statusBits = [dmsStateLabel(dms)];
		if (dms.configured && dms.deadline_at) {
			statusBits.push(Sf('next deadline %s', [String(dms.deadline_at).slice(0, 10)]));
		}
		if (dms.state === 'pending_release' && dms.veto_ends_at) {
			statusBits.push(Sf('veto until %s', [String(dms.veto_ends_at).slice(0, 10)]));
		}
		body.appendChild(el('p', { class: 'vc-auth__hint', text: statusBits.join(' — ') }));

		var actions = el('div', { class: 'vc-dialog__actions' });
		if (dms.configured) {
			var checkinBtn = el('button', { type: 'button', class: 'vc-btn vc-btn--secondary', text: S('Check in now') });
			checkinBtn.addEventListener('click', async function () {
				checkinBtn.disabled = true;
				try { await dmsCheckIn(); announce(S('Checked in.')); renderDms(body); }
				catch (e) { announce(e.message); checkinBtn.disabled = false; }
			});
			actions.appendChild(checkinBtn);
		}
		if (dms.state === 'pending_release') {
			var vetoBtn = el('button', { type: 'button', class: 'vc-btn vc-btn--primary', text: S('Veto the handover — I am here') });
			vetoBtn.addEventListener('click', async function () {
				vetoBtn.disabled = true;
				try {
					await proveUnlockChallenge();
					await api('/dms/veto', { method: 'POST' });
					announce(S('Handover vetoed — the switch is armed again.'));
					renderDms(body);
				} catch (e) { announce(e.message); vetoBtn.disabled = false; }
			});
			actions.appendChild(vetoBtn);
		}
		/* Empty actions row (unconfigured, no veto) is a bordered, padded
		   strip with nothing in it — only mount when it holds a button. */
		if (actions.firstChild) body.appendChild(actions);

		// ── config form ─────────────────────────────────────────────
		var cfg = el('div', {});
		if (!dms.configured) {
			var enableBtn = el('button', { type: 'button', class: 'vc-btn vc-btn--primary', text: S('Enable trusted handover') });
			enableBtn.addEventListener('click', async function () {
				enableBtn.disabled = true;
				try {
					await proveUnlockChallenge();
					await api('/dms', { method: 'PUT', json: {} });
					announce(S('Handover armed. Name your trustees below.'));
					renderDms(body);
				} catch (e) { announce(e.message); enableBtn.disabled = false; }
			});
			cfg.appendChild(el('p', { class: 'vc-auth__hint', text: S('No handover configured. When enabled, missing your check-in starts a veto window; silence past it releases sealed packages to your trustees.') }));
			cfg.appendChild(enableBtn);
		} else {
			cfg.appendChild(el('h3', { class: 'vc-dialog__subtitle', text: S('Schedule') }));
			var checkinInput = el('input', { class: 'vc-input', id: 'vc-dms-checkin', type: 'number', min: '7', max: '365', value: String(dms.checkin_days || 30) });
			var warnInput = el('input', { class: 'vc-input', id: 'vc-dms-warn', type: 'text', value: (dms.warn_days || []).join(','), placeholder: '14,7,1' });
			var vetoInput = el('input', { class: 'vc-input', id: 'vc-dms-veto', type: 'number', min: '0', max: '365', value: String(dms.veto_window_days || 3) });
			cfg.appendChild(el('div', { class: 'vc-field' }, [
				el('label', { class: 'vc-label', 'for': 'vc-dms-checkin', text: S('Days between check-ins (7–365)') }), checkinInput
			]));
			cfg.appendChild(el('div', { class: 'vc-field' }, [
				el('label', { class: 'vc-label', 'for': 'vc-dms-warn', text: S('Warn me these many days before (comma list)') }), warnInput
			]));
			cfg.appendChild(el('div', { class: 'vc-field' }, [
				el('label', { class: 'vc-label', 'for': 'vc-dms-veto', text: S('Veto window in days after a missed check-in') }), vetoInput
			]));
			var saveBtn = el('button', { type: 'button', class: 'vc-btn vc-btn--secondary', text: S('Save schedule') });
			saveBtn.addEventListener('click', async function () {
				saveBtn.disabled = true;
				try {
					await proveUnlockChallenge();
					await api('/dms', { method: 'PUT', json: {
						checkin_days: parseInt(checkinInput.value, 10),
						warn_days: warnInput.value,
						veto_window_days: parseInt(vetoInput.value, 10)
					} });
					announce(S('Schedule saved.'));
					renderDms(body);
				} catch (e) { announce(e.message); saveBtn.disabled = false; }
			});
			cfg.appendChild(saveBtn);
		}
		body.appendChild(cfg);

		// ── trustees ────────────────────────────────────────────────
		if (dms.configured) {
			body.appendChild(el('h3', { class: 'vc-dialog__subtitle', text: S('Trustees') }));
			var tList = el('ul', { class: 'vc-list' });
			var active = (dms.trustees || []).filter(function (t) { return t.state !== 'revoked'; });
			if (!active.length) {
				body.appendChild(el('p', { class: 'vc-auth__hint', text: S('No trustees yet. A trustee receives a sealed copy of your vault keys only if the switch releases.') }));
			}
			active.forEach(function (t) {
				var bits = [t.peer_name + ' — ' + t.state];
				if (t.rekey_required) bits.push(S('re-seal needed (a key rotated)'));
				var li = el('li', { class: 'vc-list__item' });
				var row = el('div', { class: 'vc-list__row' }, [el('span', { text: bits.join(' — ') })]);
				var resealBtn = el('button', { type: 'button', class: 'vc-btn vc-btn--secondary vc-btn--small', text: S('Re-seal') });
				resealBtn.addEventListener('click', function () { dmsSealCeremony(body, t.trustee_uid, t.peer_name); });
				var removeBtn = el('button', { type: 'button', class: 'vc-btn vc-btn--secondary vc-btn--small', text: S('Remove') });
				removeBtn.addEventListener('click', async function () {
					removeBtn.disabled = true;
					try {
						await proveUnlockChallenge();
						await api('/dms/trustees/' + encodeURIComponent(t.handover_id), { method: 'DELETE' });
						announce(S('Trustee removed.'));
						renderDms(body);
					} catch (e) { announce(e.message); removeBtn.disabled = false; }
				});
				row.appendChild(resealBtn);
				row.appendChild(removeBtn);
				li.appendChild(row);
				tList.appendChild(li);
			});
			body.appendChild(tList);
			var addBtn = el('button', { type: 'button', class: 'vc-btn vc-btn--secondary', text: S('Add trustee') });
			addBtn.addEventListener('click', function () { dmsSealCeremony(body, null, null); });
			body.appendChild(addBtn);
		}

		// ── incoming (trustee view) ──────────────────────────────────
		var incoming = (dms.incoming || []).filter(function (h) { return h.state !== 'revoked'; });
		if (incoming.length) {
			body.appendChild(el('h3', { class: 'vc-dialog__subtitle', text: S('Handovers addressed to you') }));
			var iList = el('ul', { class: 'vc-list' });
			incoming.forEach(function (h) {
				var li = el('li', { class: 'vc-list__item' });
				var row = el('div', { class: 'vc-list__row' }, [el('span', { text: h.peer_name + ' — ' + h.state })]);
				if (h.state === 'released' || h.state === 'claimed') {
					var claimBtn = el('button', { type: 'button', class: 'vc-btn vc-btn--primary vc-btn--small', text: h.state === 'claimed' ? S('Re-download package') : S('Claim handover') });
					claimBtn.addEventListener('click', function () { dmsClaimFlow(body, h); });
					row.appendChild(claimBtn);
				}
				li.appendChild(row);
				iList.appendChild(li);
			});
			body.appendChild(iList);
		}
	}

	/* Seal ceremony: pick trustee → enter recovery key → choose scoped
	 * collections → client seals {vmk, recovery_key, cks} to the
	 * trustee's pubkey. The server stores ciphertext only. */
	function dmsSealCeremony(parentBody, presetUid, presetName) {
		var trusteePicker = presetUid
			? null
			: pickerField('vc-dms-trustee', directorySearch('users'));
		var recoveryInput = el('input', {
			class: 'vc-input', id: 'vc-dms-recovery', type: 'password',
			autocomplete: 'off', autocapitalize: 'characters', spellcheck: 'false'
		});
		var scopeBox = el('div', { class: 'vc-form' });
		var candidates = dmsSoleManagedCollections();
		var chosen = {};
		candidates.forEach(function (coll) {
			var cb = el('input', { type: 'checkbox', id: 'vc-dms-scope-' + coll.id });
			cb.addEventListener('change', function () { chosen[coll.id] = cb.checked; });
			/* Checkbox row recipe (inline-flex, centered, 44px) — vc-field
			   stacked the box above its label text. */
			scopeBox.appendChild(el('label', { class: 'vc-checkbox', 'for': 'vc-dms-scope-' + coll.id }, [
				cb, document.createTextNode(' ' + (coll.name || '#' + coll.id))
			]));
		});
		var err = el('p', { class: 'vc-field-error', role: 'alert', hidden: 'hidden' });
		var parts = [];
		if (presetUid) {
			parts.push(el('p', { class: 'vc-auth__hint', text: Sf('Re-seal the package for %s — new keys are sealed to their current public key.', [presetName || presetUid]) }));
		} else {
			parts.push(trusteePicker.node);
		}
		parts.push(el('div', { class: 'vc-field' }, [
			el('label', { class: 'vc-label', 'for': 'vc-dms-recovery', text: S('Your recovery key (sealed into the package)') }), recoveryInput
		]));
		if (candidates.length) {
			parts.push(el('p', { class: 'vc-label', text: S('Also hand over shared vaults you manage alone:') }));
			parts.push(scopeBox);
		}
		parts.push(err);
		var inner = el('div', {}, parts);
		VC.openDialog({
			title: S('Seal trustee package'),
			body: inner,
			submitLabel: S('Seal and store'),
			cancelLabel: S('Cancel'),
			noDirtyGuard: true,
			onOpen: function () { if (trusteePicker) trusteePicker.init(); },
			onSubmit: async function () {
				err.hidden = true;
				var trustee = presetUid || (trusteePicker && trusteePicker._ids[0]) || '';
				if (!trustee) {
					err.textContent = S('Pick a trustee first.');
					err.hidden = false;
					return false;
				}
				var rk = await CR.normalizeRecoveryKey(recoveryInput.value);
				if (!rk) {
					err.textContent = errText('invalid_recovery_key');
					err.hidden = false;
					return false;
				}
				try {
					var pubkey = await fetchPubkey(trustee);
					var cks = {};
					candidates.forEach(function (coll) { if (chosen[coll.id]) cks[String(coll.id)] = coll.ck; });
					var sealed = await CR.buildHandoverPackage(
						{ vmk: state.vmk, recoveryKey: rk, cks: cks }, pubkey);
					await proveUnlockChallenge();
					await api('/dms/trustees', { method: 'POST', json: {
						trustee_uid: trustee,
						sealed_package: sealed,
						collections: Object.keys(cks).map(Number)
					} });
					announce(S('Trustee package sealed and stored.'));
					renderDms(parentBody);
				} catch (e) {
					err.textContent = e.message;
					err.hidden = false;
					return false;
				}
			}
		});
	}

	/* Trustee claim: unseal the package, then import the owner's item
	 * ciphertexts into the trustee's own vault (re-encrypted to the
	 * trustee VMK — personal-zone only, scoped collections skipped
	 * when their CK is absent). */
	function dmsClaimFlow(parentBody, handover) {
		var inner = el('div', {});
		inner.appendChild(el('p', { class: 'vc-auth__hint', text: Sf('%s released a handover to you. Claiming imports the released items into your own vault, re-encrypted to your key.', [handover.peer_name || handover.owner_uid]) }));
		VC.openDialog({
			title: S('Claim handover'),
			body: inner,
			submitLabel: S('Claim and import'),
			cancelLabel: S('Cancel'),
			noDirtyGuard: true,
			onSubmit: async function () {
				var res = await api('/dms/handovers/' + encodeURIComponent(handover.handover_id) + '/claim', { method: 'POST' });
				var myPub = await myPubkeyBytes();
				var pkg = await CR.openHandoverPackage(res.sealed_package, myPub, state.secretKey);
				if (!pkg) fail('decrypt_failed');
				var fetched = await api('/dms/handovers/' + encodeURIComponent(handover.handover_id) + '/items');
				var imported = 0, skipped = 0;
				for (var item of (fetched.items || [])) {
					var zoneKey = item.collection_id ? pkg.cks[String(item.collection_id)] : pkg.vmk;
					if (!zoneKey) { skipped++; continue; } // stale CK — owner must re-seal
					try {
						var plain = await CR.decryptItem(item.ciphertext, item.wrapped_cek, zoneKey, item.item_id, item.version);
						var newId = await newItemId();
						var enc = await CR.encryptItem(plain, state.vmk, newId, 1);
						await api('/items', { method: 'POST', json: {
							item_id: newId, ciphertext: enc.ciphertext, wrapped_cek: enc.wrappedCek
						} });
						imported++;
					} catch (e) { skipped++; }
				}
				announce(Sf('Import finished: %s imported, %s skipped.', [String(imported), String(skipped)]));
				await loadItems();
				renderDms(parentBody);
			}
		});
	}

	/* ---------- VC-18 vault health (client-computed report) ---------- */
	// All findings are computed locally over decrypted plaintext. HIBP is
	// opt-in (hibp_consent setting, default off) and k-anonymous: only the
	// first 5 chars of the SHA-1 hex leave the client — the password itself
	// and the full hash never reach the network.
	function pwEntropyBits(pw) {
		var pool = 0;
		if (/[a-z]/.test(pw)) pool += 26;
		if (/[A-Z]/.test(pw)) pool += 26;
		if (/[0-9]/.test(pw)) pool += 10;
		if (/[^a-zA-Z0-9]/.test(pw)) pool += 33;
		return pool === 0 ? 0 : pw.length * Math.log2(pool);
	}
	async function sha1Hex(text) {
		var buf = await crypto.subtle.digest('SHA-1', new TextEncoder().encode(text));
		return Array.from(new Uint8Array(buf)).map(function (b) {
			return b.toString(16).padStart(2, '0');
		}).join('').toUpperCase();
	}
	function computeHealthFindings() {
		var findings = []; // {sev, itemId, title, issue}
		var stats = { logins: 0, shared: 0, totp: 0, reusedClusters: 0 };
		var byPw = {}; // password → [recs]
		state.items.forEach(function (rec) {
			var p = plainOf(rec);
			if (!p) return;
			if (rec.collectionId) stats.shared++;
			var type = p.type || 'login';
			var title = String(p.title || rec.itemId);
			if (type === 'login') {
				stats.logins++;
				var pw = String(p.password || '');
				if (pw !== '') {
					(byPw[pw] = byPw[pw] || []).push(rec);
					if (pwEntropyBits(pw) < 50) {
						findings.push({ sev: 'weak', itemId: rec.itemId, title: title,
							issue: S('Weak password — too short or too simple') });
					}
				}
				if (p.totp && p.totp.secret) stats.totp++;
				var age = rec.updatedAt ? Date.parse(rec.updatedAt) : 0;
				if (age > 0 && age < Date.now() - 365 * 864e5) {
					findings.push({ sev: 'old', itemId: rec.itemId, title: title,
						issue: S('Password unchanged for over a year') });
				}
			} else if (type === 'card' && /^(\d{1,2})\s*\/\s*(\d{2,4})$/.test(String(p.expiry || ''))) {
				var m = String(p.expiry).match(/^(\d{1,2})\s*\/\s*(\d{2,4})$/);
				var yy = parseInt(m[2], 10); if (yy < 100) yy += 2000;
				if (new Date(yy, m[1], 1) < new Date()) {
					findings.push({ sev: 'expired', itemId: rec.itemId, title: title,
						issue: S('Card expiry date has passed') });
				}
			}
		});
		Object.keys(byPw).forEach(function (pw) {
			var recs = byPw[pw];
			if (recs.length >= 2) {
				stats.reusedClusters++;
				recs.forEach(function (rec) {
					findings.push({ sev: 'reuse', itemId: rec.itemId, title: String(plainOf(rec).title || rec.itemId),
						issue: Sf('Password reused across %s items', [String(recs.length)]) });
				});
			}
		});
		return { findings: findings, stats: stats, byPw: byPw,
			uniquePasswords: Object.keys(byPw) };
	}
	function openHealthDialog() {
		if (!state.vmk) { announce(errText('session_expired')); return; }
		var body = el('div', {});
		var dialogApi = VC.openDialog({
			title: S('Vault health'),
			body: body,
			hideSubmit: true,
			cancelLabel: S('Done'),
			noDirtyGuard: true,
			wide: true
		});
		renderHealth(body, dialogApi);
	}
	async function renderHealth(body, dialogApi) {
		while (body.firstChild) body.removeChild(body.firstChild);
		var loadEl = el('p', { class: 'vc-loading', 'aria-busy': 'true', role: 'status', text: S('Analyzing your vault…') });
		body.appendChild(loadEl);
		var report;
		try {
			report = computeHealthFindings();
		} catch (e) {
			while (body.firstChild) body.removeChild(body.firstChild);
			var errRow = el('p', { class: 'vc-field-error', role: 'alert', text: e.message });
			var retry = el('button', { type: 'button', class: 'vc-btn vc-btn--secondary', text: S('Try again') });
			retry.addEventListener('click', function () { renderHealth(body, dialogApi); });
			body.appendChild(errRow); body.appendChild(retry);
			return;
		}
		while (body.firstChild) body.removeChild(body.firstChild);
		var stats = report.stats;
		body.appendChild(el('p', { class: 'vc-auth__hint', text: Sf('%1$s logins, %2$s in shared vaults, %3$s with two-factor codes — %4$s findings',
			[String(stats.logins), String(stats.shared), String(stats.totp), String(report.findings.length)]) }));
		/* AIM-12/AC-54: duplicate OTP secrets are counted from the keyed
		   in-memory index (HMAC digests only) and rebuilt on every open, so
		   deleting one item drops the count on the next view. */
		var dupesEl = el('p', { class: 'vc-auth__hint', role: 'status', text: S('Checking for duplicate one-time secrets…') });
		body.appendChild(dupesEl);
		buildOtpDedupeIndex().then(function (idx) {
			if (!document.contains(dupesEl)) return;
			if (!idx.available) { dupesEl.textContent = S('Duplicate check is not available in this browser.'); return; }
			var groups = 0;
			idx.map.forEach(function (arr) { if (arr.length > 1) groups++; });
			dupesEl.textContent = N('Duplicate one-time secret: %n', groups);
		}).catch(function () {
			if (document.contains(dupesEl)) dupesEl.textContent = '';
		});
		if (!report.findings.length) {
			body.appendChild(el('p', { class: 'vc-callout vc-callout--success', text: S('No issues found — your vault looks healthy.') }));
		}
		var list = el('ul', { class: 'vc-health-list' });
		report.findings.forEach(function (f) {
			var jump = el('button', { type: 'button', class: 'vc-btn vc-btn--secondary vc-health-jump', text: S('Open item') });
			jump.addEventListener('click', function () {
				if (dialogApi && dialogApi.close) dialogApi.close();
				var rec = state.items.get(f.itemId);
				if (rec) {
					selectItem(f.itemId);
					openEditor((plainOf(rec) || {}).type || 'login', rec);
				}
			});
			list.appendChild(el('li', { class: 'vc-health-row vc-health-row--' + f.sev }, [
				el('span', { class: 'vc-health-title', text: f.title }),
				el('span', { class: 'vc-health-issue', text: f.issue }),
				jump
			]));
		});
		if (report.findings.length) body.appendChild(list);

		// ── HIBP k-anonymity (opt-in, consent persisted in settings) ──
		var hibpBox = el('div', { class: 'vc-health-hibp' });
		var hibpCheck = el('input', { type: 'checkbox', id: 'vc-health-hibp' });
		// Consent state: settings are fetched lazily on first open — until
		// the GET lands the box stays unchecked (fail-closed opt-in).
		hibpCheck.checked = !!(state.settings && state.settings.hibp_consent);
		api('/settings').then(function (data) {
			if (data && data.settings) {
				state.settings = data.settings;
				hibpCheck.checked = !!data.settings.hibp_consent;
			}
		}).catch(function () { /* keep fail-closed default */ });
		hibpCheck.addEventListener('change', async function () {
			try {
				var res = await api('/settings', { method: 'PUT', json: { hibp_consent: hibpCheck.checked } });
				if (res && res.settings) state.settings = res.settings;
			} catch (e) {
				hibpCheck.checked = !hibpCheck.checked;
				announce(normalizeError(e).message || errText('generic_fallback'));
			}
		});
		hibpBox.appendChild(el('div', { class: 'vc-field vc-switch-field' }, [
			el('label', { 'for': 'vc-health-hibp' }, [
				hibpCheck,
				document.createTextNode(' ' + S('Check passwords against HaveIBeenPwned breach data'))
			])
		]));
		hibpBox.appendChild(el('p', { class: 'vc-auth__hint', text: S('Only the first 5 characters of each password\u2019s hash are sent; the password itself never leaves this device.') }));
		var hibpBtn = el('button', { type: 'button', class: 'vc-btn vc-btn--secondary', text: S('Run breach check') });
		var hibpOut = el('div', { class: 'vc-health-hibp-out' });
		hibpBtn.addEventListener('click', async function () {
			if (!hibpCheck.checked) {
				announce(S('Turn on breach checking first — it is off by default to protect your privacy.'));
				return;
			}
			while (hibpOut.firstChild) hibpOut.removeChild(hibpOut.firstChild);
			hibpOut.appendChild(el('p', { class: 'vc-loading', 'aria-busy': 'true', role: 'status', text: S('Checking breach data…') }));
			var flagged = [];
			try {
				for (var pw of report.uniquePasswords) {
					var hex = await sha1Hex(pw);
					var prefix = hex.slice(0, 5), suffix = hex.slice(5);
					// k-anonymity: the request carries the prefix ONLY.
					var res = await fetch('https://api.pwnedpasswords.com/range/' + prefix);
					if (!res.ok) continue;
					var textRes = await res.text();
					var lines = textRes.split('\n');
					for (var li = 0; li < lines.length; li++) {
						var parts = lines[li].split(':');
						if ((parts[0] || '').trim().toUpperCase() === suffix && parseInt(parts[1], 10) > 0) {
							// never render the password itself — name the items that share it
							var names = report.byPw[pw].map(function (r) {
								return String((plainOf(r) || {}).title || r.itemId);
							});
							flagged.push({ count: parseInt(parts[1], 10), names: names });
							break;
						}
					}
				}
			} catch (e) { /* network failure — show partial below */ }
			while (hibpOut.firstChild) hibpOut.removeChild(hibpOut.firstChild);
			if (!flagged.length) {
				hibpOut.appendChild(el('p', { class: 'vc-callout vc-callout--success', text: S('No breached passwords found.') }));
			} else {
				var pl = el('ul', { class: 'vc-health-list' });
				flagged.forEach(function (fl) {
					pl.appendChild(el('li', { class: 'vc-health-row vc-health-row--hibp' }, [
						el('span', { class: 'vc-health-title', text: fl.names.join(', ') }),
						el('span', { class: 'vc-health-issue', text: Sf('Breach reports containing this password: %s. Change it everywhere it is used.', [fmtNum(fl.count)]) })
					]));
				});
				hibpOut.appendChild(pl);
			}
			announce(S('Breach check complete.'));
		});
		hibpBox.appendChild(hibpBtn);
		hibpBox.appendChild(hibpOut);
		body.appendChild(hibpBox);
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
			// Tab-session restore (owner decision 2026-12-15): a reload or
			// Nextcloud navigation in this tab must not force the
			// passphrase again. Any restore failure degrades to the
			// locked screen with the wrap cleared — never a half-state.
			var restored = null;
			try {
				restored = await sessionWrapRestore();
				if (restored) await completeUnlock(restored);
			} catch (e) {
				sessionWrapClear();
				wipeKeys();
				restored = null;
			}
			if (!restored) showState('locked');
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
	/* New-item picker meta: one-line hint + IconCatalog sprite name per type
	   (templates/main.php renders <template data-vc-icon> from the catalog —
	   JS clones, never forks, SVG paths). The button's accessible name stays
	   the bare type label (aria-label) with the hint as its description, so
	   exact-name journeys ('Login', 'SSH key', …) keep working while screen
	   readers still announce what each card stores. */
	function typeMeta(type) {
		var map = {
			login: { icon: 'login', hint: 'Username and password for a website or app' },
			note: { icon: 'note', hint: 'Free text, notes and one-time codes' },
			card: { icon: 'card', hint: 'Card number, expiry and security code' },
			identity: { icon: 'identity', hint: 'Name, email, phone and address' },
			sshkey: { icon: 'sshkey', hint: 'Public and private key pair' },
			env: { icon: 'env', hint: 'Key=value lines for your apps and CI' }
		};
		return map[type] || map.login;
	}
	function iconClone(name) {
		var tpl = document.querySelector('template[data-vc-icon="' + name + '"]');
		if (tpl && tpl.content && tpl.content.firstElementChild) {
			return tpl.content.firstElementChild.cloneNode(true);
		}
		return null;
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
	function wipeClipboardBestEffort() {
		try {
			if (!navigator.clipboard || !navigator.clipboard.writeText) return;
			var r = navigator.clipboard.writeText('');
			if (r && typeof r.catch === 'function') r.catch(function () { /* ignored */ });
		} catch (e) { /* ignored */ }
	}
	async function copyText(text, copiedMsgid) {
		var ok = false;
		try {
			if (navigator.clipboard && navigator.clipboard.writeText) {
				// A real Clipboard.writeText returns a Promise; insecure-context
				// stubs return undefined — fall through to execCommand then.
				var w = navigator.clipboard.writeText(text);
				if (w && typeof w.then === 'function') { await w; ok = true; }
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
			wipeClipboardBestEffort();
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
	function zoneKeyOf(rec) {
		if (!rec.collectionId) return state.vmk;
		var coll = state.collections.get(rec.collectionId);
		return coll ? coll.ck : null;
	}
	function roleRank(role) {
		return role === 'manager' ? 3 : role === 'editor' ? 2 : role === 'viewer' ? 1 : 0;
	}
	function roleLabelTop(role) {
		return role === 'manager' ? S('Manager') : role === 'editor' ? S('Editor') : S('Viewer');
	}
	async function decryptRow(row) {
		var rec = {
			itemId: row.item_id || row.itemId,
			collectionId: (row.collection_id !== undefined && row.collection_id !== null)
				? Number(row.collection_id) : null,
			version: Number(row.version) || 1,
			ciphertext: row.ciphertext,
			wrappedCek: row.wrapped_cek || row.wrappedCek,
			source: row.source || 'vault',
			untrusted: row.untrusted === true || row.untrusted === 1,
			createdAt: row.created_at || row.createdAt || null,
			updatedAt: row.updated_at || row.updatedAt || null,
			plain: null
		};
		var zoneKey = zoneKeyOf(rec);
		if (zoneKey) {
			try {
				var text = await CR.decryptItem(rec.ciphertext, rec.wrappedCek, zoneKey, rec.itemId, rec.version);
				if (text !== null) rec.plain = JSON.parse(text);
			} catch (e) { rec.plain = null; }
		}
		return rec;
	}
	function renderSeatBanner(seat) {
		var region = document.getElementById('vc-seat-banner');
		if (!region) return;
		var gated = !!(seat && seat.requires_seat && !seat.has_seat);
		region.hidden = !gated;
		if (!gated) return;
		var titleEl = document.getElementById('vc-seat-banner-title');
		var bodyEl = document.getElementById('vc-seat-banner-body');
		if (seat.grace_until) {
			var when;
			try {
				when = new Intl.DateTimeFormat(locale, { dateStyle: 'medium' }).format(new Date(seat.grace_until * 1000));
			} catch (e) { when = String(seat.grace_until); }
			titleEl.textContent = S('Shared items need a licence seat');
			bodyEl.textContent = Sf('Shared items stay visible until %s — afterwards they are hidden.', [when]);
		} else {
			titleEl.textContent = S('Shared items hidden');
			bodyEl.textContent = Sf('Withheld shared entries: %s. A licence seat restores them.', [fmtNum(seat.withheld || 0)]);
		}
	}

	async function loadItems() {
		await loadCollections();
		var data = await api('/items');
		renderSeatBanner(data && data.seat);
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
	/* Vault scope (vaults-first slice): which vault's items the list
	   shows. 'all' = everything grouped, 'mine' = personal only,
	   number = that shared vault only. */
	function scopeMatches(rec) {
		if (state.vaultScope === 'mine') return !rec.collectionId;
		if (typeof state.vaultScope === 'number') return rec.collectionId === state.vaultScope;
		return true;
	}
	function vaultScopeTitle() {
		if (state.vaultScope === 'mine') return S('My Vault');
		if (typeof state.vaultScope === 'number') {
			var c = state.collections.get(state.vaultScope);
			return (c && c.name) || S('Shared vault');
		}
		return S('All items');
	}
	function focusUnlockPassphrase() {
		announce(S('Vault locked. Unlock to continue.'));
		var pw = $('vc-unlock-passphrase');
		if (pw) pw.focus();
	}
	function syncVaultHead() {
		var title = $('vc-list-title');
		if (title) title.textContent = vaultScopeTitle();
		var badge = $('vc-vault-role-badge');
		var badgeLabel = $('vc-vault-role-label');
		var peopleBtn = $('vc-vault-people');
		var coll = typeof state.vaultScope === 'number' ? state.collections.get(state.vaultScope) : null;
		if (badge && badgeLabel) {
			if (coll) { badgeLabel.textContent = roleLabelTop(coll.role); badge.hidden = false; }
			else badge.hidden = true;
		}
		if (peopleBtn) {
			var canManage = !!coll && coll.status === 'active' && roleRank(coll.role) >= 3;
			peopleBtn.hidden = !canManage;
			if (canManage && !peopleBtn.dataset.vcBound) {
				peopleBtn.dataset.vcBound = '1';
				peopleBtn.addEventListener('click', function () {
					if (typeof state.vaultScope === 'number') openManageDialog(state.vaultScope);
				});
			}
		}
	}
	function setVaultScope(scope) {
		if (typeof scope === 'number') {
			var c = state.collections.get(scope);
			if (!c || c.status !== 'active') scope = 'all';
		}
		if (scope !== 'all' && scope !== 'mine' && typeof scope !== 'number') scope = 'all';
		state.vaultScope = scope;
		try {
			var h = scope === 'all' ? '#vault-all' : scope === 'mine' ? '#vault-mine' : '#vault-' + scope;
			if (location.hash !== h) history.replaceState(null, '', h);
		} catch (e) { /* hash is a hint, never fatal */ }
		if (state.selectedId) {
			var rec = state.items.get(state.selectedId);
			if (!rec || !scopeMatches(rec)) renderDetailPlaceholder();
		}
		syncVaultNavActive();
		syncVaultHead();
		renderList();
	}
	/* Sidebar "Shared vaults" places: injected by app JS into the
	   synced check-shell body (template stays untouched). */
	var VAULT_USERS_ICON = '<path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M22 21v-2a4 4 0 0 0-3-3.87"/><path d="M16 3.13a4 4 0 0 1 0 7.75"/>';
	var PLUS_ICON = '<path d="M5 12h14"/><path d="M12 5v14"/>';
	/* Same icon+label anatomy IconCatalog-rendered nav links use — the
	   .vc-nav__link grid places the icon in the 1.5rem column so every
	   label lines up. */
	function navIcon(paths) {
		var svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
		svg.setAttribute('viewBox', '0 0 24 24');
		svg.setAttribute('fill', 'none');
		svg.setAttribute('stroke', 'currentColor');
		svg.setAttribute('stroke-width', '2');
		svg.setAttribute('aria-hidden', 'true');
		svg.setAttribute('focusable', 'false');
		svg.setAttribute('class', 'vc-icon');
		svg.innerHTML = paths;
		return el('span', { class: 'vc-nav__icon', 'aria-hidden': 'true' }, [svg]);
	}
	function renderVaultNav() {
		var navBody = document.querySelector('.vc-nav__body');
		if (!navBody) return;
		var sec = $('vc-vault-nav-section');
		if (!sec) {
			sec = el('section', { class: 'vc-nav__group', id: 'vc-vault-nav-section', 'aria-labelledby': 'vc-vault-nav-title' });
			sec.appendChild(el('h3', { class: 'vc-nav__group-label', id: 'vc-vault-nav-title', text: S('Shared vaults') }));
			sec.appendChild(el('ul', { class: 'vc-nav__list', id: 'vc-vault-nav-list' }));
			var newBtn = el('button', { type: 'button', class: 'vc-nav__link vc-vault-nav__new' }, [
				navIcon(PLUS_ICON),
				el('span', { class: 'vc-nav__label' }, [
					el('span', { class: 'vc-nav__name', text: S('New shared vault') })
				])
			]);
			newBtn.addEventListener('click', function () {
				if (!state.vmk) { focusUnlockPassphrase(); return; }
				openCollectionsDialog();
			});
			/* Own list: the ul's inline padding is what makes every label
			   column line up — a bare section child sits 8px left of it. */
			sec.appendChild(el('ul', { class: 'vc-nav__list' }, [
				el('li', { class: 'vc-nav__item' }, [newBtn])
			]));
		}
		var firstGroup = navBody.querySelector('.vc-nav__group');
		if (firstGroup && sec.previousElementSibling !== firstGroup) {
			navBody.insertBefore(sec, firstGroup.nextSibling);
		}
		var list = $('vc-vault-nav-list');
		if (!list) return;
		while (list.firstChild) list.removeChild(list.firstChild);
		state.collections.forEach(function (coll) {
			if (coll.status !== 'active') return;
			var iconWrap = navIcon(VAULT_USERS_ICON);
			var label = el('span', { class: 'vc-nav__label' }, [
				el('span', { class: 'vc-nav__name', text: coll.name || S('Shared vault') }),
				el('span', { class: 'vc-nav__hint', text: roleLabelTop(coll.role) })
			]);
			var a = el('a', { class: 'vc-nav__link', href: '#vault-' + coll.id, 'data-vault-scope': String(coll.id) }, [iconWrap, label]);
			a.addEventListener('click', function (ev) {
				ev.preventDefault();
				if (!state.vmk) { focusUnlockPassphrase(); return; }
				setVaultScope(coll.id);
			});
			list.appendChild(el('li', { class: 'vc-nav__item' }, [a]));
		});
		syncVaultNavActive();
	}
	function syncCollectionProjections(opts) {
		opts = opts || {};
		renderVaultNav();
		if (typeof state.vaultScope === 'number' && !state.collections.has(state.vaultScope)) {
			setVaultScope('all');
		} else {
			syncVaultNavActive();
			syncVaultHead();
			if (opts.renderList) renderList();
		}
		document.dispatchEvent(new CustomEvent('vc:collections-changed'));
	}
	function focusAfterCollectionDelete() {
		var collectionsDialog = document.querySelector('dialog[data-vc-collections-dialog]');
		if (collectionsDialog && collectionsDialog.open) {
			var dialogTarget = collectionsDialog.querySelector('.vc-dialog__actions button:not([disabled])')
				|| collectionsDialog.querySelector('.vc-dialog__close');
			if (dialogTarget) {
				dialogTarget.focus();
				return;
			}
		}
		var allItems = document.querySelector('#app-navigation a[href$="#vault-all"]');
		if (allItems) allItems.focus();
	}
	function syncVaultNavActive() {
		document.querySelectorAll('#app-navigation a.vc-nav__link').forEach(function (a) {
			var href = a.getAttribute('href') || '';
			var active;
			if (href.indexOf('#vault-all') >= 0) active = state.vaultScope === 'all';
			else if (href.indexOf('#vault-mine') >= 0) active = state.vaultScope === 'mine';
			else if (a.dataset && a.dataset.vaultScope) active = String(state.vaultScope) === a.dataset.vaultScope;
			else return;
			a.classList.toggle('is-active', active);
			var li = a.closest ? a.closest('li') : null;
			if (li) li.classList.toggle('is-active', active);
			if (active) a.setAttribute('aria-current', 'page');
			else a.removeAttribute('aria-current');
		});
	}
	/* One hash dispatcher for sidebar clicks, initial load and
	   hashchange (deep links). Scope hashes switch vaults; tool
	   hashes open their dialogs. #access needs no unlock. */
	function navHashAction(hash) {
		if (hash === '#vault-all') return function () { setVaultScope('all'); };
		if (hash === '#vault-mine') return function () { setVaultScope('mine'); };
		var m = /^#vault-(\d+)$/.exec(hash || '');
		if (m) {
			var id = Number(m[1]);
			return function () { setVaultScope(id); };
		}
		var map = {
			'#collections': openCollectionsDialog,
			'#links': openLinksDialog,
			'#export': openExportDialog,
			'#passphrase': openChangePassphrase,
			'#freeze': freezeVault,
			'#handover': openDmsDialog,
			'#health': openHealthDialog,
			'#access': openAccessDialog
		};
		return map[hash] || null;
	}
	function dispatchNavHash() {
		var hash = location.hash || '';
		if (!hash || hash === '#') return;
		var action = navHashAction(hash);
		if (!action) return;
		if (hash !== '#access' && !state.vmk) { focusUnlockPassphrase(); return; }
		action();
	}
	function matchesFilter(rec) {
		var f = state.filter;
		if (!scopeMatches(rec)) return false;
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
			var collName = rec.collectionId
				? (((state.collections.get(rec.collectionId) || {}).name) || '') : '';
			var hay = [p.title || '', p.username || '', p.folder || '',
				(p.tags || []).join(' '), typeLabel(p.type || 'login'), collName]
				.join(' ').toLowerCase();
			if (hay.indexOf(f.q.toLowerCase()) < 0) return false;
		}
		return true;
	}
	function sortedRecords() {
		var arr = Array.from(state.items.values());
		var mode = state.filter.sort || 'fav';
		function titleOf(rec) {
			var p = plainOf(rec) || {};
			return String(p.title || rec.itemId || '');
		}
		function stampOf(rec) {
			return Date.parse(rec.updatedAt || rec.createdAt || '') || 0;
		}
		arr.sort(function (a, b) {
			var pa = plainOf(a) || {};
			var pb = plainOf(b) || {};
			var c = 0;
			if (mode === 'titleDesc') c = titleOf(b).localeCompare(titleOf(a), locale);
			else if (mode === 'newest') c = stampOf(b) - stampOf(a);
			else if (mode === 'oldest') c = stampOf(a) - stampOf(b);
			else if (mode === 'titleAsc') c = titleOf(a).localeCompare(titleOf(b), locale);
			else {
				if (!!pa.favorite !== !!pb.favorite) return pa.favorite ? -1 : 1;
				c = titleOf(a).localeCompare(titleOf(b), locale);
			}
			return c || titleOf(a).localeCompare(titleOf(b), locale);
		});
		return arr;
	}
	/* Split text into nodes with case-insensitive search hits wrapped in
	   <mark> — the match is visible in the row, not just implied. */
	function highlightMatch(text, q) {
		var s = String(text == null ? '' : text);
		if (!q) return [document.createTextNode(s)];
		var out = [];
		var hay = s.toLowerCase();
		var needle = String(q).toLowerCase();
		var pos = 0;
		for (;;) {
			var hit = hay.indexOf(needle, pos);
			if (hit < 0) break;
			if (hit > pos) out.push(document.createTextNode(s.slice(pos, hit)));
			out.push(el('mark', { class: 'vc-match', text: s.slice(hit, hit + needle.length) }));
			pos = hit + needle.length;
		}
		if (pos < s.length) out.push(document.createTextNode(s.slice(pos)));
		return out.length ? out : [document.createTextNode(s)];
	}
	function rowIcon(type) {
		var key = ['login', 'note', 'card', 'identity', 'sshkey', 'env'].indexOf(type) >= 0 ? type : 'login';
		var wrap = el('span', { class: 'vc-item-row__icon', 'aria-hidden': 'true' });
		var tpl = document.querySelector('template[data-vc-icon="' + key + '"]');
		if (tpl && tpl.content) wrap.appendChild(tpl.content.cloneNode(true));
		return wrap;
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
		var folderField = $('vc-filter-folder-field');
		if (folderField) folderField.hidden = folderEntries.length <= 1;
		var tagField = $('vc-filter-tag-field');
		if (tagField) tagField.hidden = tagEntries.length <= 1;
	}
	function renderList() {
		var list = $('vc-item-list');
		var empty = $('vc-empty');
		var countEl = $('vc-list-count');
		if (!list) return;
		while (list.firstChild) list.removeChild(list.firstChild);
		var all = sortedRecords();
		var scopedAll = all.filter(scopeMatches);
		var visible = all.filter(matchesFilter);
		if (countEl) countEl.textContent = currentFilterHasValues()
			? Sf('%1$s of %2$s items', [fmtNum(visible.length), fmtNum(scopedAll.length)])
			: N('%n item', visible.length);
		function appendRow(rec) {
			var p = plainOf(rec);
			var title = p ? String(p.title || '') : errText('decrypt_failed');
			var collOfRec = rec.collectionId ? state.collections.get(rec.collectionId) : null;
			var sub = p
				? [typeLabel(p.type || 'login'), p.username || '', p.folder || '',
					(p.tags || []).map(function (tg) { return '#' + tg; }).join(' '),
					(state.vaultScope === 'all' && collOfRec)
						? (collOfRec.name || S('Shared vault')) : ''].filter(Boolean).join(' · ')
				: errText('decrypt_failed');
			var q = state.filter.q || '';
			var label = el('span', { class: 'vc-item-row__main' }, [
				el('span', { class: 'vc-item-row__title' }, highlightMatch(title, q)),
				el('span', { class: 'vc-item-row__sub' }, highlightMatch(sub, q))
			]);
			var children = [rowIcon(p ? (p.type || 'login') : ''), label];
			if (rec.untrusted) {
				children.push(el('span', { class: 'vc-badge vc-badge--neutral' }, [
					el('span', { class: 'vc-badge__label', text: S('Via link') })
				]));
			}
			if (p && p.favorite) {
				children.push(el('span', { class: 'vc-item-row__fav', role: 'img', 'aria-label': S('Favorite'), text: '★' }));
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
		}
		var hasCollections = state.collections.size > 0;
		function sectionHeading(text, badgeText) {
			var kids = [el('span', { class: 'vc-item-row__title', text: text })];
			if (badgeText) {
				kids.push(el('span', { class: 'vc-badge vc-badge--neutral' }, [
					el('span', { class: 'vc-badge__label', text: badgeText })
				]));
			}
			return el('li', { class: 'vc-list-section' }, [
				el('h3', { class: 'vc-item-row__title vc-list-section__title' }, kids)
			]);
		}
		var grouped = state.vaultScope === 'all' && hasCollections;
		if (grouped) {
			var personal = visible.filter(function (r) { return !r.collectionId; });
			if (personal.length) list.appendChild(sectionHeading(S('My Vault')));
			personal.forEach(appendRow);
			state.collections.forEach(function (coll) {
				if (coll.status !== 'active') return;
				var recs = visible.filter(function (r) { return r.collectionId === coll.id; });
				if (!recs.length) return;
				list.appendChild(sectionHeading(coll.name || S('Shared vault'), roleLabelTop(coll.role)));
				recs.forEach(appendRow);
			});
		} else {
			visible.forEach(appendRow);
		}
		if (empty) {
			var isEmptyVault = state.items.size === 0;
			var scopedEmpty = scopedAll.length === 0;
			empty.hidden = visible.length > 0;
			if (!empty.hidden) {
				// One primary exit, always the way out: nothing (yet) in
				// this vault -> add an item; items exist but filters hid
				// them -> clear the filters (mode rides on the button).
				var emptyBtn = $('vc-empty-add');
				if (isEmptyVault) {
					$('vc-empty-title').textContent = S('Your vault is empty.');
					$('vc-empty-text').textContent = S('Add your first item to get started.');
					if (emptyBtn) { emptyBtn.textContent = S('Add item'); emptyBtn.dataset.vcMode = 'add'; }
				} else if (scopedEmpty) {
					$('vc-empty-title').textContent = S('No items in this vault yet.');
					$('vc-empty-text').textContent = S('Add the first item to this vault.');
					if (emptyBtn) { emptyBtn.textContent = S('Add item'); emptyBtn.dataset.vcMode = 'add'; }
				} else {
					$('vc-empty-title').textContent = S('No items found');
					$('vc-empty-text').textContent = S('No items match your filters. Clear the filters or add a new item.');
					if (emptyBtn) { emptyBtn.textContent = S('Clear filters'); emptyBtn.dataset.vcMode = 'clear'; }
				}
			}
		}
		var pillsWrap = $('vc-type-pills');
		if (pillsWrap) pillsWrap.hidden = state.items.size === 0;
		// Recipe A (§3.6b): panel is always visible when there is anything
		// to filter (owner 2026-12-15: hidden behind a toggle read as
		// "no filters"). Compact fields + collapsed folder/tag when empty
		// keep the always-open cost near zero.
		syncFilterPanel();
		renderFilterSummary();
		syncVaultHead();
		refreshPageActions();
	}
	function currentFilterHasValues() {
		var f = state.filter;
		return !!(f.q || f.folder || f.tag || f.type || f.favorite);
	}

	/* ---------- detail dialog ---------- */
	var detailDialog = null;
	function stopTotp() {
		if (state.totpTimer) { clearInterval(state.totpTimer); state.totpTimer = null; }
	}
	function fieldNode(labelText, valueNode) {
		return el('div', { class: 'vc-detail-field' }, [
			el('span', { class: 'vc-detail-field__label', text: labelText }),
			valueNode
		]);
	}
	/* Detail-field actions are icon buttons pinned at the trailing edge —
	   the competitor recipe (Bitwarden/1Password): one aligned column of
	   44x44 glyph controls instead of ragged text buttons whose widths
	   differ per action and locale. aria-label keeps the spoken name
	   contract ("Copy Username"); title gives the sighted tooltip. Falls
	   back to the text label when the sprite template is missing so the
	   control never ships empty. */
	function iconAction(iconName, labelText) {
		var btn = el('button', {
			type: 'button', class: 'vc-icon-btn',
			'aria-label': labelText, title: labelText
		});
		var svg = iconClone(iconName);
		if (svg) {
			btn.appendChild(el('span', { class: 'vc-icon-btn__icon', 'aria-hidden': 'true' }, [svg]));
		} else {
			btn.textContent = labelText;
		}
		return btn;
	}
	function copyButton(value, labelText, copiedMsgid) {
		var btn = iconAction('copy', Sf('Copy %s', [labelText]));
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
		var revealBtn = iconAction('review', Sf('Reveal %s', [labelText]));
		function setRevealed(on) {
			revealed = on;
			val.textContent = on ? String(value || '') : masked;
			var lbl = on ? Sf('Hide %s', [labelText]) : Sf('Reveal %s', [labelText]);
			revealBtn.setAttribute('aria-label', lbl);
			revealBtn.setAttribute('title', lbl);
			revealBtn.setAttribute('aria-pressed', on ? 'true' : 'false');
		}
		revealBtn.setAttribute('aria-pressed', 'false');
		revealBtn.addEventListener('click', function () {
			if (!revealed && opts.reauth) {
				reauthThen('Reveal private key', function () { setRevealed(true); });
			} else {
				setRevealed(!revealed);
			}
		});
		actions.appendChild(revealBtn);
		var row = el('div', { class: 'vc-secret__row' }, [val, actions]);
		return fieldNode(labelText, row);
	}
	function reauthThen(titleMsgid, onOk) {
		var input = el('input', {
			class: 'vc-input', id: 'vc-reauth-pass', name: 'passphrase',
			type: 'password', autocomplete: 'current-password', required: 'required'
		});
		var toggle = el('button', {
			type: 'button', class: 'vc-pass-toggle', id: 'vc-reauth-toggle',
			'aria-label': S('Show passphrase'), 'aria-pressed': 'false'
		});
		var eye = typeof iconClone === 'function' ? iconClone('review') : null;
		if (eye) toggle.appendChild(el('span', { class: 'vc-pass-toggle__icon', 'aria-hidden': 'true' }, [eye]));
		var body = el('div', { class: 'vc-form' }, [
			el('div', { class: 'vc-field' }, [
				el('label', { class: 'vc-label', 'for': 'vc-reauth-pass', text: S('Current passphrase') }),
				el('div', { class: 'vc-pass-wrap' }, [input, toggle]),
				el('p', { class: 'vc-auth__caps', id: 'vc-reauth-caps', hidden: 'hidden', text: S('Caps Lock is on.') })
			])
		]);
		VC.openDialog({
			title: S(titleMsgid || 'Reveal private key'),
			body: body,
			submitLabel: S('Reveal'),
			cancelLabel: S('Cancel'),
			noDirtyGuard: true,
			onOpen: function () {
				bindPassToggle('vc-reauth-toggle', 'vc-reauth-pass');
				bindCapsLock('vc-reauth-pass', 'vc-reauth-caps');
			},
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
	/* Metadata line for OTP fields (AIM-07): parameters only, never the
	   secret. Steam is named because its 5-character code is not a number. */
	function otpMetaLabel(t) {
		t = t || {};
		if (t.encoding === 'steam') return S('Steam · 5 characters');
		var algo = String(t.algo || 'sha1').toUpperCase();
		var algoLabel = algo === 'SHA1' ? 'SHA-1' : (algo === 'SHA512' ? 'SHA-512' : 'SHA-256');
		return Sf('%1$s · %2$s digits · %3$s s', [algoLabel, String(t.digits || 6), String(t.period || 30)]);
	}
	/* AIM-15 clock skew: a per-device preference, not vault data. Stored
	   locally (never synced), applied to every TOTP computation, bounded
	   to ±300 s. A wrong offset makes every code wrong, so the control
	   carries a warning and a reset. */
	var TOTP_SKEW_KEY = 'vaultcheck.totp_offset_seconds';
	function totpOffsetSeconds() {
		try {
			var v = Number(window.localStorage.getItem(TOTP_SKEW_KEY));
			return Number.isSafeInteger(v) && v >= -300 && v <= 300 ? v : 0;
		} catch (e) { return 0; }
	}
	function setTotpOffsetSeconds(v) {
		try {
			if (v) window.localStorage.setItem(TOTP_SKEW_KEY, String(v));
			else window.localStorage.removeItem(TOTP_SKEW_KEY);
		} catch (e) { /* storage unavailable: the offset stays for this page only */ }
	}
	function skewControls(onChange) {
		var input = el('input', {
			class: 'vc-input', id: 'vc-totp-skew', type: 'number',
			/* No min/max attributes on purpose: native constraint validation
			   would inject a message above the buttons on blur and shift the
			   button under the pointer. The range is enforced below with a
			   visible, localized error instead. */
			inputmode: 'numeric'
		});
		input.value = String(totpOffsetSeconds());
		var errEl = el('p', { class: 'vc-field__error', role: 'alert', hidden: 'hidden' });
		var warnEl = el('p', {
			class: 'vc-auth__hint',
			text: S('Only change this if your codes are consistently rejected. A wrong offset makes every code wrong.')
		});
		function apply(v, msg) {
			setTotpOffsetSeconds(v);
			input.value = String(v);
			errEl.textContent = '';
			errEl.hidden = true;
			announce(msg);
			if (onChange) onChange();
		}
		var applyBtn = el('button', {
			type: 'button', class: 'vc-btn vc-btn--secondary vc-btn--small', text: S('Apply')
		});
		applyBtn.addEventListener('click', function () {
			var raw = input.value.trim();
			var v = Number(raw);
			if (raw === '' || !Number.isSafeInteger(v) || v < -300 || v > 300) {
				errEl.textContent = S('Enter a whole number of seconds between -300 and 300.');
				errEl.hidden = false;
				input.focus();
				return;
			}
			apply(v, Sf('Clock skew set to %s seconds.', [String(v)]));
		});
		var resetBtn = el('button', {
			type: 'button', class: 'vc-btn vc-btn--secondary vc-btn--small', text: S('Reset')
		});
		resetBtn.addEventListener('click', function () {
			apply(0, S('Clock skew reset to 0.'));
		});
		return el('details', { class: 'vc-details vc-totp__skew' }, [
			el('summary', { text: S('Clock skew') }),
			el('div', { class: 'vc-form' }, [
				el('div', { class: 'vc-field' }, [
					el('label', { class: 'vc-label', 'for': 'vc-totp-skew', text: S('Seconds offset (-300 to 300)') }),
					input, warnEl,
					/* The error goes BELOW the buttons: inserted above them it
					   shifts the button under the pointer mid-click. */
					el('div', { class: 'vc-gen-row' }, [applyBtn, resetBtn]),
					errEl
				])
			])
		]);
	}
	/* Interop default for a manually entered bare secret: a bare Base32
	   secret carries no parameters, and the otpauth-spec default — what
	   every consumer authenticator (Google Authenticator included) and
	   nearly every issuer provisions — is SHA-1/6/30. SEC-B04's sha256 is
	   the provisioning default (CR.totpDefault) and only ever arrives via
	   parsed payload metadata; it can never be the guess for a secret an
	   external service issued under its own algorithm choice. */
	var TOTP_MANUAL_DEFAULT = { algo: 'sha1', digits: 6, period: 30 };
	function totpField(plain) {
		var t = plain.totp || {};
		var codeEl = el('div', { class: 'vc-totp__code', text: '------', 'aria-hidden': 'true' });
		var nextEl = el('div', { class: 'vc-totp__next', hidden: 'hidden', 'aria-hidden': 'true' });
		var countdownEl = el('div', { class: 'vc-totp__countdown', text: '' });
		/* One live region per code CHANGE: the countdown and the faded next
		   code are visual only, so screen readers hear each code once. */
		var liveEl = el('div', { class: 'vc-sr-only', role: 'status', 'aria-live': 'polite', 'aria-atomic': 'true' });
		var wrap = el('div', { class: 'vc-totp' }, [
			codeEl, nextEl, countdownEl, liveEl,
			el('div', { class: 'vc-totp__meta', text: otpMetaLabel(t) })
		]);
		var secretBytes = decodeBase32(t.secret || '');
		var opts = {
			/* Stored metadata may come from any client (CLI writes canonical
			   uppercase); the crypto core only accepts lowercase names. */
			algo: String(t.algo || TOTP_MANUAL_DEFAULT.algo).toLowerCase(),
			digits: t.digits || 6,
			period: t.period || 30
		};
		if (t.encoding === 'steam') { opts.encoding = 'steam'; opts.digits = 5; }
		var lastCode = null;
		var ticking = false;
		function paramsAt(tSec) {
			var o = { algo: opts.algo, digits: opts.digits, period: opts.period, t: tSec };
			if (opts.encoding) o.encoding = opts.encoding;
			return o;
		}
		async function tick() {
			if (ticking || !secretBytes) return;
			ticking = true;
			try {
				var now = Math.floor(Date.now() / 1000) + totpOffsetSeconds();
				var res = await CR.totp(secretBytes, paramsAt(now));
				if (!document.contains(codeEl)) { stopTotp(); return; }
				codeEl.textContent = res.code;
				countdownEl.textContent = N('New code in %n second.', res.expiresIn);
				if (res.expiresIn < 5) {
					var next = await CR.totp(secretBytes, paramsAt(now + res.expiresIn));
					if (!document.contains(codeEl)) { stopTotp(); return; }
					nextEl.textContent = Sf('Next code: %s', [next.code]);
					nextEl.hidden = false;
				} else {
					nextEl.hidden = true;
					nextEl.textContent = '';
				}
				if (lastCode !== res.code) {
					lastCode = res.code;
					liveEl.textContent = Sf('Current one-time code: %s', [res.code]);
				}
			} catch (e) {
				/* keep the last good code */
			} finally {
				ticking = false;
			}
		}
		tick();
		stopTotp();
		state.totpTimer = window.setInterval(tick, 1000);
		/* Competitor parity: the live code is copyable straight off the row
		   (reads codeEl at click time — the code rotates every period, so
		   a build-time bound value would go stale). */
		var copyTotp = iconAction('copy', Sf('Copy %s', [S('One-time code')]));
		copyTotp.addEventListener('click', function () {
			copyText(codeEl.textContent || '').catch(function (e) { reportError(e); });
		});
		var row = el('div', { class: 'vc-secret__row' }, [
			wrap,
			el('span', { class: 'vc-secret__actions' }, [copyTotp])
		]);
		var node = fieldNode(S('One-time code'), row);
		node.appendChild(skewControls(tick));
		return node;
	}
	/* AIM-11: HOTP is a read-only code for one stored counter. There is
	   deliberately NO interval, countdown or auto-refresh: rendering,
	   previewing or syncing must never move the counter (NN-08/AC-51).
	   The explicit "Generate next code" action is the only increment; it
	   writes with the item version as CAS base, and a 409 reads the server
	   row and max-merges so no device loses a code. */
	function hotpField(rec, plain) {
		var h = plain.hotp || {};
		var counter = Number.isSafeInteger(h.counter) && h.counter >= 0 ? h.counter : 0;
		var algo = String(h.algo || 'sha1').toLowerCase();
		var digits = h.digits || 6;
		var secretBytes = decodeBase32(h.secret || '');
		var codeEl = el('div', { class: 'vc-totp__code vc-hotp__code', text: '------', 'aria-hidden': 'true' });
		var metaEl = el('div', { class: 'vc-totp__meta vc-hotp__meta', text: '' });
		var liveEl = el('div', { class: 'vc-sr-only', role: 'status', 'aria-live': 'polite', 'aria-atomic': 'true' });
		var hintEl = el('p', {
			class: 'vc-auth__hint',
			text: S('Each HOTP code works once. Copy it first: generating the next code retires it.')
		});
		var noticeEl = el('div', { class: 'vc-callout vc-callout--warning', role: 'alert', hidden: 'hidden' });
		var genBtn = el('button', {
			type: 'button', class: 'vc-btn vc-btn--secondary vc-btn--small', text: S('Generate next code')
		});
		var copyBtn = iconAction('copy', Sf('Copy %s', [S('One-time code')]));
		function renderMeta() {
			metaEl.textContent = Sf('HOTP · counter %s', [String(counter)]);
		}
		var lastCode = null;
		async function renderCode() {
			if (!secretBytes) return;
			try {
				var res = await CR.hotp(secretBytes, { algo: algo, digits: digits, counter: counter });
				if (!document.contains(codeEl)) return;
				codeEl.textContent = res.code;
				renderMeta();
				if (lastCode !== res.code) {
					lastCode = res.code;
					liveEl.textContent = Sf('Current one-time code: %s', [res.code]);
				}
			} catch (e) { /* unsupported parameters: keep the dashes */ }
		}
		copyBtn.addEventListener('click', function () {
			copyText(codeEl.textContent || '').catch(function (e) { reportError(e); });
		});
		function adopt(remoteRec) {
			rec.version = remoteRec.version;
			rec.ciphertext = remoteRec.ciphertext;
			rec.wrappedCek = remoteRec.wrappedCek;
			rec.plain = remoteRec.plain;
			if (remoteRec.plain && remoteRec.plain.hotp) plain.hotp = remoteRec.plain.hotp;
			counter = Number.isSafeInteger(plain.hotp && plain.hotp.counter) && plain.hotp.counter >= 0 ? plain.hotp.counter : 0;
		}
		async function writeCounter(nextCounter, baseRec, notice) {
			var zoneKey = zoneKeyOf(rec);
			if (!zoneKey) fail('session_expired');
			var plainNext = JSON.parse(JSON.stringify(rec.plain || plain));
			plainNext.hotp = Object.assign({}, plainNext.hotp || plain.hotp, { counter: nextCounter });
			var newVersion = baseRec.version + 1;
			var enc = await CR.encryptItem(JSON.stringify(plainNext), zoneKey, rec.itemId, newVersion);
			var saved = await api('/items/' + encodeURIComponent(rec.itemId), {
				method: 'PUT',
				json: { base_version: baseRec.version, ciphertext: enc.ciphertext, wrapped_cek: enc.wrappedCek }
			});
			rec.version = Number((saved && saved.version) || newVersion);
			rec.ciphertext = enc.ciphertext;
			rec.wrappedCek = enc.wrappedCek;
			rec.plain = plainNext;
			plain.hotp = plainNext.hotp;
			counter = nextCounter;
			renderMeta();
			if (notice) {
				noticeEl.textContent = notice;
				noticeEl.hidden = false;
			}
			await renderCode();
		}
		genBtn.addEventListener('click', async function () {
			if (genBtn.disabled || !secretBytes) return;
			genBtn.disabled = true;
			noticeEl.hidden = true;
			try {
				var previous = counter;
				var res = await CR.hotp(secretBytes, { algo: algo, digits: digits, counter: previous });
				var localNext = previous + 1;
				if (!Number.isSafeInteger(localNext)) fail('validation_failed');
				try {
					await writeCounter(localNext, rec, null);
					var done = Sf('Code for counter %1$s: %2$s. The counter is now %3$s.',
						[String(previous), res.code, String(counter)]);
					hintEl.textContent = done;
					liveEl.textContent = done;
				} catch (e) {
					if (!e || e.code !== 'version_conflict') throw e;
					/* Another device wrote first: read the current row, decrypt
					   it, and let the maximum counter win. The notice carries
					   both values; the editor lets the user re-sync with the
					   service by hand. */
					var data = await api('/items');
					var row = ((data && data.items) || []).filter(function (r) {
						return (r.item_id || r.itemId) === rec.itemId;
					})[0];
					if (!row) fail('not_found');
					var remoteRec = await decryptRow(row);
					if (!remoteRec.plain) fail('decrypt_failed');
					adopt(remoteRec);
					var remoteCounter = counter;
					var merge = CR.mergeHotpCounter(localNext, remoteCounter);
					var notice = Sf('Counter conflict: this device had %1$s, the server had %2$s. Using %3$s.',
						[String(localNext), String(remoteCounter), String(merge.counter)]);
					try {
						await writeCounter(merge.counter, rec, notice);
					} catch (e2) {
						/* A second writer won again: keep the max we know and the
						   notice; the next attempt re-reads. */
						counter = merge.counter;
						renderMeta();
						noticeEl.textContent = notice;
						noticeEl.hidden = false;
					}
				}
			} catch (e) {
				reportError(e);
			} finally {
				genBtn.disabled = false;
			}
		});
		renderCode();
		var row = el('div', { class: 'vc-secret__row' }, [
			el('div', { class: 'vc-totp vc-hotp' }, [codeEl, metaEl, liveEl, hintEl, noticeEl]),
			el('span', { class: 'vc-secret__actions' }, [copyBtn])
		]);
		var node = fieldNode(S('One-time code'), row);
		node.appendChild(el('div', { class: 'vc-gen-row' }, [genBtn]));
		return node;
	}
	/* No selection = no detail dialog at all: closes the open dialog
	   if any and drops the selection. Kept the historic name — every
	   close/delete/lock path funnels through here. */
	function renderDetailPlaceholder() {
		stopTotp();
		state.selectedId = null;
		if (detailDialog) {
			var api = detailDialog;
			detailDialog = null;
			api.close();
		}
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
		var prev = detailDialog;
		detailDialog = null;
		if (prev) {
			prev.dialog._restoreFocus = null;
			prev.close();
		}
		state.selectedId = itemId;
		state.lastRowEl = rowEl || null;
		state.revealed.clear();
		stopTotp();
		var p = plainOf(rec);
		var body = el('div', { class: 'vc-detail', id: 'vc-detail-body' });
		renderDetail(rec, body);
		detailDialog = VC.openDialog({
			title: p && p.title ? String(p.title) : S('Item details'),
			body: body,
			hideSubmit: true,
			cancelLabel: S('Back to list'),
			wide: true,
			noDirtyGuard: true
		});
		var dlg = detailDialog.dialog;
		dlg.id = 'vc-detail';
		dlg.addEventListener('close', function () {
			if (detailDialog && detailDialog.dialog === dlg) detailDialog = null;
			if (state.selectedId === itemId) {
				state.selectedId = null;
				stopTotp();
				renderList();
			}
		});
		renderList();
		state.lastRowEl = rowForItem(itemId) || rowEl || null;
		// renderList() rebuilt the rows — the element openDialog captured
		// as _restoreFocus is detached; repoint at the live row so closing
		// the dialog returns focus to it (WCAG 2.4.3, VIS-03).
		if (state.lastRowEl) detailDialog.dialog._restoreFocus = state.lastRowEl;
	}
	function renderDetail(rec, body) {
		var p = plainOf(rec);
		if (!p) {
			body.appendChild(el('p', { class: 'vc-auth__error', role: 'alert', text: errText('decrypt_failed') }));
			return;
		}
		var coll = rec.collectionId ? state.collections.get(rec.collectionId) : null;
		var canEdit = !coll || (coll.ck && roleRank(coll.role) >= 2);
		var canManage = !!coll && coll.status === 'active' && roleRank(coll.role) >= 3;
		var actionBtns = [];
		if (canEdit) {
			var editBtn = el('button', { type: 'button', class: 'vc-btn vc-btn--primary', text: S('Edit') });
			editBtn.addEventListener('click', function () { openEditor(p.type || 'login', rec); });
			actionBtns.push(editBtn);
		}
		/* Secondary and destructive actions collapse into one ⋮ overflow —
		   competitor anatomy (Bitwarden/1Password) and §3.20a: the common
		   case owns a visible button, the rest lives one tap behind a
		   labeled menu instead of a ragged wrap of same-weight buttons.
		   Delete goes last, marked danger — a destructive control does not
		   sit at the same visual weight as Edit. */
		var menuItems = [];
		menuItems.push({ id: 'history', label: S('History'), onPick: function () { openHistoryDialog(rec); } });
		if (!rec.collectionId) {
			menuItems.push({ id: 'share', label: S('Share'), onPick: function () { openShareDialog(rec); } });
		}
		// VC-12: one-time link issuance — personal items owner-only,
		// collection items manager-only (server enforces the same gate).
		if (!rec.collectionId || canManage) {
			menuItems.push({ id: 'claim-link', label: S('Share via link'), onPick: function () { openClaimLinkDialog(rec); } });
			menuItems.push({ id: 'agent', label: S('Agent access'), onPick: function () { openAgentGrantDialog(rec); } });
		}
		if (rec.untrusted) {
			menuItems.push({ id: 'trust', label: S('Trust this item'), onPick: function () { trustItem(rec); } });
		}
		/* AIM-14/AIM-17: OTP-only side actions. Backup-code notes need write
		   access; the URI reveal is read-only but always re-auth gated. */
		var hasOtp = !!(p.totp && p.totp.secret) || !!(p.hotp && p.hotp.secret);
		if (hasOtp && canEdit) {
			menuItems.push({ id: 'backup-codes', label: S('Add backup codes'), onPick: function () { openBackupCodesDialog(rec, p); } });
		}
		if (hasOtp) {
			menuItems.push({ id: 'otpauth', label: S('Show otpauth URI'), onPick: function () { revealOtpAuthUri(rec, p); } });
		}
		if (rec.collectionId && canManage) {
			menuItems.push({ id: 'manage', label: S('Manage members'), onPick: function () { openManageDialog(rec.collectionId); } });
		}
		if (coll && coll.rotationPending && coll.ck && roleRank(coll.role) >= 3) {
			menuItems.push({ id: 'rotate', label: S('Rotate shared vault key'), onPick: function () {
				rotateCollection(coll.id).then(function () { selectItem(rec.itemId, state.lastRowEl); })
					.catch(function (e) { reportError(e); });
			} });
		}
		if (canEdit) {
			menuItems.push({ id: 'delete', label: S('Delete'), danger: true, onPick: function () { deleteItem(rec); } });
		}
		if (menuItems.length && window.CheckViewComponents && window.CheckViewComponents.kebabMenu) {
			actionBtns.push(window.CheckViewComponents.kebabMenu({
				className: 'vc-kebab', label: S('Actions'), items: menuItems
			}).el);
		} else {
			/* Pack JS absent (asset load failure): never strand the actions —
			   degrade to plain buttons so every flow stays reachable. */
			menuItems.forEach(function (it) {
				var b = el('button', {
					type: 'button',
					class: it.danger ? 'vc-btn vc-btn--danger' : 'vc-btn vc-btn--secondary',
					text: it.label
				});
				b.addEventListener('click', it.onPick);
				actionBtns.push(b);
			});
		}
		var head = el('div', { class: 'vc-detail__head' }, [
			el('span', { class: 'vc-badge vc-badge--neutral' }, [
				el('span', { class: 'vc-badge__label', text: typeLabel(p.type || 'login') })
			]),
			el('span', { class: 'vc-detail__actions' }, actionBtns)
		]);
		body.appendChild(head);
		var metaBits = [];
		if (rec.createdAt) metaBits.push(S('Created') + ': ' + fmtDateTime(rec.createdAt));
		if (rec.updatedAt) metaBits.push(S('Updated') + ': ' + fmtDateTime(rec.updatedAt));
		if (p.folder) metaBits.push(S('Folder') + ': ' + p.folder);
		if (p.tags && p.tags.length) metaBits.push(S('Tag') + ': ' + p.tags.join(', '));
		if (p.favorite) metaBits.push(S('Favorite'));
		if (coll) metaBits.push(S('Shared vault') + ': ' + (coll.name || S('Shared vault')));
		body.appendChild(el('p', { class: 'vc-detail__meta', text: metaBits.join(' · ') }));
		if (rec.untrusted) {
			body.appendChild(el('p', {
				class: 'vc-callout vc-callout--warning', role: 'alert',
				text: S('This item arrived through a request link. Check it before trusting it — its links could lead anywhere.')
			}));
		}
		var fields = el('div', { class: 'vc-detail-fields' });
		var type = p.type || 'login';
		if (type === 'login') {
			if (p.username) fields.appendChild(plainField(S('Username'), p.username));
			fields.appendChild(secretField(S('Password'), p.password || ''));
			if (p.website) fields.appendChild(plainField(S('Website'), p.website));
			if (p.totp && p.totp.secret) fields.appendChild(totpField(p));
			if (p.hotp && p.hotp.secret) fields.appendChild(hotpField(rec, p));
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
			if ((p.variables || []).length) {
				/* Whole-file copy-out: the paste-import counterpart, so a
				   customer setup goes back into a project in one action. */
				var copyEnvBtn = el('button', {
					type: 'button', class: 'vc-btn vc-btn--secondary', text: S('Copy as .env')
				});
				copyEnvBtn.addEventListener('click', function () {
					copyText(envText(p.variables || []), 'Copied as .env.').catch(function (e) { reportError(e); });
				});
				fields.appendChild(el('div', { class: 'vc-gen-row' }, [copyEnvBtn]));
			}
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

	/* ---------- AIM-14 backup codes as a linked secure note ---------- */
	function backupNoteTitle(service) {
		return Sf('Backup codes: %s', [String(service || '')]);
	}
	function findBackupCodeNote(service) {
		var title = backupNoteTitle(service);
		var found = null;
		state.items.forEach(function (r) {
			var np = plainOf(r);
			if (!np || np.type !== 'note') return;
			if ((np.tags || []).indexOf('backup-codes') < 0) return;
			if (String(np.title || '') !== title) return;
			if (!found) found = r;
		});
		return found;
	}
	function openBackupCodesDialog(rec, plain) {
		var service = String(plain.title || '');
		var area = el('textarea', {
			class: 'vc-textarea', id: 'vc-backup-codes', rows: '6',
			autocomplete: 'off', spellcheck: 'false',
			'aria-describedby': 'vc-backup-codes-hint'
		});
		var hint = el('p', {
			class: 'vc-auth__hint', id: 'vc-backup-codes-hint',
			text: S('One code per line. Case is kept exactly as pasted.')
		});
		var status = el('p', { class: 'vc-auth__hint', role: 'status', 'aria-live': 'polite' });
		var invalidList = el('ul', { class: 'vc-health-list', role: 'alert', hidden: 'hidden' });
		var noneEl = el('p', {
			class: 'vc-callout vc-callout--warning', role: 'alert', hidden: 'hidden',
			text: S('No valid codes found. Nothing is saved.')
		});
		var existing = findBackupCodeNote(service);
		if (existing) {
			status.textContent = Sf('A note with backup codes for this item already exists: %s. New codes are added to it.', [backupNoteTitle(service)]);
		}
		function validLineCount(text) {
			return String(text || '').split(/\r\n|\r|\n/).map(function (l) { return l.trim(); })
				.filter(function (l) { return l !== '' && /^[A-Za-z0-9]{4,20}$/.test(l); }).length;
		}
		function parseNow() {
			var res = CR.parseBackupCodes(area.value);
			var dupes = Math.max(0, validLineCount(area.value) - res.codes.length);
			while (invalidList.firstChild) invalidList.removeChild(invalidList.firstChild);
			invalidList.hidden = res.invalid.length === 0;
			if (res.invalid.length) {
				invalidList.appendChild(el('li', {
					class: 'vc-health-row',
					text: Sf('Not valid codes: %s', [res.invalid.join(', ')])
				}));
			}
			noneEl.hidden = res.codes.length > 0 || area.value.trim() === '';
			status.textContent = res.codes.length
				? Sf('%1$s codes ready.', [String(res.codes.length)]) + (dupes ? ' ' + Sf('Duplicates skipped: %s.', [String(dupes)]) : '')
				: '';
			return res;
		}
		area.addEventListener('input', parseNow);
		var body = el('div', { class: 'vc-form' }, [
			el('p', { class: 'vc-dialog__text', text: Sf('The codes are saved in an encrypted note titled "%s".', [backupNoteTitle(service)]) }),
			el('div', { class: 'vc-field' }, [
				el('label', { class: 'vc-label', 'for': 'vc-backup-codes', text: S('Backup codes') }),
				area, hint
			]),
			noneEl, invalidList, status
		]);
		VC.openDialog({
			title: S('Add backup codes'),
			body: body,
			submitLabel: S('Save codes'),
			cancelLabel: S('Cancel'),
			onSubmit: async function () {
				var res = parseNow();
				if (!res.codes.length) {
					noneEl.hidden = false;
					area.focus();
					return false;
				}
				if (res.invalid.length) {
					var ok = await VC.confirmDialog(
						S('Some lines are not valid codes'),
						Sf('Save %1$s valid codes? These lines will not be saved: %2$s', [String(res.codes.length), res.invalid.join(', ')]),
						{ confirmLabel: S('Save valid codes') }
					);
					if (!ok) return false;
				}
				var noteRec = findBackupCodeNote(service);
				var merged = res.codes.slice();
				var mergedDupes = Math.max(0, validLineCount(area.value) - res.codes.length);
				var notePlain = null;
				if (noteRec) {
					notePlain = Object.assign({}, plainOf(noteRec) || {});
					var old = CR.parseBackupCodes(String(notePlain.body || '')).codes;
					/* Keep the note's existing order: new codes append, known
					   ones are counted and never written twice. */
					merged = old.slice();
					res.codes.forEach(function (c) {
						if (merged.indexOf(c) >= 0) mergedDupes++;
						else merged.push(c);
					});
					notePlain.body = merged.join('\n');
					notePlain.title = backupNoteTitle(service);
					var tags = (notePlain.tags || []).slice();
					if (tags.indexOf('backup-codes') < 0) tags.push('backup-codes');
					notePlain.tags = tags;
					var noteKey = zoneKeyOf(noteRec);
					if (!noteKey) fail('session_expired');
					var noteVersion = noteRec.version + 1;
					var noteEnc = await CR.encryptItem(JSON.stringify(notePlain), noteKey, noteRec.itemId, noteVersion);
					var savedNote = await api('/items/' + encodeURIComponent(noteRec.itemId), {
						method: 'PUT',
						json: { base_version: noteRec.version, ciphertext: noteEnc.ciphertext, wrapped_cek: noteEnc.wrappedCek }
					});
					noteRec.version = Number((savedNote && savedNote.version) || noteVersion);
					noteRec.ciphertext = noteEnc.ciphertext;
					noteRec.wrappedCek = noteEnc.wrappedCek;
					noteRec.plain = notePlain;
				} else {
					notePlain = {
						schema: 1, type: 'note', title: backupNoteTitle(service),
						body: merged.join('\n'), tags: ['backup-codes'],
						folder: plain.folder || '', favorite: false, notes: ''
					};
					var zoneKey = zoneKeyOf(rec);
					if (!zoneKey) fail('session_expired');
					var noteId = await newItemId();
					var enc = await CR.encryptItem(JSON.stringify(notePlain), zoneKey, noteId, 1);
					var payload = { item_id: noteId, ciphertext: enc.ciphertext, wrapped_cek: enc.wrappedCek };
					if (rec.collectionId) payload.collection_id = rec.collectionId;
					var created = await api('/items', { method: 'POST', json: payload });
					var savedNew = (created && created.item) || created || {};
					state.items.set(noteId, {
						itemId: noteId, collectionId: rec.collectionId || null,
						version: Number(savedNew.version) || 1,
						ciphertext: savedNew.ciphertext || enc.ciphertext,
						wrappedCek: savedNew.wrapped_cek || savedNew.wrappedCek || enc.wrappedCek,
						createdAt: savedNew.created_at || null, updatedAt: savedNew.updated_at || null,
						plain: notePlain
					});
				}
				refreshFilterOptions();
				renderList();
				var msg = Sf('Codes saved: %s.', [String(merged.length)]);
				if (mergedDupes) msg += ' ' + Sf('Duplicates merged: %s.', [String(mergedDupes)]);
				announce(msg);
				/* Never echo the codes after save: the form is gone with the
				   dialog, and the encrypted note is the only copy. */
				return true;
			}
		});
	}

	/* ---------- AIM-17 per-item otpauth URI reveal (re-auth gated) ---------- */
	function splitOtpIssuerAccount(title, username) {
		var clean = String(title || '').trim();
		var m = /^(.*) \(([^()]+)\)$/.exec(clean);
		if (m) return { issuer: m[1].trim(), account: m[2].trim() };
		var user = String(username || '').trim();
		if (user) return { issuer: clean, account: user };
		return { issuer: '', account: clean };
	}
	function otpEntryOfPlain(plain) {
		var parts = splitOtpIssuerAccount(plain.title, plain.username);
		if (plain.totp && plain.totp.secret) {
			var steam = plain.totp.encoding === 'steam';
			return {
				kind: steam ? 'steam' : 'totp',
				secret: plain.totp.secret,
				algo: String(plain.totp.algo || 'sha1').toUpperCase(),
				digits: steam ? 5 : (plain.totp.digits || 6),
				period: steam ? 30 : (plain.totp.period || 30),
				issuer: parts.issuer, account: parts.account
			};
		}
		if (plain.hotp && plain.hotp.secret) {
			return {
				kind: 'hotp',
				secret: plain.hotp.secret,
				algo: String(plain.hotp.algo || 'sha1').toUpperCase(),
				digits: plain.hotp.digits || 6,
				period: 30,
				counter: Number.isSafeInteger(plain.hotp.counter) && plain.hotp.counter >= 0 ? plain.hotp.counter : 0,
				issuer: parts.issuer, account: parts.account
			};
		}
		return null;
	}
	var otpUriApi = null;
	function revealOtpAuthUri(rec, plain) {
		var entry = otpEntryOfPlain(plain);
		if (!entry || otpUriApi) return;
		reauthThen('Authenticate to show the otpauth URI', function () {
			var uri;
			try { uri = CR.otpauthUri(entry); } catch (e) { reportError(e); return; }
			openOtpUriDialog(uri);
		});
	}
	function openOtpUriDialog(uri) {
		var valueEl = el('input', {
			class: 'vc-input', type: 'text', readonly: 'readonly',
			'aria-label': S('otpauth URI'), id: 'vc-otpauth-uri'
		});
		valueEl.value = uri;
		var copyBtn = el('button', {
			type: 'button', class: 'vc-btn vc-btn--secondary vc-btn--small', text: S('Copy URI')
		});
		copyBtn.addEventListener('click', function () {
			copyText(valueEl.value, 'URI copied.').catch(function (e) { reportError(e); });
		});
		var copyRow = el('div', { class: 'vc-copy-row' }, [valueEl, copyBtn]);
		var hiddenMsg = el('p', {
			class: 'vc-auth__hint', role: 'status', hidden: 'hidden',
			text: S('URI hidden. Open it again to show it.')
		});
		var body = el('div', { class: 'vc-form' }, [
			el('p', { class: 'vc-callout vc-callout--warning', text: S('This URI is a permanent secret. Anyone who sees it can generate your codes. It hides after 30 seconds.') }),
			copyRow, hiddenMsg
		]);
		var timer = null;
		var api = VC.openDialog({
			title: S('Show otpauth URI'), body: body,
			hideSubmit: true, cancelLabel: S('Close'), noDirtyGuard: true
		});
		otpUriApi = api;
		function hide() {
			if (timer) { clearTimeout(timer); timer = null; }
			valueEl.value = '';
			copyRow.hidden = true;
			hiddenMsg.hidden = false;
		}
		function onVisibility() {
			if (document.visibilityState === 'hidden') hide();
		}
		timer = window.setTimeout(hide, 30000);
		document.addEventListener('visibilitychange', onVisibility);
		api.dialog.addEventListener('close', function () {
			if (timer) { clearTimeout(timer); timer = null; }
			document.removeEventListener('visibilitychange', onVisibility);
			if (otpUriApi === api) otpUriApi = null;
		});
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
	/* Secret input (editor): a typed or generated secret is NEVER a blind
	   password box. Reveal/Hide + Copy sit directly under the field (same
	   vocabulary as the detail pane), and Generate REVEALS what it filled
	   plus announces it — "generated but invisible" was the 20261215 defect
	   (user forced to save a secret they could not check or copy). The
	   value still saves only on Save item; revealing never auto-saves. */
	function secretInputField(id, labelText, value, opts) {
		opts = opts || {};
		var hintId = id + '-hint';
		var inputAttrs = {
			class: 'vc-input', id: id, name: id, type: 'password',
			autocomplete: opts.autocomplete || 'off', spellcheck: 'false',
			'aria-describedby': hintId
		};
		if (opts.inputmode) inputAttrs.inputmode = opts.inputmode;
		var input = el('input', inputAttrs);
		input.value = value || '';
		var hint = el('p', { class: 'vc-secret__hint', id: hintId, role: 'status', hidden: 'hidden' });
		var copyBtn = el('button', {
			type: 'button', class: 'vc-btn vc-btn--secondary vc-btn--small',
			'aria-label': Sf('Copy %s', [labelText]), text: S('Copy')
		});
		var revealBtn = el('button', {
			type: 'button', class: 'vc-btn vc-btn--secondary vc-btn--small',
			'aria-label': Sf('Reveal %s', [labelText]), 'aria-pressed': 'false', text: S('Reveal')
		});
		function setRevealed(on) {
			input.type = on ? 'text' : 'password';
			revealBtn.textContent = on ? S('Hide') : S('Reveal');
			revealBtn.setAttribute('aria-label', on ? Sf('Hide %s', [labelText]) : Sf('Reveal %s', [labelText]));
			revealBtn.setAttribute('aria-pressed', on ? 'true' : 'false');
		}
		function syncActions() {
			var has = !!input.value;
			copyBtn.disabled = !has;
			revealBtn.disabled = !has;
			if (!has && input.type !== 'password') setRevealed(false);
		}
		copyBtn.addEventListener('click', function () {
			if (!input.value) return;
			copyText(input.value, 'Copied to clipboard. It will be cleared automatically.')
				.catch(function (e) { reportError(e); });
		});
		revealBtn.addEventListener('click', function () {
			setRevealed(input.type === 'password');
			input.focus();
		});
		input.addEventListener('input', syncActions);
		var kids = [
			el('label', { class: 'vc-label', 'for': id, text: labelText }),
			input,
			hint
		];
		var generateBtn = null;
		if (opts.generate) {
			generateBtn = el('button', {
				type: 'button', class: 'vc-btn vc-btn--secondary vc-btn--small',
				'aria-busy': 'false', text: S(opts.generateLabel)
			});
			generateBtn.addEventListener('click', function () {
				if (generateBtn.disabled) return;
				generateBtn.disabled = true;
				generateBtn.setAttribute('aria-busy', 'true');
				opts.generate().then(function (v) {
					input.value = v;
					setRevealed(true);
					syncActions();
					hint.textContent = S('New secret generated and shown so you can check it. Tap Save item to keep it.');
					hint.hidden = false;
					input.focus();
					input.select();
				}).catch(function (e) { reportError(e); }).finally(function () {
					generateBtn.disabled = false;
					generateBtn.setAttribute('aria-busy', 'false');
				});
			});
			kids.push(el('div', { class: 'vc-gen-row' }, [generateBtn]));
		}
		kids.push(el('div', { class: 'vc-secret__actions vc-secret__actions--editor' }, [copyBtn, revealBtn]));
		syncActions();
		return {
			node: el('div', { class: 'vc-field' }, kids),
			input: input, hint: hint,
			copyBtn: copyBtn, revealBtn: revealBtn, generateBtn: generateBtn,
			setRevealed: setRevealed, syncActions: syncActions
		};
	}
	/* Eye toggle for dense rows (env values): same Reveal/Hide contract,
	   icon-only like the auth-surface passphrase toggles. */
	function eyeToggleFor(input, labelText) {
		var btnAttrs = {
			type: 'button', class: 'vc-pass-toggle',
			'aria-pressed': 'false', 'aria-label': Sf('Reveal %s', [labelText])
		};
		if (input.id) btnAttrs['aria-controls'] = input.id;
		var btn = el('button', btnAttrs);
		var eye = iconClone('review');
		if (eye) btn.appendChild(el('span', { class: 'vc-pass-toggle__icon', 'aria-hidden': 'true' }, [eye]));
		btn.addEventListener('click', function () {
			var show = input.type === 'password';
			input.type = show ? 'text' : 'password';
			btn.setAttribute('aria-pressed', show ? 'true' : 'false');
			btn.setAttribute('aria-label', show ? Sf('Hide %s', [labelText]) : Sf('Reveal %s', [labelText]));
			input.focus();
		});
		return btn;
	}
	function addEnvRow(container, keyVal, valVal) {
		var keyInput = el('input', { class: 'vc-input', type: 'text', autocomplete: 'off', 'data-env-key': '1', 'aria-label': S('Key') });
		keyInput.value = keyVal || '';
		var valInput = el('input', { class: 'vc-input', type: 'password', autocomplete: 'off', 'data-env-value': '1', 'aria-label': S('Value') });
		valInput.value = valVal || '';
		/* Short visible label: "Remove variable" wraps to two lines at
		   375px and breaks the row's 44px alignment; the full phrase
		   stays as the accessible name (label-in-name satisfied). */
		var removeBtn = el('button', {
			type: 'button', class: 'vc-btn vc-btn--secondary vc-btn--small',
			'aria-label': S('Remove variable'), text: S('Remove')
		});
		var row = el('div', { class: 'vc-env-row' }, [
			el('div', { class: 'vc-field' }, [el('label', { class: 'vc-label', text: S('Key') }), keyInput]),
			el('div', { class: 'vc-field' }, [
				el('label', { class: 'vc-label', text: S('Value') }),
				el('div', { class: 'vc-pass-wrap' }, [valInput, eyeToggleFor(valInput, S('Value'))])
			]),
			removeBtn
		]);
		removeBtn.addEventListener('click', function () { row.remove(); });
		container.appendChild(row);
		return row;
	}
	/* ---------- .env paste import / copy-out ----------
	   Parses dotenv text into key/value rows entirely in the browser;
	   only the encrypted item payload ever leaves the device, so a
	   database breach reveals ciphertext only. Comments, blank lines
	   and malformed lines are skipped (and counted in the import
	   report); duplicate keys keep the last value (dotenv semantics);
	   quoted values may span lines. Env rows are single-line inputs
	   (a real newline would be stripped by the browser), so \n and
	   \r escapes — and continuation-line joins — stay literal two-
	   character sequences in the row value; \t, \" and \\ expand, and
	   copy-out re-escapes faithfully, making the round trip stable. */
	function parseEnvText(text) {
		var vars = [];
		var byKey = {};
		var skipped = 0;
		var lines = String(text || '').split(/\r\n|\r|\n/);
		for (var i = 0; i < lines.length; i++) {
			var line = lines[i].replace(/^\s+/, '');
			if (!line || line.charAt(0) === '#') { skipped++; continue; }
			if (line.indexOf('export ') === 0) line = line.slice(7).replace(/^\s+/, '');
			var eq = line.indexOf('=');
			if (eq < 0) { skipped++; continue; }
			var key = line.slice(0, eq).trim();
			if (!/^[A-Za-z_][A-Za-z0-9_.-]*$/.test(key)) { skipped++; continue; }
			var raw = line.slice(eq + 1).replace(/^\s+/, '');
			var value = null;
			var q = raw.charAt(0);
			if (q === '"' || q === "'") {
				var buf = raw.slice(1);
				var end = -1;
				while (end < 0) {
					for (var j = 0; j < buf.length; j++) {
						if (buf.charAt(j) === q && (q === "'" || j === 0 || buf.charAt(j - 1) !== '\\')) { end = j; break; }
					}
					if (end < 0 && i + 1 < lines.length) { i++; buf += '\\n' + lines[i]; }
					else break;
				}
				if (end < 0) { skipped++; continue; }
				value = buf.slice(0, end);
				if (q === '"') {
					value = value.replace(/\\(.)/g, function (m, c) {
						if (c === 'n' || c === 'r') return '\\' + c;
						if (c === 't') return '\t';
						return c;
					});
				}
			} else {
				var hash = raw.search(/\s#/);
				if (hash >= 0) raw = raw.slice(0, hash);
				value = raw.replace(/\s+$/, '');
			}
			if (Object.prototype.hasOwnProperty.call(byKey, key)) {
				vars[byKey[key]].value = value;
			} else {
				byKey[key] = vars.length;
				vars.push({ key: key, value: value });
			}
		}
		return { vars: vars, skipped: skipped };
	}
	function envLine(key, value) {
		var v = String(value === undefined || value === null ? '' : value);
		if (v !== '' && !/[\s#"'\\]/.test(v)) return key + '=' + v;
		var esc = v.replace(/\\/g, '\\\\').replace(/"/g, '\\"')
			.replace(/\n/g, '\\n').replace(/\r/g, '\\r').replace(/\t/g, '\\t');
		return key + '="' + esc + '"';
	}
	function envText(vars) {
		return (vars || []).map(function (v) { return envLine(v.key, v.value); }).join('\n');
	}

	function openEditor(type, existingRec) {
		if (!state.vmk) { announce(errText('session_expired')); return; }
		var p = existingRec ? (plainOf(existingRec) || {}) : {};
		var body = el('div', {});
		var titleF = textField('vc-ed-title', S('Title'), p.title || '');
		/* No native `required`: the shared dialog guard intercepts :invalid
		   with an unlocalized browser bubble before onSubmit can show the
		   localized inline error + refocus (20261215 title dead-end). */
		if (!existingRec) {
			body.appendChild(el('p', {
				class: 'vc-dialog__lead',
				text: Sf('Creating: %s.', [typeLabel(type)])
			}));
		}
		body.appendChild(titleF.node);
		var fields = {};
		function keep(name, f) { fields[name] = f; body.appendChild(f.node); return f; }
		/* §3.9 Bachus progressive disclosure: on CREATE the advanced fields
		   live in a closed "More options" disclosure; edit keeps every
		   field primary (changing them is the job of that dialog). */
		var isCreate = !existingRec;
		var advBox = null;
		function advInner() {
			if (!advBox) {
				advBox = el('details', { class: 'vc-details' });
				advBox.appendChild(el('summary', { text: S('More options') }));
				/* Expanding must reveal, not hide below the dialog body's
				   inner scroll fold (20261215): bring the first field
				   into view (nearest = minimal page movement). */
				advBox.addEventListener('toggle', function () {
					if (!advBox.open) return;
					var first = advBox.querySelector('input, textarea, select');
					if (first && typeof first.scrollIntoView === 'function') {
						first.scrollIntoView({ block: 'nearest' });
					}
				});
				advBox.appendChild(el('div', { class: 'vc-form' }));
				body.appendChild(advBox);
			}
			return advBox.querySelector('.vc-form');
		}
		function keepAdv(name, f) {
			fields[name] = f;
			if (!isCreate) { body.appendChild(f.node); return f; }
			advInner().appendChild(f.node);
			return f;
		}
		if (type === 'login') {
			keep('username', textField('vc-ed-username', S('Username'), p.username || '', { autocomplete: 'username' }));
			keep('password', secretInputField('vc-ed-password', S('Password'), p.password || '', {
				autocomplete: 'new-password',
				generateLabel: 'Generate password',
				generate: function () { return CR.generatePassword(20); }
			}));
			/* text+inputmode, not type=url: the dialog guard's :invalid check
			   would block scheme-less values before the forgiving https://
			   prefix in onSubmit can run. */
			keepAdv('website', textField('vc-ed-website', S('Website'), p.website || '', { inputmode: 'url' }));
			var totpF = keepAdv('totp', textField('vc-ed-totp', S('TOTP secret (Base32, optional)'),
				(p.totp && p.totp.secret) || '', { autocapitalize: 'characters', spellcheck: 'false' }));
			/* Paste an otpauth URI / GA migration payload / authenticator JSON
			   instead of decoding it by hand. The field keeps the normalized
			   secret plus the payload's metadata in field-scoped state; the
			   save path below prefers that metadata. Never shows the secret
			   anywhere but the (already secret-bearing) input itself. */
			var totpParsedMeta = null;   // {algo, digits, period, encoding?}
			var totpInvalid = null;     // translated error while in an invalid parsed state
			var totpLastFill = null;    // value the parser itself wrote (not a user edit)
			var totpBadge = el('p', { class: 'vc-auth__hint vc-totp-badge', hidden: 'hidden' });
			var totpErrEl = el('p', { class: 'vc-field__error', role: 'alert', hidden: 'hidden' });
			totpF.node.appendChild(totpBadge);
			totpF.node.appendChild(totpErrEl);
			/* Algorithm/digits/period are issuer-fixed parameters, not user
			   preferences — but a stored entry can carry wrong metadata (a
			   SHA-1 secret once saved under the sha256 product default shows
			   codes no service accepts) and needs an in-place repair path.
			   The row mirrors the effective parameters; an explicit change
			   wins over parsed metadata and the unchanged-secret carry-forward. */
			var prevTotpMeta = p.totp || null;
			var totpMetaEdited = false;
			var totpAlgoSel = el('select', { class: 'vc-select', id: 'vc-ed-totp-algo' });
			[['sha1', S('SHA-1 (most apps)')], ['sha256', 'SHA-256'], ['sha512', 'SHA-512']]
				.forEach(function (o) { totpAlgoSel.appendChild(el('option', { value: o[0], text: o[1] })); });
			var totpDigitsSel = el('select', { class: 'vc-select', id: 'vc-ed-totp-digits' });
			[['6', S('6 digits')], ['8', S('8 digits')]]
				.forEach(function (o) { totpDigitsSel.appendChild(el('option', { value: o[0], text: o[1] })); });
			var totpPeriodIn = el('input', {
				class: 'vc-input', id: 'vc-ed-totp-period', type: 'number',
				min: '15', max: '60', step: '1', inputmode: 'numeric'
			});
			var totpParamRow = el('div', { class: 'vc-field', id: 'vc-ed-totp-params', hidden: 'hidden' }, [
				el('span', { class: 'vc-label', text: S('Code settings') }),
				el('div', { class: 'vc-gen-row' }, [
					el('label', { class: 'vc-detail-field__label', 'for': 'vc-ed-totp-algo', text: S('Algorithm') }),
					totpAlgoSel,
					el('label', { class: 'vc-detail-field__label', 'for': 'vc-ed-totp-digits', text: S('Digits') }),
					totpDigitsSel,
					el('label', { class: 'vc-detail-field__label', 'for': 'vc-ed-totp-period', text: S('Period (seconds)') }),
					totpPeriodIn
				])
			]);
			totpF.node.appendChild(totpParamRow);
			[totpAlgoSel, totpDigitsSel, totpPeriodIn].forEach(function (ctl) {
				ctl.addEventListener('change', function () { totpMetaEdited = true; });
				ctl.addEventListener('input', function () { totpMetaEdited = true; });
			});
			function totpSelectValues() {
				return { algo: totpAlgoSel.value, digits: Number(totpDigitsSel.value),
					period: Math.min(60, Math.max(15, Number(totpPeriodIn.value) || 30)) };
			}
			function refreshTotpParamRow() {
				var steamMeta = totpParsedMeta || prevTotpMeta;
				var steam = !!(steamMeta && steamMeta.encoding === 'steam');
				var secretNow = totpF.input.value.trim();
				var show = secretNow !== '' && !steam;
				totpParamRow.hidden = !show;
				if (!show || totpMetaEdited) return;
				var sameSecret = prevTotpMeta
					&& String(prevTotpMeta.secret || '').toUpperCase() === secretNow.toUpperCase().replace(/[\s-]/g, '');
				var meta = totpParsedMeta || (sameSecret ? prevTotpMeta : null) || TOTP_MANUAL_DEFAULT;
				totpAlgoSel.value = String(meta.algo || 'sha1').toLowerCase();
				if (!totpAlgoSel.value) totpAlgoSel.value = 'sha1';
				totpDigitsSel.value = String(meta.digits || 6);
				totpPeriodIn.value = String(meta.period || 30);
			}
			function setTotpState(meta, invalid, badgeText) {
				totpParsedMeta = meta;
				totpInvalid = invalid;
				totpBadge.textContent = badgeText || '';
				totpBadge.hidden = !badgeText;
				totpErrEl.textContent = invalid || '';
				totpErrEl.hidden = !invalid;
			}
			function handleTotpInput() {
				var value = totpF.input.value;
				if (totpLastFill !== null && value === totpLastFill) { refreshTotpParamRow(); return; }
				totpLastFill = null;
				var trimmed = value.trim();
				var lower = trimmed.toLowerCase();
				var looksJson = trimmed.charAt(0) === '{';
				if (!(lower.indexOf('otpauth://') === 0 || lower.indexOf('otpauth-migration://') === 0 || looksJson)) {
					/* Plain Base32 secret: warn early about the two classic
					   mistakes — invalid alphabet characters, and pasting the
					   live 6-digit code instead of the setup key (short). */
					var norm = trimmed.toUpperCase().replace(/[\s-]/g, '');
					if (norm !== '' && !/^[A-Z2-7]+=*$/.test(norm)) {
						setTotpState(null, null, S('Only letters A–Z and digits 2–7 are allowed in a Base32 secret.'));
					} else if (norm !== '' && norm.length < 16) {
						setTotpState(null, null, S('This looks short for a setup key — paste the Base32 setup key the service shows, not the 6-digit code.'));
					} else {
						setTotpState(null, null, null);
					}
					refreshTotpParamRow();
					return;
				}
				if (trimmed.length > 16384) { setTotpState(null, errText('otp_payload_too_large'), null); return; }
				var res;
				try {
					if (lower.indexOf('otpauth-migration://') === 0) res = CR.parseOtpMigration(trimmed);
					else if (lower.indexOf('otpauth://') === 0) res = CR.parseOtpAuth(trimmed);
					else res = CR.parseAuthenticatorJson(JSON.parse(trimmed));
				} catch (e) {
					var code = (e && e.code) || 'otp_uri_invalid';
					setTotpState(null, errText(code), null);
					return;
				}
				if (res.entries.length > 1) {
					setTotpState(null, Sf('This payload holds %s accounts. Import them together with "Import from authenticator app" or the command-line import.', [String(res.entries.length)]), null);
					return;
				}
				if (res.entries.length === 0) {
					setTotpState(null, errText(res.skipped.length ? res.skipped[0].reason : 'otp_no_entries'), null);
					return;
				}
				var entry = res.entries[0];
				if (entry.kind === 'hotp') {
					/* A HOTP URI belongs in the HOTP fields, not the TOTP one:
					   saving it as TOTP would silently drop the counter. */
					hotpF.input.value = entry.secret;
					hotpCounterF.input.value = String(entry.counter);
					totpF.input.value = '';
					totpLastFill = null;
					setTotpState(null, null, null);
					hotpBadge.textContent = Sf('HOTP · counter %s', [String(entry.counter)]);
					hotpBadge.hidden = false;
					return;
				}
				hotpBadge.hidden = true;
				var meta = { algo: entry.algo, digits: entry.digits, period: entry.period };
				if (entry.kind === 'steam') meta.encoding = 'steam';
				totpF.input.value = entry.secret;
				totpLastFill = entry.secret;
				var badge = otpMetaLabel(meta);
				if (entry.algo === 'SHA1' && entry.kind !== 'steam') badge += ' · ' + S('SHA-1 is the legacy default; most authenticator apps still use it.');
				totpMetaEdited = false;
				setTotpState(meta, null, badge);
				refreshTotpParamRow();
			}
			totpF.input.addEventListener('input', handleTotpInput);
			totpF.input.addEventListener('paste', function () { window.setTimeout(handleTotpInput, 0); });
			refreshTotpParamRow();
			var hotpF = keepAdv('hotp_secret', textField('vc-ed-hotp', S('HOTP secret (Base32)'),
				(p.hotp && p.hotp.secret) || '', { autocapitalize: 'characters', spellcheck: 'false' }));
			var hotpCounterF = keepAdv('hotp_counter', textField('vc-ed-hotp-counter', S('HOTP counter'),
				String((p.hotp && Number.isSafeInteger(p.hotp.counter) && p.hotp.counter >= 0) ? p.hotp.counter : 0),
				{ inputmode: 'numeric' }));
			hotpCounterF.node.appendChild(el('p', {
				class: 'vc-auth__hint',
				text: S('Set this to match the service if codes stop working.')
			}));
			var hotpBadge = el('p', { class: 'vc-auth__hint vc-hotp-badge', hidden: 'hidden' });
			hotpF.node.appendChild(hotpBadge);
			keepAdv('notes', areaField('vc-ed-notes', S('Notes'), p.notes || ''));
		} else if (type === 'note') {
			keep('body', areaField('vc-ed-body', S('Body'), p.body || ''));
		} else if (type === 'card') {
			keep('holder', textField('vc-ed-holder', S('Card holder'), p.holder || ''));
			var numF = keep('number', textField('vc-ed-number', S('Card number'), p.number || '', { inputmode: 'numeric' }));
			/* Forgiving auto-format: digits only, grouped in 4s as you type —
			   pasted numbers with spaces/dashes tidy themselves. */
			numF.input.addEventListener('input', function () {
				var d = numF.input.value.replace(/\D/g, '').slice(0, 19);
				numF.input.value = d.replace(/(.{4})/g, '$1 ').trim();
			});
			var expF = keep('expiry', textField('vc-ed-expiry', S('Expiry (MM/YY)'), p.expiry || '', { placeholder: 'MM/YY', inputmode: 'numeric' }));
			expF.input.addEventListener('input', function () {
				var d = expF.input.value.replace(/\D/g, '').slice(0, 4);
				expF.input.value = d.length > 2 ? d.slice(0, 2) + '/' + d.slice(2) : d;
			});
			keep('cvv', secretInputField('vc-ed-cvv', S('Security code (CVV)'), p.cvv || '', {
				inputmode: 'numeric',
				generateLabel: 'Generate PIN',
				generate: function () { return CR.generatePin(3); }
			}));
			keepAdv('notes', areaField('vc-ed-notes', S('Notes'), p.notes || ''));
		} else if (type === 'identity') {
			keep('full_name', textField('vc-ed-fullname', S('Full name'), p.full_name || ''));
			keep('email', textField('vc-ed-email', S('Email'), p.email || '', { type: 'email' }));
			keepAdv('phone', textField('vc-ed-phone', S('Phone'), p.phone || '', { type: 'tel' }));
			keepAdv('date_of_birth', textField('vc-ed-dob', S('Date of birth'), p.date_of_birth || ''));
			keepAdv('address', areaField('vc-ed-address', S('Address'), p.address || ''));
			keepAdv('notes', areaField('vc-ed-notes', S('Notes'), p.notes || ''));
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
			/* Paste a whole .env file (e.g. a customer setup) FIRST,
			   above the rows: parsed locally into rows; applying again
			   updates matching keys. On top so the import report stays
			   in view after the click on small screens, where adding
			   rows would otherwise push it below the dialog fold. */
			var importF = areaField('vc-ed-env-import', S('Paste .env text'), '', { rows: '5', spellcheck: 'false' });
			body.appendChild(importF.node);
			var importReport = el('p', { class: 'vc-auth__hint', role: 'status', hidden: 'hidden' });
			/* Parsed text → env rows. Shared by the Import button AND the
			   Save path: the paste box is not a saved field, so text left
			   in it at submit time would silently vanish into an empty
			   item (20261217 whole-.env loss report). `var` so the
			   onSubmit closure below can reach it. */
			var applyEnvImport = function (text) {
				var parsed = parseEnvText(text);
				/* A successful import supersedes untouched blank rows —
				   prune them so the form doesn't open with an empty
				   row sitting on top of the imported variables. */
				if (parsed.vars.length) {
					envBox.querySelectorAll('.vc-env-row').forEach(function (row) {
						if (!row.querySelector('[data-env-key]').value.trim()
							&& !row.querySelector('[data-env-value]').value) row.remove();
					});
				}
				var added = 0;
				var updated = 0;
				parsed.vars.forEach(function (v) {
					var existing = null;
					envBox.querySelectorAll('.vc-env-row').forEach(function (row) {
						if (!existing && row.querySelector('[data-env-key]').value.trim() === v.key) existing = row;
					});
					if (existing) {
						existing.querySelector('[data-env-value]').value = v.value;
						updated++;
					} else {
						addEnvRow(envBox, v.key, v.value);
						added++;
					}
				});
				return { added: added, updated: updated, skipped: parsed.skipped };
			};
			var reportEnvImport = function (res) {
				importReport.textContent = Sf('Imported %1$s variables (%2$s updated, %3$s lines skipped).',
					[String(res.added + res.updated), String(res.updated), String(res.skipped)]);
				importReport.hidden = false;
			};
			var importBtn = el('button', {
				type: 'button', class: 'vc-btn vc-btn--secondary vc-btn--small', text: S('Import variables')
			});
			importBtn.addEventListener('click', function () {
				var res = applyEnvImport(importF.input.value);
				/* Consumed text leaves the box — leftover text means
				   "still pending", which the Save path then applies. */
				if (res.added + res.updated) importF.input.value = '';
				reportEnvImport(res);
			});
			body.appendChild(el('div', { class: 'vc-gen-row' }, [importBtn]));
			body.appendChild(importReport);
			body.appendChild(envBox);
			body.appendChild(el('div', { class: 'vc-gen-row' }, [addVar]));
		}
		var zoneSelect = null;
		if (!existingRec) {
			var writable = Array.from(state.collections.values()).filter(function (c) {
				return c.status === 'active' && c.ck && roleRank(c.role) >= 2;
			});
			if (writable.length) {
				zoneSelect = el('select', { class: 'vc-select', id: 'vc-ed-zone', name: 'vc-ed-zone' });
				zoneSelect.appendChild(el('option', { value: '', text: S('My Vault') }));
				writable.forEach(function (c) {
					zoneSelect.appendChild(el('option', {
						value: String(c.id), text: c.name || S('Shared vault')
					}));
				});
				/* Scoped to a shared vault? New items land there by
				   default (still only offered when role >= Editor). */
				if (typeof state.vaultScope === 'number'
					&& writable.some(function (c) { return c.id === state.vaultScope; })) {
					zoneSelect.value = String(state.vaultScope);
				}
				var zoneField = el('div', { class: 'vc-field' }, [
					el('label', { class: 'vc-label', 'for': 'vc-ed-zone', text: S('Save to') }),
					zoneSelect
				]);
				/* "Save to" is a primary create choice — keep it above the
				   More options disclosure even though advanced fields ran first. */
				if (advBox) body.insertBefore(zoneField, advBox);
				else body.appendChild(zoneField);
			}
		}
		/* Organization fields (Folder / Tags / Favorite) are what the
		   vault overview filters by — on CREATE they belong on the form
		   itself, not behind the advanced disclosure; only secret-ish
		   fields (TOTP, notes, address, ...) stay under "More options". */
		function keepOrg(name, f) {
			fields[name] = f;
			if (isCreate && advBox) body.insertBefore(f.node, advBox);
			else body.appendChild(f.node);
			return f;
		}
		var folderF = keepOrg('folder', textField('vc-ed-folder', S('Folder'), p.folder || ''));
		var tagsF = keepOrg('tags', textField('vc-ed-tags', S('Tags (comma separated)'), (p.tags || []).join(', ')));
		var favInput = el('input', { type: 'checkbox', id: 'vc-ed-favorite', name: 'vc-ed-favorite' });
		favInput.checked = !!p.favorite;
		var favNode = el('div', { class: 'vc-field vc-switch-field' }, [
			el('label', { 'for': 'vc-ed-favorite' }, [favInput, document.createTextNode(' ' + S('Mark as favorite'))])
		]);
		if (isCreate && advBox) body.insertBefore(favNode, advBox);
		else body.appendChild(favNode);
		var dialogApi = VC.openDialog({
			title: existingRec ? S('Edit item') : S('New item'),
			body: body,
			submitLabel: S('Save item'),
			cancelLabel: S('Cancel'),
			/* No wide: single-column form at the DS default width —
			   52rem made every input an endless strip (20261215). */
			onSubmit: async function () {
				var title = titleF.input.value.trim();
				if (!title) {
					if (VC.markFieldError) VC.markFieldError(titleF.input, S('Item title is required.'));
					titleF.input.focus();
					var terr = new Error(S('Item title is required.'));
					terr.code = 'invalid_payload';
					throw terr;
				}
				/* Edits must not drop ciphertext keys owned by other clients
				   (extension `website_match`, claim metadata, future fields):
				   carry everything forward, then overwrite what this form owns. */
				var plain = {};
				Object.keys(p).forEach(function (k) { plain[k] = p[k]; });
				plain.schema = 1;
				plain.type = type;
				plain.title = title;
				function val(name) { return fields[name] ? fields[name].input.value.trim() : ''; }
				if (type === 'login') {
					plain.username = val('username');
					plain.password = fields.password.input.value;
					/* Forgiving URL: "example.com" is what people type —
					   a missing scheme never blocks the save. */
					var website = val('website');
					if (website && !/^[a-z][a-z0-9+.-]*:\/\//i.test(website)) website = 'https://' + website;
					plain.website = website;
					plain.notes = val('notes');
					if (totpInvalid) {
						if (VC.markFieldError) VC.markFieldError(totpF.input, totpInvalid);
						totpF.input.focus();
						fail('invalid_payload');
					}
					var totpSecret = val('totp').toUpperCase().replace(/[\s-]/g, '');
					var prevTotp = p.totp || null;
					if (totpSecret && !decodeBase32(totpSecret)) {
						if (VC.markFieldError) VC.markFieldError(totpF.input, S('This is not a valid Base32 secret — only letters A–Z and digits 2–7 are allowed.'));
						totpF.input.focus();
						fail('invalid_payload');
					}
					if (totpSecret) {
						/* Metadata round-trip (AIM-07/NN-05) plus the repair path:
						   an explicit params-row change wins; parsed paste metadata
						   next; an unchanged secret keeps the stored parameters
						   byte-for-byte; a new bare secret gets the interop
						   default (SHA-1 — what issuers actually provision). */
						var sameTotpSecret = prevTotp && String(prevTotp.secret || '').toUpperCase() === totpSecret;
						if (totpMetaEdited) {
							var sel = totpSelectValues();
							plain.totp = { secret: totpSecret, algo: sel.algo, digits: sel.digits, period: sel.period };
							if (sameTotpSecret && prevTotp.encoding === 'steam') plain.totp.encoding = 'steam';
						} else if (totpParsedMeta) {
							plain.totp = Object.assign({}, totpParsedMeta, { secret: totpSecret });
						} else if (sameTotpSecret) {
							plain.totp = Object.assign({}, prevTotp, { secret: totpSecret });
						} else {
							plain.totp = Object.assign({}, TOTP_MANUAL_DEFAULT, { secret: totpSecret });
						}
					} else {
						delete plain.totp;
					}
					/* AIM-11/NN-12: HOTP has its own fields; an untouched
					   edit keeps secret/algorithm/digits/counter byte-for-byte,
					   and a TOTP-only edit never drops a stored HOTP. */
					var hotpSecret = val('hotp_secret').toUpperCase().replace(/[\s-]/g, '');
					var prevHotp = p.hotp || null;
					if (hotpSecret) {
						var counterRaw = val('hotp_counter');
						var counterText = counterRaw === '' ? '0' : counterRaw;
						var hotpCounter = Number(counterText);
						if (!/^\d+$/.test(counterText) || !Number.isSafeInteger(hotpCounter)) {
							if (VC.markFieldError) VC.markFieldError(hotpCounterF.input, S('The counter must be a whole number of 0 or more.'));
							hotpCounterF.input.focus();
							fail('invalid_payload');
						}
						var dfltH = TOTP_MANUAL_DEFAULT;
						var prevDigits = prevHotp && (prevHotp.digits === 6 || prevHotp.digits === 8) ? prevHotp.digits : 6;
						plain.hotp = {
							secret: hotpSecret,
							algo: (prevHotp && prevHotp.algo) || dfltH.algo,
							digits: prevDigits,
							counter: hotpCounter
						};
					} else {
						delete plain.hotp;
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
					/* Un-imported paste is still the user's data — apply
					   it like the Import button instead of letting a
					   whole pasted file die silently (20261217). */
					if (importF.input.value.trim()) {
						var pending = applyEnvImport(importF.input.value);
						if (pending.added + pending.updated) {
							importF.input.value = '';
							reportEnvImport(pending);
						} else {
							if (VC.markFieldError) VC.markFieldError(importF.input, S('No key=value lines found in the pasted text. Fix it or clear the field.'));
							importF.input.focus();
							fail('invalid_payload');
						}
					}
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
				var targetCollId = existingRec ? (existingRec.collectionId || null)
					: (zoneSelect && zoneSelect.value ? Number(zoneSelect.value) : null);
				var zoneKey = targetCollId
					? (state.collections.get(targetCollId) || {}).ck : state.vmk;
				if (!zoneKey) fail('session_expired');
				var enc = await CR.encryptItem(JSON.stringify(plain), zoneKey, itemId, newVersion);
				var saved;
				if (existingRec) {
					saved = await api('/items/' + encodeURIComponent(itemId), {
						method: 'PUT',
						json: { base_version: existingRec.version, ciphertext: enc.ciphertext, wrapped_cek: enc.wrappedCek }
					});
				} else {
					var payload = { item_id: itemId, ciphertext: enc.ciphertext, wrapped_cek: enc.wrappedCek };
					if (targetCollId) payload.collection_id = targetCollId;
					var created = await api('/items', { method: 'POST', json: payload });
					saved = (created && created.item) || created;
				}
				var rec = {
					itemId: itemId,
					collectionId: targetCollId,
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
		/* Action cards (§3.3.1): each card FIRES the editor directly — one
		   click from the vault to the form. The old picker shipped a dead
		   "Add item" submit that closed the dialog creating nothing; the
		   picker is now hideSubmit with Cancel as the only exit besides a
		   card (or Escape/×). Nothing is saved until Save item in the editor. */
		var wrap = el('div', {});
		wrap.appendChild(el('p', {
			class: 'vc-type-picker__lead',
			text: S('Choose what kind of secret to store. Tap a card to open its form — nothing is saved until you tap Save item.')
		}));
		var grid = el('div', { class: 'vc-type-grid', role: 'group', 'aria-label': S('New item') });
		var picker = null;
		['login', 'note', 'card', 'identity', 'sshkey', 'env'].forEach(function (t, idx) {
			var meta = typeMeta(t);
			var hintId = 'vc-type-hint-' + t;
			var btn = el('button', {
				type: 'button', class: 'vc-type-card',
				'aria-label': typeLabel(t), 'aria-describedby': hintId, 'data-vc-type': t
			});
			var iconWell = el('span', { class: 'vc-type-card__icon', 'aria-hidden': 'true' });
			var svg = iconClone(meta.icon);
			if (svg) iconWell.appendChild(svg);
			var title = el('span', { class: 'vc-type-card__title', text: typeLabel(t) });
			var hint = el('span', { class: 'vc-type-card__hint', id: hintId, text: S(meta.hint) });
			var copy = el('span', { class: 'vc-type-card__copy' }, [title, hint]);
			var chev = el('span', { class: 'vc-type-card__chevron', 'aria-hidden': 'true' });
			var chevSvg = iconClone('chevron');
			if (chevSvg) chev.appendChild(chevSvg);
			btn.appendChild(iconWell); btn.appendChild(copy); btn.appendChild(chev);
			btn.addEventListener('click', function () {
				if (picker) picker.close();
				openEditor(t, null);
			});
			grid.appendChild(btn);
		});
		/* Arrow-key roving across the card grid (mirrors the visual rows):
		   Tab still walks every card; arrows jump by row/column. */
		grid.addEventListener('keydown', function (ev) {
			var cards = Array.prototype.slice.call(grid.querySelectorAll('.vc-type-card'));
			var idx = cards.indexOf(document.activeElement);
			if (idx < 0) return;
			var cols = 1;
			try {
				var colsCss = window.getComputedStyle(grid).gridTemplateColumns || '';
				cols = Math.max(1, colsCss.split(' ').filter(Boolean).length);
			} catch (e) { cols = 1; }
			var next = null;
			if (ev.key === 'ArrowRight') next = idx + 1;
			else if (ev.key === 'ArrowLeft') next = idx - 1;
			else if (ev.key === 'ArrowDown') next = idx + cols;
			else if (ev.key === 'ArrowUp') next = idx - cols;
			else if (ev.key === 'Home') next = 0;
			else if (ev.key === 'End') next = cards.length - 1;
			else return;
			ev.preventDefault();
			if (next >= 0 && next < cards.length) cards[next].focus();
		});
		wrap.appendChild(grid);
		picker = VC.openDialog({
			title: S('New item'),
			body: wrap,
			wide: true,
			hideSubmit: true,
			cancelLabel: S('Cancel'),
			noDirtyGuard: true
		});
		state.editorApi = picker;
		picker.dialog.addEventListener('close', function () {
			if (state.editorApi === picker) state.editorApi = null;
		});
	}

	/* ---------- collections: load, ceremonies (VC-08/VC-09) ---------- */
	var COLL_NAME_AAD = 'vaultcheck:collection-name:v1';
	function myPubkeyBytes() { return CR.fromB64(state.pubkeyB64); }
	async function collNameEncrypt(name, ck) {
		return CR.sealAead(CR.utf8(name), ck, CR.utf8(COLL_NAME_AAD));
	}
	async function collNameDecrypt(nameCt, ck) {
		try {
			var bytes = await CR.openAead(nameCt, ck, CR.utf8(COLL_NAME_AAD));
			return bytes ? await CR.decodeUtf8(bytes) : null;
		} catch (e) { return null; }
	}
	async function fetchPubkey(uid) {
		try {
			var res = await api('/users/' + encodeURIComponent(uid) + '/pubkey');
			return (res && res.pubkey) || null;
		} catch (e) { return null; }
	}
	async function unsealCk(wrappedCk) {
		if (!wrappedCk || !state.secretKey || !state.pubkeyB64) return null;
		try {
			var pub = await myPubkeyBytes();
			return await CR.unsealFromPubkey(wrappedCk, pub, state.secretKey);
		} catch (e) { return null; }
	}
	async function refreshCollectionMembers(coll) {
		try {
			var res = await api('/collections/' + coll.id + '/members');
			coll.members = (res && res.members) || [];
			coll.groups = (res && res.groups) || [];
			coll.membersLoadFailed = false;
		} catch (e) {
			coll.members = coll.members || []; coll.groups = coll.groups || [];
			/* Non-breaking failure flag: swallow-and-continue callers ignore
			   it; the manage dialog renders an honest retry state instead
			   of a false "no members" empty state. */
			coll.membersLoadFailed = true;
		}
		return coll;
	}
	async function fulfillWrapFor(coll, targetUid) {
		var pubkey = await fetchPubkey(targetUid);
		if (!pubkey || !coll.ck) return false;
		var seal = await CR.sealToPubkey(coll.ck, pubkey);
		await api('/collections/' + coll.id + '/wraps', {
			method: 'POST',
			json: { uid: targetUid, wrapped_ck: seal, key_version: coll.keyVersion }
		});
		return true;
	}
	async function loadCollections() {
		var data = await api('/collections');
		var rows = (data && data.collections) || [];
		var fresh = new Map();
		for (var i = 0; i < rows.length; i++) {
			var row = rows[i];
			var prev = state.collections.get(row.collection_id);
			var coll = {
				id: row.collection_id,
				nameCt: row.name_ct,
				name: null,
				keyVersion: Number(row.key_version) || 1,
				rotationPending: !!row.rotation_pending,
				role: row.role,
				status: row.status,
				source: row.source,
				ck: prev && prev.ck && prev.wrappedCk === row.wrapped_ck ? prev.ck : null,
				wrappedCk: row.wrapped_ck || null,
				members: prev ? prev.members : undefined,
				groups: prev ? prev.groups : undefined
			};
			if (coll.wrappedCk && !coll.ck) coll.ck = await unsealCk(coll.wrappedCk);
			if (coll.ck) coll.name = await collNameDecrypt(coll.nameCt, coll.ck);
			fresh.set(coll.id, coll);
		}
		// Wipe keys of collections we no longer belong to.
		state.collections.forEach(function (old, id) {
			if (!fresh.has(id) && old.ck) CR.wipe(old.ck);
		});
		state.collections = fresh;
		// Ack pending memberships whose wrap unseals (acceptance proof).
		for (var c of state.collections.values()) {
			if (c.status === 'pending' && c.ck && c.wrappedCk) {
				try {
					await api('/collections/' + c.id + '/ack', { method: 'POST', json: {} });
					c.status = 'active';
				} catch (e) { /* stays pending; next load retries */ }
			}
		}
		// Fulfill pending members in collections we can edit (VC-09).
		for (var c2 of state.collections.values()) {
			if (c2.status === 'active' && c2.ck && roleRank(c2.role) >= 2) {
				await refreshCollectionMembers(c2);
				if (c2.members) {
					for (var m of c2.members) {
						if (m.status === 'pending' && !m.has_wrap) {
							try { await fulfillWrapFor(c2, m.uid); } catch (e) { /* pubkey may arrive later */ }
						}
					}
				}
			}
		}
		// Mandatory rotation after a removal (VC-09): the next manager
		// session holding the old CK re-seals everything under a fresh key.
		// (Rotate is manager-only server-side; editors see the pending
		// state but cannot re-seal — same gate as Manage members.)
		for (var c3 of state.collections.values()) {
			if (c3.rotationPending && c3.status === 'active' && c3.ck && roleRank(c3.role) >= 3) {
				try { await rotateCollection(c3.id); }
				catch (e) { /* manual ceremony stays available in the UI */ }
			}
		}
		/* Sidebar places + scope title follow membership changes
		   (create/rename/delete/leave) without a reload. */
		syncCollectionProjections();
	}
	async function rotateCollection(collectionId) {
		var coll = state.collections.get(collectionId);
		if (!coll || !coll.ck || state.rotating.has(collectionId)) return;
		state.rotating.add(collectionId);
		try {
			await refreshCollectionMembers(coll);
			var active = (coll.members || []).filter(function (m) { return m.status === 'active'; });
			if (!active.length) return;
			var newCk = await CR.randomBytes(32);
			var wraps = {};
			for (var m of active) {
				var pk = await fetchPubkey(m.uid);
				if (!pk) { CR.wipe(newCk); fail('pubkey_not_found'); }
				wraps[m.uid] = await CR.sealToPubkey(newCk, pk);
			}
			var itemWraps = {};
			var collItems = Array.from(state.items.values())
				.filter(function (r) { return r.collectionId === collectionId; });
			for (var rec of collItems) {
				var label = (await CR.decodeUtf8(CR.itemAad(rec.itemId, rec.version))) + '|cek-v1';
				var cek = await CR.unwrapKey(rec.wrappedCek, coll.ck, label);
				if (!cek) { CR.wipe(newCk); fail('decrypt_failed'); }
				itemWraps[rec.itemId] = await CR.wrapKey(cek, newCk, label);
				CR.wipe(cek);
			}
			await api('/collections/' + collectionId + '/rotate', {
				method: 'POST',
				json: { base_key_version: coll.keyVersion, wraps: wraps, item_wraps: itemWraps }
			});
			CR.wipe(coll.ck);
			coll.ck = newCk;
			coll.keyVersion += 1;
			coll.rotationPending = false;
			collItems.forEach(function (r) { r.wrappedCek = itemWraps[r.itemId]; });
			await refreshCollectionMembers(coll);
			renderList();
			announce(S('Shared vault key rotated.'));
		} finally {
			state.rotating.delete(collectionId);
		}
	}


	/* ---------- collections UI: list/create/manage/share (VC-10) ---------- */
	function directorySearch(kind) {
		return function (term) {
			return api('/directory/' + kind + '?search=' + encodeURIComponent(term)).then(function (res) {
				var rows = (kind === 'users' ? res.users : res.groups) || [];
				return rows.map(function (r) {
					return kind === 'users'
						? { id: r.uid, label: r.displayname + ' (' + r.uid + ')' }
						: { id: r.gid, label: r.displayname };
				});
			});
		};
	}
	function pickerField(id, searchFn, onChange, labelText, initial) {
		var input = el('input', {
			class: 'vc-input', id: id, type: 'search', autocomplete: 'off',
			role: 'combobox', 'aria-expanded': 'false', 'aria-controls': id + '-results',
			'aria-autocomplete': 'list', placeholder: S('Type at least 2 characters')
		});
		var results = el('ul', {
			class: 'vc-picker__results', id: id + '-results', role: 'listbox', hidden: 'hidden'
		});
		var chips = el('div', { class: 'vc-picker__chips', role: 'list' });
		var node = el('div', { class: 'vc-field vc-picker' }, [
			el('label', { class: 'vc-label', 'for': id, text: labelText || S('Add people or groups') }),
			input, results, chips
		]);
		var picker = {
			node: node,
			input: input,
			_ids: (initial || []).map(function (it) { return it.id; }),
			_labels: {},
			_handle: null,
			/* Clear/re-seed the chips through the shared picker handle so
			   _ids/_labels stay in sync via onChange (chips DOM is owned
			   by initPicker — never poke it directly). */
			clearSelection: function () {
				if (picker._handle) picker._handle.clear();
			},
			setSelectedItems: function (items) {
				if (picker._handle) picker._handle.setSelected(items || []);
			},
			init: function () {
				(initial || []).forEach(function (it) { picker._labels[it.id] = it.label; });
				picker._handle = VC.initPicker({
					input: input, results: results, chips: chips, selected: initial || [],
					search: function (term) {
						return searchFn(term).then(function (rows) {
							(rows || []).forEach(function (r) { picker._labels[r.id] = r.label; });
							return rows;
						});
					},
					onChange: function (ids) {
						picker._ids = ids.slice();
						if (onChange) onChange(ids);
					}
				});
				return picker._handle;
			}
		};
		/* Enter in the picker input must never submit the surrounding
		   dialog form (that closed dialogs mid-pick and lost the
		   selection). People-picker contract §5: Enter picks the first
		   result when the list is open. */
		input.addEventListener('keydown', function (ev) {
			if (ev.key !== 'Enter') return;
			ev.preventDefault();
			var first = results.querySelector('.vc-picker__result');
			if (first) {
				first.dispatchEvent(new MouseEvent('mousedown', { bubbles: true, cancelable: true }));
			}
		});
		return picker;
	}
	function chipsIds(picker) {
		return (picker._ids || []).slice();
	}
	/* One "add people" search over users + groups (VC-10): the user thinks
	   "add Anna / add the admins group", not "which of two identical
	   boxes". Ids are namespaced (u:/g:) because a uid can collide with a
	   gid and the shared picker dedupes by id alone; group labels carry
	   their kind so results are distinguishable at a glance. */
	function directorySearchBoth() {
		var searchUsers = directorySearch('users');
		var searchGroups = directorySearch('groups');
		return function (term) {
			return Promise.allSettled([searchUsers(term), searchGroups(term)]).then(function (res) {
				if (res[0].status === 'rejected' && res[1].status === 'rejected') {
					throw res[0].reason;
				}
				var out = [];
				((res[0].status === 'fulfilled' && res[0].value) || []).forEach(function (r) {
					out.push({ id: 'u:' + r.id, label: r.label, kind: 'user' });
				});
				((res[1].status === 'fulfilled' && res[1].value) || []).forEach(function (r) {
					out.push({ id: 'g:' + r.id, label: r.label + ' (' + S('Group') + ')', kind: 'group' });
				});
				return out;
			});
		};
	}
	function splitPeopleIds(ids) {
		var users = [];
		var groups = [];
		(ids || []).forEach(function (id) {
			if (!id) return;
			if (id.indexOf('g:') === 0) groups.push(id.slice(2));
			else if (id.indexOf('u:') === 0) users.push(id.slice(2));
			else users.push(id);
		});
		return { users: users, groups: groups };
	}

	/* ---------- access door (admin only, design-system law) ---------- */
	function openAccessDialog() {
		api('/access').then(function (res) {
			var access = (res && res.access) || {};
			var body = el('div', { class: 'vc-form' });
			var modeFieldset = el('fieldset', { class: 'vc-field' });
			modeFieldset.appendChild(el('legend', { class: 'vc-label', text: S('Who may open VaultCheck') }));
			var openRadio = el('input', { type: 'radio', id: 'vc-access-open', name: 'vc-access-mode', value: 'open' });
			var listedRadio = el('input', { type: 'radio', id: 'vc-access-listed', name: 'vc-access-mode', value: 'listed' });
			(access.mode === 'listed' ? listedRadio : openRadio).checked = true;
			modeFieldset.appendChild(el('label', { class: 'vc-radio', 'for': 'vc-access-open' }, [
				openRadio, el('span', { text: S('Open — everyone can use the app') })
			]));
			modeFieldset.appendChild(el('label', { class: 'vc-radio', 'for': 'vc-access-listed' }, [
				listedRadio, el('span', { text: S('Restricted — only listed people and groups') })
			]));
			body.appendChild(modeFieldset);
			var userPicker = pickerField('vc-access-users', directorySearch('users'), null,
				S('Allowed users'),
				(access.users || []).map(function (u) { return { id: u.uid, label: u.displayname + ' (' + u.uid + ')' }; }));
			var groupPicker = pickerField('vc-access-groups', directorySearch('groups'), null,
				S('Allowed groups'),
				(access.groups || []).map(function (g) { return { id: g.gid, label: g.displayname }; }));
			var adminPicker = pickerField('vc-access-admins', directorySearch('users'), null,
				S('App admins'),
				(access.admins || []).map(function (u) { return { id: u.uid, label: u.displayname + ' (' + u.uid + ')' }; }));
			[userPicker, groupPicker, adminPicker].forEach(function (p) {
				p.init();
				body.appendChild(p.node);
			});
			body.appendChild(el('p', { class: 'vc-auth__hint', text: S('Nextcloud administrators always have access. App admins can also change these settings.') }));
			VC.openDialog({
				title: S('App access'), body: body,
				submitLabel: S('Save'), cancelLabel: S('Cancel'), noDirtyGuard: true,
				onSubmit: async function () {
					await api('/access', { method: 'PUT', json: {
						mode: listedRadio.checked ? 'listed' : 'open',
						users: chipsIds(userPicker),
						groups: chipsIds(groupPicker),
						admins: chipsIds(adminPicker),
					} });
					announce(S('Access settings saved.'));
				}
			});
		}).catch(function (e) { reportError(e); });
	}

	async function createCollectionFlow(name) {
		var ck = await CR.randomBytes(32);
		var nameCt = await collNameEncrypt(name, ck);
		var wrappedCk = await CR.sealToPubkey(ck, state.pubkeyB64);
		var idem = await newItemId();
		var res = await api('/collections', {
			method: 'POST',
			json: { name_ct: nameCt, wrapped_ck: wrappedCk, idempotency_key: idem }
		});
		var entry = (res && res.collection) || {};
		var coll = {
			id: entry.collection_id, nameCt: nameCt, name: name,
			keyVersion: Number(entry.key_version) || 1, rotationPending: false,
			role: 'manager', status: 'active', source: 'direct',
			ck: ck, wrappedCk: wrappedCk, members: undefined, groups: undefined
		};
		state.collections.set(coll.id, coll);
		syncCollectionProjections({ renderList: true });
		return coll;
	}
	function openCollectionsDialog() {
		if (!state.vmk) { announce(errText('session_expired')); return; }
		var body = el('div', {});
		var listBox = el('div', {});
		function renderRows() {
			while (listBox.firstChild) listBox.removeChild(listBox.firstChild);
			if (!state.collections.size) {
				listBox.appendChild(el('p', { class: 'vc-auth__hint', text: S('You do not belong to any shared vault yet.') }));
				return;
			}
			state.collections.forEach(function (coll) {
				var bits = [roleLabelTop(coll.role)];
				if (coll.status === 'pending') bits.push(S('Invitation pending'));
				if (coll.rotationPending) bits.push(S('Key rotation needed'));
				var row = el('div', { class: 'vc-env-row' }, [
					el('span', { class: 'vc-item-row__main' }, [
						el('span', { class: 'vc-item-row__title', text: coll.name || S('Shared vault') }),
						el('span', { class: 'vc-item-row__sub', text: bits.join(' · ') })
					])
				]);
				if (coll.status === 'active' && roleRank(coll.role) >= 3) {
					var mb = el('button', { type: 'button', class: 'vc-btn vc-btn--secondary vc-btn--small', text: S('Manage members') });
					mb.addEventListener('click', function () { openManageDialog(coll.id); });
					row.appendChild(mb);
				}
				if (coll.rotationPending && coll.ck && roleRank(coll.role) >= 3) {
					var rb = el('button', { type: 'button', class: 'vc-btn vc-btn--secondary vc-btn--small', text: S('Rotate shared vault key') });
					rb.addEventListener('click', function () {
						rotateCollection(coll.id).then(renderRows).catch(function (e) { reportError(e); });
					});
					row.appendChild(rb);
				}
				listBox.appendChild(row);
			});
		}
		renderRows();
		var nameF = textField('vc-coll-new-name', S('New vault name'), '');
		var createBtn = el('button', { type: 'button', class: 'vc-btn vc-btn--primary vc-btn--small', text: S('Create vault') });
		createBtn.addEventListener('click', function () {
			var name = nameF.input.value.trim();
			if (!name) { if (VC.markFieldError) VC.markFieldError(nameF.input, S('Item title is required.')); return; }
			createBtn.disabled = true;
			createCollectionFlow(name).then(function (coll) {
				nameF.input.value = '';
				if (collDlg) collDlg.markClean(); // created — nothing pending anymore
				renderRows();
				announce(S('Shared vault created.'));
				openManageDialog(coll.id);
			}).catch(function (e) { reportError(e); }).then(function () { createBtn.disabled = false; });
		});
		body.appendChild(listBox);
		body.appendChild(el('div', { class: 'vc-field' }, [
			el('label', { class: 'vc-label', 'for': 'vc-coll-new-name', text: S('New vault name') }),
			nameF.input
		]));
		body.appendChild(el('div', { class: 'vc-gen-row' }, [createBtn]));
		var collDlg = VC.openDialog({
			title: S('Shared vaults'), body: body,
			hideSubmit: true, cancelLabel: S('Done')
		});
		collDlg.dialog.setAttribute('data-vc-collections-dialog', '1');
		document.addEventListener('vc:collections-changed', renderRows);
		collDlg.dialog.addEventListener('close', function () {
			document.removeEventListener('vc:collections-changed', renderRows);
		});
		/* Done must not drop a typed vault name silently (env-paste
		   defect class): the kernel dirty guard covers any input —
		   keep it only while the name field actually holds a pending
		   name, so row/manage interactions close without prompting. */
		var collForm = collDlg.dialog.querySelector('form');
		if (collForm) {
			collForm.addEventListener('input', function () {
				if (!nameF.input.value.trim()) collDlg.markClean();
			});
		}
	}
	async function openManageDialog(collectionId) {
		var coll = state.collections.get(collectionId);
		if (!coll) return;
		var body = el('div', { class: 'vc-form' });
		var dlgApi = null;

		/* ── Collection name: one inline job. Save is enabled only when the
		   name actually changed to a non-empty value; Enter in the field
		   saves too (it used to submit the dialog form and close unsaved). ── */
		var renameF = textField('vc-coll-rename', S('Shared vault name'), coll.name || '');
		var saveName = el('button', { type: 'button', class: 'vc-btn vc-btn--secondary', text: S('Save name') });
		saveName.disabled = true;
		function renameDirty() {
			return renameF.input.value.trim() !== (coll.name || '');
		}
		function syncSaveName() {
			saveName.disabled = !renameDirty() || !renameF.input.value.trim() || !coll.ck;
		}
		renameF.input.addEventListener('input', function () {
			if (VC.clearFieldError) VC.clearFieldError(renameF.input);
			syncSaveName();
		});
		renameF.input.addEventListener('keydown', function (ev) {
			if (ev.key !== 'Enter') return;
			ev.preventDefault();
			if (!saveName.disabled) saveRename();
		});
		function saveRename() {
			var name = renameF.input.value.trim();
			if (!name) {
				if (VC.markFieldError) VC.markFieldError(renameF.input, S('Shared vault name is required.'));
				renameF.input.focus();
				return Promise.resolve(false);
			}
			if (!coll.ck) { announce(errText('session_expired')); return Promise.resolve(false); }
			saveName.disabled = true;
			saveName.setAttribute('aria-busy', 'true');
			return collNameEncrypt(name, coll.ck).then(function (nameCt) {
				return api('/collections/' + coll.id, { method: 'PUT', json: { name_ct: nameCt } });
			}).then(function () {
				coll.name = name;
				if (dlgApi) dlgApi.markClean(); // saved — nothing pending anymore
				syncCollectionProjections({ renderList: true });
				announce(S('Shared vault renamed.'));
				saveName.removeAttribute('aria-busy');
				syncSaveName();
				return true;
			}).catch(function (e) {
				reportError(e);
				saveName.removeAttribute('aria-busy');
				syncSaveName();
				return false;
			});
		}
		saveName.addEventListener('click', function () { saveRename(); });
		body.appendChild(el('div', { class: 'vc-manage__name-row' }, [renameF.node, saveName]));

		/* ── Members: static section shell (heading + Activity), rows render
		   into the box below it with loading / failed / empty states —
		   never a blank void while the fetch runs. ── */
		var membersBox = el('div', {}); // form-rhythm:ok member rows self-space via .vc-env-row
		membersBox.appendChild(el('p', { class: 'vc-auth__hint', role: 'status', text: S('Loading…') }));
		var activityBtn = el('button', { type: 'button', class: 'vc-btn vc-btn--ghost vc-btn--small', text: S('Activity') });
		activityBtn.addEventListener('click', function () { openAuditDialog(coll); });
		body.appendChild(el('section', { class: 'vc-manage__section', 'aria-labelledby': 'vc-coll-members-title' }, [
			el('div', { class: 'vc-manage__head' }, [
				el('h3', { id: 'vc-coll-members-title', class: 'vc-manage__title', text: S('Members') }),
				activityBtn
			]),
			membersBox
		]));

		/* ── Add people: ONE picker for people and groups, one role, one
		   expiry, one Add button (enabled only once something is picked —
		   never a silent no-op). Chips clear on success; failed picks stay
		   selected so nothing is lost to a transient error. ── */
		var roleSel = el('select', { class: 'vc-select', id: 'vc-coll-add-role' });
		['viewer', 'editor', 'manager'].forEach(function (r) {
			roleSel.appendChild(el('option', { value: r, text: roleLabelTop(r) }));
		});
		var expirySel = el('select', { class: 'vc-select', id: 'vc-coll-add-expiry' });
		[['never', S('Never')], ['2w', S('2 weeks')], ['1m', S('1 month')]].forEach(function (pair) {
			expirySel.appendChild(el('option', { value: pair[0], text: pair[1] }));
		});
		var addHint = el('p', { class: 'vc-field__hint', text: S('Expiry applies to people. Groups stay linked until you unlink them.') });
		addHint.hidden = true;
		var addBtn = el('button', { type: 'button', class: 'vc-btn vc-btn--primary', text: S('Add people') });
		addBtn.disabled = true;
		var peoplePicker = pickerField('vc-coll-add-people', directorySearchBoth(), function (ids) {
			addBtn.disabled = !(ids || []).length;
			addHint.hidden = !(splitPeopleIds(ids).groups.length && expirySel.value !== 'never');
		});
		expirySel.addEventListener('change', function () {
			addHint.hidden = !(splitPeopleIds(chipsIds(peoplePicker)).groups.length && expirySel.value !== 'never');
		});
		addBtn.addEventListener('click', function () {
			var parts = splitPeopleIds(chipsIds(peoplePicker));
			if (!parts.users.length && !parts.groups.length) return;
			var expiresAt = expiryFromPreset(expirySel.value);
			addBtn.disabled = true;
			var jobs = [];
			parts.users.forEach(function (uid) {
				jobs.push({ kind: 'user', id: uid, p: addMemberAndFulfill(coll, uid, roleSel.value, expiresAt) });
			});
			parts.groups.forEach(function (gid) {
				jobs.push({
					kind: 'group', id: gid,
					p: api('/collections/' + coll.id + '/groups', {
						method: 'POST', json: { gid: gid, role: roleSel.value }
					}).then(function () { return fulfillGroupMembers(coll, gid); })
				});
			});
			Promise.allSettled(jobs.map(function (j) { return j.p; })).then(function (results) {
				var addedUser = false;
				var addedGroup = false;
				var firstError = null;
				var remaining = [];
				results.forEach(function (r, i) {
					if (r.status === 'fulfilled') {
						if (jobs[i].kind === 'user') addedUser = true; else addedGroup = true;
					} else {
						if (!firstError) firstError = r.reason;
						remaining.push({ id: (jobs[i].kind === 'group' ? 'g:' : 'u:') + jobs[i].id, label: peoplePicker._labels[(jobs[i].kind === 'group' ? 'g:' : 'u:') + jobs[i].id] || jobs[i].id });
					}
				});
				if (firstError) reportError(firstError);
				if (addedUser) announce(S('Member added.'));
				if (addedGroup) announce(S('Group linked.'));
				peoplePicker.setSelectedItems(remaining);
				renderMembers();
			}).then(function () {
				addBtn.disabled = !(chipsIds(peoplePicker) || []).length;
			});
		});
		body.appendChild(el('div', { class: 'vc-manage__section' }, [
			peoplePicker.node,
			el('div', { class: 'vc-field-row vc-manage__addrow' }, [
				el('div', { class: 'vc-field' }, [
					el('label', { class: 'vc-label', 'for': 'vc-coll-add-role', text: S('Role') }), roleSel
				]),
				el('div', { class: 'vc-field' }, [
					el('label', { class: 'vc-label', 'for': 'vc-coll-add-expiry', text: S('Access expires') }), expirySel
				]),
				addBtn
			]),
			addHint
		]));
		/* ── Danger zone: separated from the everyday jobs above. ── */
		var deleteBtn = el('button', { type: 'button', class: 'vc-btn vc-btn--danger', text: S('Delete shared vault') });
		deleteBtn.addEventListener('click', function () {
			VC.confirmDialog(S('Delete this shared vault?'),
				S('All items in this shared vault will be removed for everyone. This cannot be undone.'),
				{ confirmLabel: S('Delete shared vault'), danger: true }).then(function (ok) {
				if (!ok) return null;
				return api('/collections/' + coll.id, { method: 'DELETE' });
			}).then(function (res) {
				if (!res) return;
				if (coll.ck) CR.wipe(coll.ck);
				state.collections.delete(coll.id);
				state.items.forEach(function (r, id) { if (r.collectionId === coll.id) state.items.delete(id); });
				if (state.selectedId && !state.items.has(state.selectedId)) renderDetailPlaceholder();
				syncCollectionProjections({ renderList: true });
				announce(S('Shared vault deleted.'));
				/* close this dialog — leaving it open on a deleted
				   collection strands every control in it */
				if (dlgApi) dlgApi.close();
				focusAfterCollectionDelete();
			}).catch(function (e) { reportError(e); });
		});
		body.appendChild(el('div', { class: 'vc-manage__danger' }, [
			el('p', { class: 'vc-field__hint', text: S('All items in this shared vault will be removed for everyone. This cannot be undone.') }),
			deleteBtn
		]));

		function roleSelectFor(currentRole, ariaName, apply) {
			var roleSelect = el('select', { class: 'vc-select', 'aria-label': Sf('Role for %s', [ariaName]) });
			['viewer', 'editor', 'manager'].forEach(function (r) {
				roleSelect.appendChild(el('option', { value: r, text: roleLabelTop(r) }));
			});
			roleSelect.value = currentRole;
			roleSelect.addEventListener('change', function () {
				roleSelect.disabled = true;
				apply(roleSelect.value).then(function () {
					announce(S('Role updated.'));
					renderMembers();
				}).catch(function (e) { reportError(e); renderMembers(); });
			});
			return roleSelect;
		}
		async function renderMembers() {
			await refreshCollectionMembers(coll);
			while (membersBox.firstChild) membersBox.removeChild(membersBox.firstChild);
			if (coll.membersLoadFailed) {
				var retry = el('button', { type: 'button', class: 'vc-btn vc-btn--secondary vc-btn--small', text: S('Try again') });
				retry.addEventListener('click', function () { renderMembers(); });
				membersBox.appendChild(el('p', { class: 'vc-auth__hint', text: S('Could not load members.') }));
				membersBox.appendChild(retry);
				return;
			}
			var members = coll.members || [];
			var groups = coll.groups || [];
			if (!members.length && !groups.length) {
				membersBox.appendChild(el('p', { class: 'vc-auth__hint', text: S('No members yet.') }));
				return;
			}
			members.forEach(function (m) {
				var bits = [roleLabelTop(m.effective_role || m.role)];
				if (m.status === 'pending') {
					bits.push(!m.has_wrap ? S('Waiting for key handover') : S('Invitation pending'));
				} else {
					bits.push(S('Active'));
				}
				if (m.source === 'group') bits.push(S('Group'));
				if (m.expires_at) bits.push(S('Expires') + ': ' + fmtDateTime(m.expires_at));
				var row = el('div', { class: 'vc-env-row vc-manage__row' });
				row.appendChild(el('span', { class: 'vc-item-row__main' }, [
					el('span', { class: 'vc-item-row__title', text: m.display_name + ' (' + m.uid + ')' }),
					el('span', { class: 'vc-item-row__sub', text: bits.join(' · ') })
				]));
				row.appendChild(roleSelectFor(m.role, m.display_name, function (role) {
					return api('/collections/' + coll.id + '/members/' + encodeURIComponent(m.uid), {
						method: 'PUT', json: { role: role }
					});
				}));
				var removeBtn = el('button', { type: 'button', class: 'vc-btn vc-btn--danger', text: S('Remove') });
				removeBtn.addEventListener('click', function () {
					VC.confirmDialog(S('Remove member?'), Sf('Remove %s from this shared vault?', [m.display_name]) + ' ' + S('They keep whatever they could already read. The shared vault key will be rotated so they cannot read new changes.'),
						{ confirmLabel: S('Remove'), danger: true }).then(function (ok) {
						if (!ok) return null;
						return api('/collections/' + coll.id + '/members/' + encodeURIComponent(m.uid), { method: 'DELETE' });
					}).then(function (res) {
						if (!res) return;
						announce(S('Member removed.'));
						return loadItems().then(renderMembers);
					}).catch(function (e) { reportError(e); });
				});
				row.appendChild(removeBtn);
				membersBox.appendChild(row);
			});
			groups.forEach(function (g) {
				var row = el('div', { class: 'vc-env-row vc-manage__row' });
				row.appendChild(el('span', { class: 'vc-item-row__main' }, [
					el('span', { class: 'vc-item-row__title', text: g.gid }),
					el('span', { class: 'vc-item-row__sub', text: S('Group') + ' · ' + roleLabelTop(g.role) })
				]));
				row.appendChild(roleSelectFor(g.role, g.gid, function (role) {
					return api('/collections/' + coll.id + '/groups', {
						method: 'POST', json: { gid: g.gid, role: role }
					});
				}));
				var unlink = el('button', { type: 'button', class: 'vc-btn vc-btn--danger', text: S('Unlink group') });
				unlink.addEventListener('click', function () {
					api('/collections/' + coll.id + '/groups/' + encodeURIComponent(g.gid), { method: 'DELETE' })
						.then(function () { announce(S('Group unlinked.')); return loadItems().then(renderMembers); })
						.catch(function (e) { reportError(e); });
				});
				row.appendChild(unlink);
				membersBox.appendChild(row);
			});
		}
		peoplePicker.init();
		renderMembers();
		/* Single exit: rename is saved by its own "Save name" button (or
		   Enter), so a Done that secretly also-saves just duplicates the
		   close — one obvious Close, matching the one-exit dialog rule. */
		dlgApi = VC.openDialog({
			title: S('Manage shared vault'), body: body,
			hideSubmit: true, cancelLabel: S('Close'), wide: true
		});
		/* Close must not drop a typed rename silently ("never closes
		   unsaved", 20261214): the kernel dirty guard covers any
		   input — reset it for everything that isn't a pending rename
		   (picker searches, role/expiry selects). */
		var mgForm = dlgApi.dialog.querySelector('form');
		if (mgForm) {
			mgForm.addEventListener('input', function () {
				if (!renameDirty()) dlgApi.markClean();
			});
		}
	}

	function expiryFromPreset(preset) {
		var now = Date.now();
		if (preset === '2w') return new Date(now + 14 * 24 * 3600 * 1000).toISOString();
		if (preset === '1m') return new Date(now + 30 * 24 * 3600 * 1000).toISOString();
		return null;
	}
	async function addMemberAndFulfill(coll, uid, role, expiresAt) {
		var payload = { uid: uid, role: role };
		if (expiresAt) payload.expires_at = expiresAt;
		await api('/collections/' + coll.id + '/members', {
			method: 'POST', json: payload
		});
		if (coll.ck) {
			try { await fulfillWrapFor(coll, uid); }
			catch (e) { /* no pubkey yet — stays pending until they join */ }
		}
	}
	async function fulfillGroupMembers(coll, gid) {
		if (!coll.ck) return;
		var res = await api('/directory/groups/' + encodeURIComponent(gid) + '/members');
		var users = (res && res.users) || [];
		for (var u of users) {
			try { await fulfillWrapFor(coll, u.uid); } catch (e) { /* pending stays */ }
		}
	}


	function auditActionLabel(action) {
		switch (action) {
			case 'coll_create': return S('Shared vault created');
			case 'coll_rename': return S('Shared vault renamed');
			case 'coll_delete': return S('Shared vault deleted');
			case 'member_add': return S('Member added');
			case 'member_remove': return S('Member removed');
			case 'member_role': return S('Role updated');
			case 'member_ack': return S('Invitation accepted');
			case 'wrap_fulfilled': return S('Key handover completed');
			case 'wrap_revoked': return S('Key access revoked');
			case 'key_rotated': return S('Shared vault key rotated');
			case 'coll_group_link': return S('Group linked');
			case 'coll_group_unlink': return S('Group unlinked');
			default: return S('Shared vault activity');
		}
	}
	function openAuditDialog(coll) {
		var body = el('div', {});
		VC.openDialog({
			title: S('Activity'), body: body,
			hideSubmit: true, cancelLabel: S('Close'), noDirtyGuard: true, wide: true
		});
		api('/collections/' + coll.id + '/audit').then(function (res) {
			var rows = (res && res.activity) || [];
			while (body.firstChild) body.removeChild(body.firstChild);
			if (!rows.length) {
				body.appendChild(el('p', { class: 'vc-auth__hint', text: S('No activity yet.') }));
				return;
			}
			rows.forEach(function (row) {
				var sub = [row.actor_uid || '', row.created_at ? fmtDateTime(row.created_at) : '']
					.filter(Boolean).join(' · ');
				body.appendChild(el('div', { class: 'vc-env-row' }, [
					el('span', { class: 'vc-item-row__main' }, [
						el('span', { class: 'vc-item-row__title', text: auditActionLabel(row.action) }),
						el('span', { class: 'vc-item-row__sub', text: sub })
					])
				]));
			});
		}).catch(function (e) { reportError(e); });
	}
	/* ---------- quick share (VC-10) + history (VC-15) ---------- */
	function openShareDialog(rec) {
		if (!state.vmk || rec.collectionId) return;
		var p = plainOf(rec) || {};
		var body = el('div', { class: 'vc-form' });
		var collSel = el('select', { class: 'vc-select', id: 'vc-share-coll' });
		collSel.appendChild(el('option', { value: '', text: S('New shared vault') }));
		state.collections.forEach(function (c) {
			if (c.status === 'active' && c.ck && roleRank(c.role) >= 2) {
				collSel.appendChild(el('option', {
					value: String(c.id), text: c.name || S('Shared vault')
				}));
			}
		});
		body.appendChild(el('div', { class: 'vc-field' }, [
			el('label', { class: 'vc-label', 'for': 'vc-share-coll', text: S('Share into') }), collSel
		]));
		var shareNameF = textField('vc-share-new-name', S('New vault name'), p.title || S('Shared vault'));
		var shareNameField = shareNameF.node;
		body.appendChild(shareNameField);
		function syncShareNameField() {
			shareNameField.hidden = !!collSel.value;
			if (collSel.value && VC.clearFieldError) VC.clearFieldError(shareNameF.input);
		}
		shareNameF.input.addEventListener('input', function () {
			if (VC.clearFieldError) VC.clearFieldError(shareNameF.input);
		});
		var gainersLive = el('p', { class: 'vc-auth__hint', role: 'status', text: '' });
		var liveMemberLabels = [];
		function memberLabel(m) {
			return m.display_name + ' (' + m.uid + ')';
		}
		function mergeNames(base, extra) {
			var out = base.slice();
			var seen = {};
			out.forEach(function (n) { seen[n] = true; });
			extra.forEach(function (n) {
				if (!seen[n]) { seen[n] = true; out.push(n); }
			});
			return out;
		}
		function pickedGainerNames() {
			var names = [];
			var seen = {};
			(peoplePicker._ids || []).forEach(function (id) {
				var label = peoplePicker._labels[id] || id;
				if (!seen[label]) { seen[label] = true; names.push(label); }
			});
			return names;
		}
		function refreshGainersLive() {
			var names = pickedGainerNames();
			if (collSel.value && liveMemberLabels.length) {
				names = mergeNames(liveMemberLabels, names);
			}
			gainersLive.textContent = names.length
				? Sf('%s will be able to read this item.', [names.join(', ')]) : '';
		}
		var memberLoadSeq = 0;
		function loadLiveMembers() {
			var seq = ++memberLoadSeq;
			liveMemberLabels = [];
			syncShareNameField();
			refreshGainersLive();
			if (!collSel.value) return;
			var coll = state.collections.get(Number(collSel.value));
			if (!coll) return;
			function apply() {
				liveMemberLabels = (coll.members || [])
					.filter(function (m) { return m.status !== 'removed'; })
					.map(memberLabel);
				if (seq === memberLoadSeq) refreshGainersLive();
			}
			/* If members were already cached (e.g. loaded on unlock),
			   show them instantly, then refresh in the background. */
			if (Array.isArray(coll.members)) apply();
			refreshCollectionMembers(coll).then(apply);
		}
		collSel.addEventListener('change', loadLiveMembers);
		/* One picker for people and groups (group labels carry "(Group)") —
		   the share job is "pick who", not "choose a box first". */
		var peoplePicker = pickerField('vc-share-people', directorySearchBoth(), refreshGainersLive);
		body.appendChild(peoplePicker.node);
		var moveRadio = el('input', { type: 'radio', name: 'vc-share-action', value: 'move', id: 'vc-share-move' });
		moveRadio.checked = true;
		var copyRadio = el('input', { type: 'radio', name: 'vc-share-action', value: 'copy', id: 'vc-share-copy' });
		body.appendChild(el('div', { class: 'vc-field' }, [
			el('label', { 'for': 'vc-share-move' }, [moveRadio, document.createTextNode(' ' + S('Move item (remove from My Vault)'))]),
			el('label', { 'for': 'vc-share-copy' }, [copyRadio, document.createTextNode(' ' + S('Copy item (keep my copy)'))])
		]));
		body.appendChild(gainersLive);
		peoplePicker.init();
		VC.openDialog({
			title: S('Share item'), body: body,
			/* No wide (20261215): four controls do not need 52rem. */
			submitLabel: S('Share'), cancelLabel: S('Cancel'),
			onSubmit: async function () {
				var plain = plainOf(rec);
				if (!plain) fail('decrypt_failed');
				var action = copyRadio.checked ? 'copy' : 'move';
				// Explicit confirm naming every person who gains access
				// (VC-10/OC-2): picked users/groups plus, for an existing
				// collection, its current members who can now read this item.
				var gainers = pickedGainerNames();
				if (collSel.value) {
					var existingColl = state.collections.get(Number(collSel.value));
					if (existingColl) {
						await refreshCollectionMembers(existingColl);
						liveMemberLabels = (existingColl.members || [])
							.filter(function (m) { return m.status !== 'removed'; })
							.map(memberLabel);
						refreshGainersLive();
						(existingColl.members || []).forEach(function (m) {
							if (m.status !== 'removed') {
								var label = memberLabel(m);
								if (gainers.indexOf(label) === -1 && gainers.indexOf(m.display_name) === -1) {
									gainers.push(label);
								}
							}
						});
					}
				}
				if (!gainers.length) {
					announce(S('Add at least one person or group.'));
					return false;
				}
				var confirmMsg = Sf('%s will be able to read this item.', [gainers.join(', ')]);
				if (action === 'move') confirmMsg += ' ' + S('Moving removes your personal copy.');
				var confirmed = await VC.confirmDialog(S('Share item'), confirmMsg,
					{ confirmLabel: S('Share'), danger: false });
				if (!confirmed) return false;
				var coll;
				if (collSel.value) {
					coll = state.collections.get(Number(collSel.value));
				} else {
					var newShareName = shareNameF.input.value.trim();
					if (!newShareName) {
						if (VC.markFieldError) VC.markFieldError(shareNameF.input, S('Shared vault name is required.'));
						shareNameF.input.focus();
						return false;
					}
					coll = await createCollectionFlow(newShareName);
				}
				if (!coll || !coll.ck) fail('session_expired');
				await refreshCollectionMembers(coll);
				var existing = {};
				(coll.members || []).forEach(function (m) { existing[m.uid] = m; });
				var shareParts = splitPeopleIds(peoplePicker._ids || []);
				for (var uid of shareParts.users) {
					if (!existing[uid]) {
						await addMemberAndFulfill(coll, uid, 'viewer');
					} else if (existing[uid].status === 'pending' && !existing[uid].has_wrap) {
						try { await fulfillWrapFor(coll, uid); } catch (e) { /* pending until pubkey */ }
					}
				}
				for (var gid of shareParts.groups) {
					await api('/collections/' + coll.id + '/groups', {
						method: 'POST', json: { gid: gid, role: 'viewer' }
					});
					await fulfillGroupMembers(coll, gid);
				}
				if (action === 'move') {
					var newVersion = rec.version + 1;
					var enc = await CR.encryptItem(JSON.stringify(plain), coll.ck, rec.itemId, newVersion);
					await api('/items/' + encodeURIComponent(rec.itemId), {
						method: 'PUT',
						json: {
							base_version: rec.version, collection_id: coll.id,
							ciphertext: enc.ciphertext, wrapped_cek: enc.wrappedCek
						}
					});
					rec.collectionId = coll.id;
					rec.version = newVersion;
					rec.ciphertext = enc.ciphertext;
					rec.wrappedCek = enc.wrappedCek;
				} else {
					var copyId = await newItemId();
					var enc2 = await CR.encryptItem(JSON.stringify(plain), coll.ck, copyId, 1);
					var created = await api('/items', {
						method: 'POST',
						json: { item_id: copyId, collection_id: coll.id, ciphertext: enc2.ciphertext, wrapped_cek: enc2.wrappedCek }
					});
					var saved = (created && created.item) || created;
					state.items.set(copyId, {
						itemId: copyId, collectionId: coll.id,
						version: Number(saved.version) || 1,
						ciphertext: enc2.ciphertext, wrappedCek: enc2.wrappedCek,
						createdAt: saved.created_at || null, updatedAt: saved.updated_at || null,
						plain: plain
					});
				}
				await loadItems();
				announce(S('Item shared.'));
			}
		});
	}
	function openHistoryDialog(rec) {
		var body = el('div', {});
		VC.openDialog({
			title: S('Item history'), body: body,
			hideSubmit: true, cancelLabel: S('Close'), noDirtyGuard: true, wide: true
		});
		var zoneKey = zoneKeyOf(rec);
		var coll = rec.collectionId ? state.collections.get(rec.collectionId) : null;
		var canEdit = !!zoneKey && (!coll || roleRank(coll.role) >= 2);
		api('/items/' + encodeURIComponent(rec.itemId) + '/revisions').then(async function (res) {
			var revs = (res && res.revisions) || [];
			while (body.firstChild) body.removeChild(body.firstChild);
			if (!revs.length) {
				body.appendChild(el('p', { class: 'vc-auth__hint', text: S('No earlier versions.') }));
				return;
			}
			for (var rev of revs) {
				var titleText = Sf('Version %s', [String(rev.version)])
					+ (rev.saved_at ? ' · ' + fmtDateTime(rev.saved_at) : '');
				var plainText = null;
				if (zoneKey) {
					try {
						var text = await CR.decryptItem(rev.ciphertext, rev.wrapped_cek, zoneKey, rec.itemId, rev.version);
						plainText = text ? JSON.parse(text) : null;
					} catch (e) { plainText = null; }
				}
				var label = plainText ? String(plainText.title || '') : errText('decrypt_failed');
				var row = el('div', { class: 'vc-env-row' }, [
					el('span', { class: 'vc-item-row__main' }, [
						el('span', { class: 'vc-item-row__title', text: titleText }),
						el('span', { class: 'vc-item-row__sub', text: label })
					])
				]);
				if (canEdit && plainText) {
					var restoreBtn = el('button', {
						type: 'button', class: 'vc-btn vc-btn--secondary vc-btn--small', text: S('Restore')
					});
					(function (capturedPlain) {
						restoreBtn.addEventListener('click', function () {
							restoreRevision(rec, capturedPlain, rev).catch(function (e) { reportError(e); });
						});
					})(plainText);
					row.appendChild(restoreBtn);
				}
				body.appendChild(row);
			}
		}).catch(function (e) { reportError(e); });
	}
	async function restoreRevision(rec, plain, rev) {
		var ok = await VC.confirmDialog(Sf('Restore version %s?', [String(rev.version)]),
			S('The current version will be replaced by this earlier version. The current version stays in the history.'),
			{ confirmLabel: S('Restore'), danger: false });
		if (!ok) return;
		var zoneKey = zoneKeyOf(rec);
		if (!zoneKey) fail('session_expired');
		var newVersion = rec.version + 1;
		var enc = await CR.encryptItem(JSON.stringify(plain), zoneKey, rec.itemId, newVersion);
		await api('/items/' + encodeURIComponent(rec.itemId), {
			method: 'PUT',
			json: { base_version: rec.version, ciphertext: enc.ciphertext, wrapped_cek: enc.wrappedCek }
		});
		rec.version = newVersion;
		rec.ciphertext = enc.ciphertext;
		rec.wrappedCek = enc.wrappedCek;
		rec.plain = plain;
		renderList();
		selectItem(rec.itemId, state.lastRowEl);
		announce(S('Version restored.'));
	}

	/* ---------- page actions / lock / idle ---------- */
	function refreshPageActions() {
		if (!VC || !VC.pageActions) return;
		var vaultEl = $('vc-vault');
		var unlocked = !!state.vmk && vaultEl && !vaultEl.hidden;
		var defs = [];
		if (unlocked) {
			// The primary CTA must always exist — an empty vault is exactly
			// where "New item" matters most (no dead ends).
			defs.push({ id: 'vc-page-new', label: S('New item'), primary: true, onClick: function () { openNewItem(); } });
			// AIM-04: migration is a secondary journey next to item creation.
			defs.push({ id: 'vc-page-import', label: S('Import from authenticator app'), onClick: function () { openImportDialog(); } });
		}
		if (unlocked) {
			defs.push({ id: 'vc-page-lock', label: S('Lock vault'), onClick: function () { lockVault('manual'); } });
		}
		VC.pageActions(defs);
		syncFilterPanel();
	}

	/* ---------- filter panel + type pills + summary (Recipes A+B) ---------- */
	var typePills = null;
	function setTypeFilter(value) {
		var val = value || '';
		state.filter.type = val;
		if (typePills) typePills.select(val);
		if (state.vmk) renderList();
	}
	function syncFilterPanel() {
		var panel = $('vc-filter-panel');
		var show = state.items.size > 0 || currentFilterHasValues();
		if (panel) panel.hidden = !show;
		/* No panel-level Clear: the chips' "Clear all" is the single
		   clear-everything owner (vaults-first slice, §12.2). */
	}
	function syncSearchClearBtn() {
		var btn = $('vc-filter-q-clear');
		var q = $('vc-filter-q');
		if (btn && q) btn.hidden = !q.value;
	}
	function renderFilterSummary() {
		var box = $('vc-filter-summary');
		if (!box) return;
		box.innerHTML = '';
		var f = state.filter;
		function chip(label, value, onRemove) {
			var text = value ? label + ': ' + value : label;
			var btn = el('button', {
				type: 'button', class: 'vc-chip vc-chip--filter',
				'aria-label': S('Remove filter') + ' ' + text, text: text + ' \u00d7'
			});
			btn.addEventListener('click', onRemove);
			return btn;
		}
		function selectText(id, value) {
			var s = $(id);
			if (!s) return value;
			for (var i = 0; i < s.options.length; i++) {
				if (s.options[i].value === value) return s.options[i].textContent.trim();
			}
			return value;
		}
		function clearSelect(id, key) {
			var s = $(id);
			if (s) s.value = '';
			state.filter[key] = '';
			renderList();
		}
		var chips = [];
		if (f.q) chips.push(chip(S('Search items'), f.q, function () {
			var q = $('vc-filter-q');
			if (q) q.value = '';
			state.filter.q = '';
			renderList();
		}));
		if (f.type) chips.push(chip(S('Type'), typeLabel(f.type), function () { setTypeFilter(''); }));
		if (f.folder) chips.push(chip(S('Folder'), selectText('vc-filter-folder', f.folder), function () { clearSelect('vc-filter-folder', 'folder'); }));
		if (f.tag) chips.push(chip(S('Tag'), selectText('vc-filter-tag', f.tag), function () { clearSelect('vc-filter-tag', 'tag'); }));
		if (f.favorite) chips.push(chip(S('Favorites only'), '', function () {
			var c = $('vc-filter-favorite');
			if (c) c.checked = false;
			state.filter.favorite = false;
			renderList();
		}));
		box.hidden = chips.length === 0;
		if (!chips.length) return;
		box.appendChild(el('span', { class: 'vc-filter-summary__label', text: S('Active filters') + ':' }));
		chips.forEach(function (c) { box.appendChild(c); });
		var clearAll = el('button', {
			type: 'button', class: 'vc-btn vc-btn--ghost vc-btn--small', text: S('Clear all')
		});
		clearAll.addEventListener('click', function () {
			clearFilterControls();
			renderList();
		});
		box.appendChild(clearAll);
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
		var summary = $('vc-filter-summary');
		if (summary) { summary.hidden = true; summary.innerHTML = ''; }
		var sortSel = $('vc-filter-sort');
		if (sortSel) sortSel.value = 'fav';
		syncSearchClearBtn();
		if (typePills) typePills.select('');
		var emptyBtn = $('vc-empty-add');
		if (emptyBtn) emptyBtn.textContent = S('Add item');
		renderDetailPlaceholder();
	}
	function lockVault(reason) {
		sessionWrapClear();
		if (state.editorApi) {
			try { state.editorApi.close(); } catch (e) { /* already closed */ }
			state.editorApi = null;
		}
		clearClipboardTimer();
		wipeClipboardBestEffort();
		if (state.lockTimer) clearTimeout(state.lockTimer);
		if (state.lockTimerWarn) clearTimeout(state.lockTimerWarn);
		if (state.dmsTimer) { clearInterval(state.dmsTimer); state.dmsTimer = null; }
		wipeKeys();
		clearUnlockedDom();
		state.filter = { q: '', folder: '', tag: '', type: '', favorite: false, sort: 'fav' };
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
		if (state.dmsTimer) { clearInterval(state.dmsTimer); state.dmsTimer = null; }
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
			// Number every box and highlight the asked-for one: "Group 4"
			// must point at a visible box, never at a counting exercise.
			// The re-type itself (OC-1) is unchanged — it proves the key
			// was saved; only the guessing is removed.
			state.recoveryGroups.forEach(function (g, i) {
				var num = i + 1;
				var isRequested = i === state.recoveryGroupIndex;
				var box = el('span', {
					class: 'vc-recovery__group' + (isRequested ? ' is-requested' : ''),
					'data-vc-group': String(num)
				}, [
					el('span', { class: 'vc-recovery__group-num', 'aria-hidden': 'true', text: String(num) }),
					el('span', { class: 'vc-sr-only', text: Sf('Group %s', [num]) + ': ' }),
					el('span', { class: 'vc-recovery__group-value', text: g })
				]);
				if (isRequested) {
					box.setAttribute('aria-current', 'true');
					box.appendChild(el('span', { class: 'vc-sr-only', text: ' ' + S('(re-type this group)') }));
				}
				groupsEl.appendChild(box);
			});
			var requestedNum = state.recoveryGroupIndex + 1;
			$('vc-recovery-confirm-label').textContent = Sf('Group %s', [requestedNum]);
			var hintEl = $('vc-recovery-confirm-hint');
			if (hintEl) {
				hintEl.textContent = Sf('Re-type group %s to confirm you saved it. It is the highlighted box above.', [requestedNum]);
			}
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
		var confirmInput = $('vc-recovery-confirm-input');
		confirmInput.removeAttribute('aria-invalid');
		var entered = confirmInput.value.replace(/[\s-]/g, '').toUpperCase();
		var expected = String(state.recoveryGroups[state.recoveryGroupIndex] || '').toUpperCase();
		if (entered !== expected) {
			showFormError('vc-init-recovery-error', Sf('That does not match group %s. Check the highlighted box above and try again.', [state.recoveryGroupIndex + 1]));
			confirmInput.setAttribute('aria-invalid', 'true');
			confirmInput.focus();
			confirmInput.select();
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
	/* Show/hide passphrase toggles for the auth surfaces: a mistyped,
	   invisible passphrase is the #1 unlock dead end — one 44px tap makes
	   it visible, aria-pressed + label track the state for AT users. */
	function bindPassToggle(btnId, inputId) {
		var btn = $(btnId); var input = $(inputId);
		if (!btn || !input) return;
		btn.addEventListener('click', function () {
			var show = input.type === 'password';
			input.type = show ? 'text' : 'password';
			btn.setAttribute('aria-pressed', show ? 'true' : 'false');
			btn.setAttribute('aria-label', show ? S('Hide passphrase') : S('Show passphrase'));
			input.focus();
		});
	}
	function bindCapsLock(inputId, capsId) {
		var input = $(inputId); var caps = $(capsId);
		if (!input || !caps) return;
		function probe(ev) {
			try { caps.hidden = !(ev.getModifierState && ev.getModifierState('CapsLock')); }
			catch (e) { caps.hidden = true; }
		}
		input.addEventListener('keydown', probe);
		input.addEventListener('keyup', probe);
		input.addEventListener('blur', function () { caps.hidden = true; });
	}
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
		state.filter.folder = $('vc-filter-folder').value || '';
		state.filter.tag = $('vc-filter-tag').value || '';
		state.filter.favorite = !!$('vc-filter-favorite').checked;
		var sortSel = $('vc-filter-sort');
		if (sortSel) state.filter.sort = sortSel.value || 'fav';
	}
	function clearFilterControls() {
		$('vc-filter-q').value = '';
		$('vc-filter-folder').value = '';
		$('vc-filter-tag').value = '';
		$('vc-filter-favorite').checked = false;
		/* Sort is not a filter (vaults-first slice): it lives in the
		   list head and survives every clear. */
		syncSearchClearBtn();
		state.filter = { q: '', folder: '', tag: '', type: '', favorite: false, sort: state.filter.sort || 'fav' };
		if (typePills) typePills.select('');
		refreshFilterOptions();
	}

	/* ---------- one-time claim links (VC-12, freezes F13–F15) ---------- */
	function newClaimId() {
		var bytes = new Uint8Array(32);
		crypto.getRandomValues(bytes);
		return Array.from(bytes).map(function (b) { return b.toString(16).padStart(2, '0'); }).join('');
	}
	function claimPassHash(pass) {
		return CR.powHashHex('vaultcheck-claim-pass-v1', pass);
	}
	function claimUrl(claimId, fragment) {
		return window.location.origin + VC.appBase() + '/claim/' + claimId + '#' + fragment;
	}
	/* Bootstrap one-liner shown in the grant dialog: fetch the bundled CLI
	   straight from this instance and start pairing. --server is the
	   instance root (origin + webroot); --app-path covers non-pretty-URL
	   installs where the app lives under /index.php/apps/vaultcheck. */
	function agentSetupCommand() {
		var webroot = (window.OC && OC.getRootPath) ? OC.getRootPath() : '';
		var server = window.location.origin + webroot;
		var appPath = VC.appBase();
		if (webroot && appPath.indexOf(webroot) === 0) {
			appPath = appPath.slice(webroot.length);
		}
		return 'curl -fsSLO ' + server + appPath + '/agent/vaultcheck-agent'
			+ ' && php vaultcheck-agent pair --server ' + server
			+ ' --app-path ' + appPath;
	}
	function claimStatusLabel(status) {
		if (status === 'pending') return S('Waiting');
		if (status === 'landed') return S('Landed');
		if (status === 'expired') return S('Expired');
		return S('Used');
	}
	function ttlSelect(id) {
		var sel = el('select', { class: 'vc-select', id: id });
		[['3600', S('1 hour')], ['21600', S('6 hours')], ['86400', S('24 hours')]]
			.forEach(function (opt) { sel.appendChild(el('option', { value: opt[0], text: opt[1] })); });
		return sel;
	}
	function genPassphrase() {
		var ALPH = 'abcdefghjkmnpqrstuvwxyz23456789'; // unambiguous: no i/l/o/0/1
		return CR.randomBytes(12).then(function (b) {
			var s = '';
			for (var i = 0; i < b.length; i++) s += ALPH[b[i] % ALPH.length];
			return s.slice(0, 4) + '-' + s.slice(4, 8) + '-' + s.slice(8, 12);
		});
	}
	function passGateField(id) {
		var input = el('input', {
			class: 'vc-input', id: id, type: 'text', autocomplete: 'off', spellcheck: 'false'
		});
		genPassphrase().then(function (p) { if (!input.value) input.value = p; });
		var noPass = el('input', { type: 'checkbox', id: id + '-none' });
		var warn = el('p', { class: 'vc-callout vc-callout--warning', text: S('Anyone who gets the link can open it before the person you meant.') });
		warn.style.display = 'none';
		noPass.addEventListener('change', function () {
			input.disabled = noPass.checked;
			warn.style.display = noPass.checked ? '' : 'none';
		});
		return el('div', { class: 'vc-field' }, [
			el('label', { class: 'vc-label', 'for': id, text: S('Passphrase for the link') }),
			input,
			el('p', { class: 'vc-auth__hint', text: S('Share the passphrase through a different channel than the link.') }),
			el('div', { class: 'vc-field vc-switch-field' }, [
				el('label', { 'for': id + '-none' }, [noPass, document.createTextNode(' ' + S('Send without a passphrase (not recommended)'))])
			]),
			warn
		]);
	}
	/* Returns the passphrase used (or null when explicitly waived) so the
	   caller can display it in the link dialog. */
	async function applyPassGate(params, id) {
		var noPass = $(id + '-none');
		if (noPass && noPass.checked) {
			params.no_passphrase = true;
			return null;
		}
		var pass = $(id).value.trim();
		if (!pass) fail('validation_failed');
		params.claim_pass_hash = await claimPassHash(pass);
		return pass;
	}
	function showClaimLink(url, pass) {
		var input = el('input', {
			class: 'vc-input', type: 'text', readonly: 'readonly',
			'aria-label': S('One-time link')
		});
		input.value = url;
		var copy = el('button', {
			type: 'button', class: 'vc-btn vc-btn--secondary vc-btn--small', text: S('Copy link')
		});
		copy.addEventListener('click', function () {
			copyText(url, 'Link copied.').catch(function (e) { reportError(e); });
		});
		var children = [
			el('p', { class: 'vc-dialog__text', text: S('Anyone with this link can open it once. After that it stops working.') }),
			el('div', { class: 'vc-copy-row' }, [input, copy])
		];
		/* AIM-13 (client-side, documented deviation): the claim URL's
		   fragment never reaches the server, so a server-rendered QR could
		   not contain the exact link. The QR is drawn here from the same
		   string the input holds, on demand, and the URL stays as text. */
		var qrBox = el('div', { class: 'vc-claim-qr', id: 'vc-claim-qr' });
		var qrBtn = el('button', {
			type: 'button', class: 'vc-btn vc-btn--secondary vc-btn--small',
			text: S('Show QR'), 'aria-expanded': 'false', 'aria-controls': 'vc-claim-qr'
		});
		var qrShown = false;
		qrBtn.addEventListener('click', function () {
			qrShown = !qrShown;
			qrBtn.textContent = qrShown ? S('Hide QR') : S('Show QR');
			qrBtn.setAttribute('aria-expanded', qrShown ? 'true' : 'false');
			if (qrShown) renderClaimQr(url, qrBox);
			else clearClaimQr(qrBox);
		});
		children.push(el('div', { class: 'vc-gen-row' }, [qrBtn]));
		children.push(qrBox);
		if (pass) {
			var passInput = el('input', {
				class: 'vc-input', type: 'text', readonly: 'readonly',
				'aria-label': S('Passphrase')
			});
			passInput.value = pass;
			var passCopy = el('button', {
				type: 'button', class: 'vc-btn vc-btn--secondary vc-btn--small', text: S('Copy passphrase')
			});
			passCopy.addEventListener('click', function () {
				copyText(pass, 'Passphrase copied.').catch(function (e) { reportError(e); });
			});
			children.push(el('div', { class: 'vc-copy-row' }, [passInput, passCopy]));
			children.push(el('p', { class: 'vc-callout vc-callout--warning', text: S('Share the passphrase through a different channel than the link.') }));
		}
		children.push(el('p', { class: 'vc-callout vc-callout--warning', text: S('Send the whole link — including the part after #. Without it, the secret cannot be opened.') }));
		var dlgApi = VC.openDialog({
			title: S('Link ready'), noDirtyGuard: true,
			body: el('div', { class: 'vc-form' }, children),
			hideSubmit: true, cancelLabel: S('Done')
		});
		dlgApi.dialog.addEventListener('close', function () { clearClaimQr(qrBox); });
	}
	async function createClaim(params, fragment, pass) {
		var claimId = newClaimId();
		params.claim_id = claimId;
		params.idempotency_key = claimId;
		await api('/claims', { method: 'POST', json: params });
		showClaimLink(claimUrl(claimId, fragment), pass);
	}
	function openClaimLinkDialog(rec) {
		if (!state.vmk) return;
		var ttl = ttlSelect('vc-claim-ttl');
		var body = el('div', { class: 'vc-form' }, [
			el('p', { class: 'vc-dialog__text', text: S('Create a one-time link to this item. Whoever opens it sees the secret once.') }),
			el('div', { class: 'vc-field' }, [
				el('label', { class: 'vc-label', 'for': 'vc-claim-ttl', text: S('Link lifetime') }), ttl
			]),
			passGateField('vc-claim-pass')
		]);
		VC.openDialog({
			title: S('Share via link'), body: body,
			submitLabel: S('Create link'), cancelLabel: S('Cancel'),
			onSubmit: async function () {
				var zoneKey = zoneKeyOf(rec);
				if (!zoneKey) fail('session_expired');
				var cek = await CR.unwrapItemCek(rec.wrappedCek, zoneKey, rec.itemId, rec.version);
				if (!cek) fail('decrypt_failed');
				var secret = await CR.toB64Url(await CR.randomBytes(32));
				var sealedCek = await CR.sealClaimCek(cek, secret);
				CR.wipe(cek);
				var params = {
					mode: 'send', payload_kind: 'item', item_id: rec.itemId,
					sealed_cek: sealedCek, ttl: Number(ttl.value)
				};
				var pass = await applyPassGate(params, 'vc-claim-pass');
				await createClaim(params, secret, pass);
			}
		});
	}
	function openFreeLinkDialog() {
		var kind = el('select', { class: 'vc-select', id: 'vc-free-kind' });
		kind.appendChild(el('option', { value: 'text', text: S('Text') }));
		kind.appendChild(el('option', { value: 'file', text: S('File (up to 2 MB)') }));
		var textArea = el('textarea', {
			class: 'vc-textarea', id: 'vc-free-text', rows: '4', autocomplete: 'off',
			required: 'required'
		});
		var textFieldWrap = el('div', { class: 'vc-field' }, [
			el('label', { class: 'vc-label', 'for': 'vc-free-text', text: S('Text to share') }), textArea
		]);
		var fileInput = el('input', { class: 'vc-input', id: 'vc-free-file', type: 'file' });
		var fileFieldWrap = el('div', { class: 'vc-field', hidden: 'hidden' }, [
			el('label', { class: 'vc-label', 'for': 'vc-free-file', text: S('File (up to 2 MB)') }), fileInput
		]);
		kind.addEventListener('change', function () {
			var isFile = kind.value === 'file';
			textFieldWrap.hidden = isFile;
			fileFieldWrap.hidden = !isFile;
			textArea.required = !isFile;
			fileInput.required = isFile;
		});
		var ttl = ttlSelect('vc-free-ttl');
		var body = el('div', { class: 'vc-form' }, [
			el('div', { class: 'vc-field' }, [
				el('label', { class: 'vc-label', 'for': 'vc-free-kind', text: S('What are you sharing?') }), kind
			]),
			textFieldWrap, fileFieldWrap,
			el('div', { class: 'vc-field' }, [
				el('label', { class: 'vc-label', 'for': 'vc-free-ttl', text: S('Link lifetime') }), ttl
			]),
			passGateField('vc-free-pass')
		]);
		VC.openDialog({
			title: S('Share via link'), body: body,
			submitLabel: S('Create link'), cancelLabel: S('Cancel'),
			onSubmit: async function () {
				var isFile = kind.value === 'file';
				var bytes;
				if (isFile) {
					var f = fileInput.files && fileInput.files[0];
					if (!f) fail('validation_failed');
					if (f.size > 2 * 1024 * 1024) fail('item_too_large');
					var buf = new Uint8Array(await f.arrayBuffer());
					bytes = CR.utf8(JSON.stringify({ file_name: f.name, data_b64: await CR.toB64(buf) }));
				} else {
					if (!textArea.value) fail('validation_failed');
					bytes = CR.utf8(textArea.value);
				}
				var secret = await CR.toB64Url(await CR.randomBytes(32));
				var payload = await CR.createClaimPayload(bytes, secret);
				var params = {
					mode: 'send', payload_kind: isFile ? 'file' : 'text',
					ciphertext: payload.ciphertext, sealed_cek: payload.sealed_cek,
					ttl: Number(ttl.value)
				};
				var pass = await applyPassGate(params, 'vc-free-pass');
				await createClaim(params, secret, pass);
			}
		});
	}
	function openRequestLinkDialog() {
		if (!state.pubkeyB64) return;
		var ttl = ttlSelect('vc-req-ttl');
		var body = el('div', { class: 'vc-form' }, [
			el('p', { class: 'vc-dialog__text', text: S('Create a link someone can use to send you a secret. They encrypt on their device; the server never sees it.') }),
			el('div', { class: 'vc-field' }, [
				el('label', { class: 'vc-label', 'for': 'vc-req-ttl', text: S('Link lifetime') }), ttl
			]),
			passGateField('vc-req-pass')
		]);
		VC.openDialog({
			title: S('Request a secret'), body: body,
			submitLabel: S('Create link'), cancelLabel: S('Cancel'),
			onSubmit: async function () {
				var secret = await CR.toB64Url(await CR.randomBytes(32));
				var params = {
					mode: 'request', sealed_to: state.pubkeyB64, ttl: Number(ttl.value)
				};
				var pass = await applyPassGate(params, 'vc-req-pass');
				var fragment = await CR.requestFragment(secret, state.pubkeyB64);
				await createClaim(params, fragment, pass);
			}
		});
	}
	function claimRowLabel(c) {
		if (c.mode === 'request') return S('Request link');
		if (c.payload_kind === 'item') {
			var rec = c.item_id ? state.items.get(c.item_id) : null;
			var p = plainOf(rec);
			return p && p.title ? p.title : S('Vault item');
		}
		if (c.payload_kind === 'file') return S('File');
		return S('Text');
	}
	function openLinksDialog() {
		var body = el('div', { class: 'vc-form' }, [
			el('p', { class: 'vc-dialog__text', id: 'vc-links-status', role: 'status', text: S('Loading…') }),
			el('div', { class: 'vc-field', id: 'vc-links-inbox', hidden: 'hidden' }),
			el('div', { class: 'vc-field', id: 'vc-links-list' }),
			el('div', { class: 'vc-claim__actions' }, [
				(function () {
					var b = el('button', { type: 'button', class: 'vc-btn vc-btn--primary', text: S('Share text or file') });
					b.addEventListener('click', openFreeLinkDialog);
					return b;
				})(),
				(function () {
					var b = el('button', { type: 'button', class: 'vc-btn vc-btn--secondary', text: S('Request a secret') });
					b.addEventListener('click', openRequestLinkDialog);
					return b;
				})(),
				(function () {
					var b = el('button', { type: 'button', class: 'vc-btn vc-btn--secondary', text: S('Agent access') });
					b.addEventListener('click', openAgentsDialog);
					return b;
				})()
			])
		]);
		VC.openDialog({
			title: S('One-time links'), body: body, wide: true,
			hideSubmit: true, cancelLabel: S('Done'), noDirtyGuard: true,
			onOpen: function (api2) {
				renderLinksPanel(api2).catch(function (e) {
					var st = $('vc-links-status');
					if (st) st.textContent = errText('generic_fallback');
					normalizeError(e);
				});
			}
		});
	}
	async function renderLinksPanel(api2) {
		var listBox = $('vc-links-list');
		var inboxBox = $('vc-links-inbox');
		var status = $('vc-links-status');
		if (!listBox) return;
		var data = await api('/claims');
		var inboxData = await api('/claims/inbox');
		while (listBox.firstChild) listBox.removeChild(listBox.firstChild);
		while (inboxBox.firstChild) inboxBox.removeChild(inboxBox.firstChild);
		var inbox = (inboxData && inboxData.inbox) || [];
		if (inbox.length) {
			inboxBox.hidden = false;
			inboxBox.appendChild(el('h3', { class: 'vc-label', text: S('Received secrets') }));
			inbox.forEach(function (entry) {
				var landBtn = el('button', {
					type: 'button', class: 'vc-btn vc-btn--primary vc-btn--small', text: S('Add to vault')
				});
				landBtn.addEventListener('click', function () {
					landBtn.disabled = true;
					landInboxEntry(entry).then(function () {
						return renderLinksPanel(api2);
					}).catch(function (e) {
						landBtn.disabled = false;
						reportError(e);
					});
				});
				inboxBox.appendChild(el('div', { class: 'vc-secret__row' }, [
					el('span', { class: 'vc-detail-field__value', text: S('Someone sent you a secret') }),
					el('span', { class: 'vc-secret__actions' }, [landBtn])
				]));
			});
		} else {
			inboxBox.hidden = true;
		}
		var claims = (data && data.claims) || [];
		if (!claims.length) {
			listBox.appendChild(el('p', { class: 'vc-dialog__text', text: S('No links yet.') }));
		} else {
			claims.forEach(function (c) {
				var kids = [
					el('span', { class: 'vc-item-row__main' }, [
						el('span', { class: 'vc-item-row__title', text: claimRowLabel(c) }),
						el('span', { class: 'vc-item-row__sub', text: claimStatusLabel(c.status) + ' · ' + S('Expires') + ' ' + fmtDateTime(c.expires_at) })
					])
				];
				if (c.status === 'pending') {
					var revBtn = el('button', {
						type: 'button', class: 'vc-btn vc-btn--danger vc-btn--small', text: S('Revoke')
					});
					revBtn.addEventListener('click', function () {
						revBtn.disabled = true;
						api('/claims/' + encodeURIComponent(String(c.id)), { method: 'DELETE' })
							.then(function () {
								announce(S('Link revoked.'));
								return renderLinksPanel(api2);
							})
							.catch(function (e) { revBtn.disabled = false; reportError(e); });
					});
					kids.push(el('span', { class: 'vc-secret__actions' }, [revBtn]));
				}
				listBox.appendChild(el('div', { class: 'vc-item-row vc-item-row--static' }, kids));
			});
		}
		if (status) status.textContent = '';
	}
	async function landInboxEntry(entry) {
		if (!state.secretKey || !state.pubkeyB64) fail('session_expired');
		var pubBytes = await CR.fromB64(state.pubkeyB64);
		var plain = await CR.unsealFromPubkey(
			entry.submitted_payload, pubBytes, state.secretKey);
		if (!plain) fail('decrypt_failed');
		var item;
		var plainText = await CR.decodeUtf8(plain);
		try { item = JSON.parse(plainText); }
		catch (e) { item = { type: 'note', title: S('Received secret'), body: plainText }; }
		var ok = await VC.confirmDialog(S('Add to vault?'),
			Sf('“%s” arrived through a request link. It will stay marked as received via link until you trust it.', [item.title || S('Secret')]),
			{ confirmLabel: S('Add to vault'), danger: false });
		if (!ok) return;
		item.source = 'request';
		var itemId = await newItemId();
		var enc = await CR.encryptItem(JSON.stringify(item), state.vmk, itemId, 1);
		await api('/items', {
			method: 'POST',
			json: {
				item_id: itemId, ciphertext: enc.ciphertext, wrapped_cek: enc.wrappedCek,
				source: 'request', untrusted: true
			}
		});
		await api('/claims/' + encodeURIComponent(String(entry.id)) + '/landed', {
			method: 'POST', json: { item_id: itemId }
		});
		await loadItems();
		announce(S('Secret added to your vault.'));
	}
	async function trustItem(rec) {
		var ok = await VC.confirmDialog(S('Trust this item?'),
			S('Only trust it if you expected it and it looks right. It will stop being marked as received via link.'),
			{ confirmLabel: S('Trust'), danger: false });
		if (!ok) return;
		try {
			await api('/items/' + encodeURIComponent(rec.itemId) + '/trust', { method: 'POST', json: {} });
			rec.untrusted = false;
			if (rec.plain) rec.plain.source = 'request';
			renderList();
			selectItem(rec.itemId, state.lastRowEl);
			announce(S('Item trusted.'));
		} catch (e) { reportError(e); }
	}

	/* ---------- agent access grants (VC-11) ---------- */
	var AGENT_TTLS = [['3600', '1 hour'], ['28800', '8 hours'], ['86400', '24 hours'], ['604800', '7 days']];
	var AGENT_FIELD_CHOICES = [
		['expose', 'Show value'],
		['inject-only', 'Inject only (never returned as a value)'],
		['deny', 'Do not share']
	];
	function agentStatusLabel(status) {
		if (status === 'pending') return S('Waiting to pair');
		if (status === 'active') return S('Active');
		if (status === 'revoked') return S('Revoked');
		return S('Expired');
	}
	function parseInjectTargetLines(text) {
		var out = [];
		(text || '').split('\n').forEach(function (line) {
			line = line.trim();
			if (!line) return;
			var m = line.match(/^(\S+)\s+(\S+)$/);
			if (!m) fail('validation_failed');
			out.push({ host: m[1], header_param: m[2] });
		});
		return out;
	}
	/**
	 * Grant dialog: paste the pairing code the agent printed, confirm the
	 * fingerprint (TOFU), pick scope fields + TTL. The client builds the
	 * bearer token + sealed package + filtered views — the server only
	 * ever stores hashes and sealed ciphertext.
	 */
	function openAgentGrantDialog(rec) {
		if (!state.vmk) return;
		var plain = plainOf(rec);
		if (!plain) fail('decrypt_failed');
		var codeInput = el('textarea', {
			class: 'vc-textarea', id: 'vc-ag-code', rows: '3', autocomplete: 'off',
			required: 'required', placeholder: 'vcag-pair-1:…'
		});
		var fpRow = el('p', { class: 'vc-dialog__text', id: 'vc-ag-fp', hidden: 'hidden' });
		codeInput.addEventListener('input', function () {
			fpRow.hidden = true;
			fpRow.dataset.pubkey = '';
			CR.parsePairingCode(codeInput.value.trim()).then(function (parsed) {
				if (!parsed) return;
				return CR.pubkeyBase32Short(parsed.pubkeyB64).then(function (fp) {
					fpRow.hidden = false;
					fpRow.dataset.pubkey = parsed.pubkeyB64;
					fpRow.dataset.bootstrap = parsed.bootstrapB64;
					fpRow.textContent = S('Agent fingerprint') + ': ' + fp;
				});
			});
		});
		var labelInput = el('input', {
			class: 'vc-input', id: 'vc-ag-label', type: 'text', required: 'required',
			maxlength: '190', placeholder: S('e.g. Browser assistant on my laptop')
		});
		var ttl = el('select', { class: 'vc-select', id: 'vc-ag-ttl' });
		AGENT_TTLS.forEach(function (opt) {
			ttl.appendChild(el('option', { value: opt[0], text: S(opt[1]) }));
		});
		var fieldNames = Object.keys(plain).filter(function (k) {
			return ['type', 'source', 'favorite', 'folder', 'tags'].indexOf(k) === -1
				&& plain[k] !== null && typeof plain[k] !== 'object';
		});
		var fieldRows = el('div', { class: 'vc-field' }, [
			el('span', { class: 'vc-label', text: S('What the agent may see') })
		]);
		fieldNames.forEach(function (name) {
			var fieldId = 'vc-ag-field-' + name.replace(/[^A-Za-z0-9_-]/g, '-');
			var sel = el('select', { class: 'vc-select', id: fieldId, 'data-agent-field': name });
			var def = name === 'password' ? 'inject-only' : (name === 'notes' ? 'deny' : 'expose');
			AGENT_FIELD_CHOICES.forEach(function (opt) {
				sel.appendChild(el('option', { value: opt[0], text: S(opt[1]), selected: opt[0] === def ? 'selected' : null }));
			});
			fieldRows.appendChild(el('div', { class: 'vc-secret__row' }, [
				el('label', { class: 'vc-detail-field__label', 'for': fieldId, text: name }), sel
			]));
		});
		var injectInput = el('textarea', {
			class: 'vc-textarea', id: 'vc-ag-inject', rows: '3', autocomplete: 'off',
			placeholder: S('host header-name — one per line, e.g. internal.example.com x-vaultcheck')
		});
		var agentSetupCmd = agentSetupCommand();
		var agentCmdInput = el('input', {
			class: 'vc-input', type: 'text', readonly: 'readonly',
			'aria-label': S('Agent setup command')
		});
		agentCmdInput.value = agentSetupCmd;
		var agentCmdCopy = el('button', {
			type: 'button', class: 'vc-btn vc-btn--secondary vc-btn--small', text: S('Copy command')
		});
		agentCmdCopy.addEventListener('click', function () {
			copyText(agentSetupCmd, 'Command copied.').catch(function (e) { reportError(e); });
		});
		var body = el('div', { class: 'vc-form' }, [
			el('p', { class: 'vc-dialog__text', text: S('Give a helper program (your AI assistant or a script) temporary access to this item only — never your whole vault. It can only use the fields you allow and can never change items; access ends automatically — or earlier if you revoke it.') }),
			el('div', { class: 'vc-field' }, [
				el('span', { class: 'vc-label', text: S('Run this on the agent device (needs curl and PHP)') }),
				el('div', { class: 'vc-copy-row' }, [agentCmdInput, agentCmdCopy])
			]),
			el('div', { class: 'vc-field' }, [
				el('label', { class: 'vc-label', 'for': 'vc-ag-code', text: S('Pairing code') }), codeInput,
				el('p', { class: 'vc-dialog__text', text: S('One-time pairing code from the agent device. It carries no secrets — VaultCheck uses it only to seal this access for that exact agent. Check the fingerprint matches the one the agent printed.') }),
				fpRow
			]),
			el('div', { class: 'vc-field' }, [
				el('label', { class: 'vc-label', 'for': 'vc-ag-label', text: S('Name for this access') }), labelInput
			]),
			el('div', { class: 'vc-field' }, [
				el('label', { class: 'vc-label', 'for': 'vc-ag-ttl', text: S('Access lifetime') }), ttl
			]),
			fieldRows,
			el('div', { class: 'vc-field' }, [
				el('label', { class: 'vc-label', 'for': 'vc-ag-inject', text: S('Allowed injection targets (optional)') }), injectInput,
				el('p', { class: 'vc-dialog__text', text: S('The agent may fill these fields only on the listed hosts.') })
			])
		]);
		VC.openDialog({
			title: S('Grant agent access'), body: body, wide: true,
			submitLabel: S('Grant access'), cancelLabel: S('Cancel'),
			onSubmit: async function () {
				var parsed = await CR.parsePairingCode(codeInput.value.trim());
				if (!parsed || fpRow.dataset.pubkey !== parsed.pubkeyB64) fail('validation_failed');
				if (!labelInput.value.trim()) fail('validation_failed');
				var injectTargets = parseInjectTargetLines(injectInput.value);
				var fieldMap = {};
				fieldRows.querySelectorAll('select[data-agent-field]').forEach(function (sel) {
					fieldMap[sel.getAttribute('data-agent-field')] = sel.value;
				});
				var token = 'vcag_' + (await CR.toB64Url(await CR.randomBytes(32)));
				var agentId = 'ag' + newClaimId().slice(0, 30);
				var fields = {}; fields[rec.itemId] = fieldMap;
				var sealedPackage = await CR.buildAgentPackage({
					token: token, fields: fields,
					inject_targets: injectTargets, scope_version: 1
				}, parsed.pubkeyB64);
				var zoneKey = zoneKeyOf(rec);
				if (!zoneKey) fail('session_expired');
				var pt = await CR.decryptItem(rec.ciphertext, rec.wrappedCek, zoneKey, rec.itemId, rec.version);
				if (!pt) fail('decrypt_failed');
				var view = await CR.buildAgentItemView({
					grantId: agentId, itemId: rec.itemId, itemVersion: rec.version,
					scopeVersion: 1, itemPlainObj: JSON.parse(pt),
					fieldMap: fieldMap, agentPubkeyB64: parsed.pubkeyB64
				});
				var res = await api('/agents', {
					method: 'POST',
					json: {
						agent_id: agentId, label: labelInput.value.trim(),
						pubkey: parsed.pubkeyB64,
						token_hash: await CR.agentTokenHash(token),
						bootstrap_hash: await CR.agentTokenHash(parsed.bootstrapB64),
						scope: 'item', item_ids: [rec.itemId],
						fields: fields, inject_targets: injectTargets,
						sealed_package: sealedPackage, views: [view],
						ttl: Number(ttl.value), idempotency_key: agentId,
						created_channel: 'pairing'
					}
				});
				if (res && res.unresolved_hosts && res.unresolved_hosts.length) {
					announce(S('Grant created — but these hosts did not resolve: ') + res.unresolved_hosts.join(', '));
				} else {
					announce(S('Agent access granted. The agent picks it up on its next pair poll.'));
				}
			}
		});
	}
	function openAgentsDialog() {
		var body = el('div', { class: 'vc-form' }, [
			el('p', { class: 'vc-dialog__text', id: 'vc-agents-status', role: 'status', text: S('Loading…') }),
			el('div', { class: 'vc-field', id: 'vc-agents-list' }),
			el('p', { class: 'vc-dialog__text', text: S('Revoking stops new fetches within a minute, but an agent may keep secrets it already fetched.') })
		]);
		VC.openDialog({
			title: S('Agent access'), body: body,
			hideSubmit: true, cancelLabel: S('Done'), noDirtyGuard: true,
			onOpen: function (api2) {
				renderAgentsPanel(api2).catch(function (e) {
					var st = $('vc-agents-status');
					if (st) st.textContent = errText('generic_fallback');
					normalizeError(e);
				});
			}
		});
	}
	async function renderAgentsPanel(api2) {
		var listBox = $('vc-agents-list');
		var status = $('vc-agents-status');
		if (!listBox) return;
		var data = await api('/agents');
		while (listBox.firstChild) listBox.removeChild(listBox.firstChild);
		var agents = (data && data.agents) || [];
		if (!agents.length) {
			listBox.appendChild(el('p', { class: 'vc-dialog__text', text: S('No agent access granted yet. Grant access from an item in your vault.') }));
		} else {
			agents.forEach(function (a) {
				var sub = agentStatusLabel(a.status) + ' · ' + S('Expires') + ' ' + fmtDateTime(a.expires_at);
				if (a.mine === false) {
					var coll = a.collection_id ? state.collections.get(Number(a.collection_id)) : null;
					if (coll && coll.name) sub += ' · ' + coll.name;
					sub += ' · ' + Sf('Granted by %s', [a.owner_display_name || a.owner_uid || '']);
				}
				var kids = [
					el('span', { class: 'vc-item-row__main' }, [
						el('span', { class: 'vc-item-row__title', text: a.label }),
						el('span', {
							class: 'vc-item-row__sub',
							text: sub
						})
					])
				];
				if (a.status === 'pending' || a.status === 'active') {
					var revBtn = el('button', {
						type: 'button', class: 'vc-btn vc-btn--danger vc-btn--small', text: S('Revoke')
					});
					revBtn.addEventListener('click', function () {
						revBtn.disabled = true;
						api('/agents/' + encodeURIComponent(String(a.agent_id)), { method: 'DELETE' })
							.then(function () {
								announce(S('Agent access revoked.'));
								return renderAgentsPanel(api2);
							})
							.catch(function (e) { revBtn.disabled = false; reportError(e); });
					});
					kids.push(el('span', { class: 'vc-secret__actions' }, [revBtn]));
				}
				listBox.appendChild(el('div', { class: 'vc-item-row vc-item-row--static' }, kids));
			});
		}
		if (status) status.textContent = '';
	}

	/* ---------- encrypted export + backups (VC-17, freeze F16) ---------- */
	async function buildVcx() {
		var data = await api('/export');
		var kv = {};
		((data && data.collections) || []).forEach(function (c) {
			kv[String(c.collection_id)] = Number(c.key_version);
		});
		var manifest = {
			collection_key_versions: kv,
			exported_at: data.exported_at,
			format_version: Number(data.format_version) || 1,
			vault_version: Number(data.vault_version) || 0
		};
		var mac = await CR.signExportManifest(manifest, state.vmk);
		var archive = {
			format: data.format, format_version: manifest.format_version,
			exported_at: manifest.exported_at, vault_version: manifest.vault_version,
			vault: data.vault, items: data.items, collections: data.collections,
			manifest: manifest, mac: mac
		};
		// Self-check right after signing: a bad MAC here means a broken
		// client, not a forged server — either way, loud fail (SEC-A06).
		var okMac = await CR.verifyExportManifest(manifest, mac, state.vmk);
		if (!okMac) fail('export_verify_failed');
		return JSON.stringify(archive);
	}
	async function downloadExport() {
		var vcx = await buildVcx();
		var stamp = new Date().toISOString().replace(/[:T]/g, '-').slice(0, 16);
		VC.saveBlob(new Blob([vcx], { type: 'application/json' }), 'vaultcheck-export-' + stamp + '.vcx');
		announce(S('Export verified and downloaded.'));
	}
	async function runBackup() {
		var vcx = await buildVcx();
		var res = await api('/export/backup', { method: 'POST', json: { vcx: vcx } });
		announce(S('Backup saved to your Files.'));
		return res;
	}
	async function maybeAutoBackup() {
		try {
			var data = await api('/settings');
			var s = (data && data.settings) || {};
			if (!s.backup_enabled || !state.vmk) return;
			var interval = Number(s.backup_interval_h) || 24;
			var last = s.last_backup_at ? Date.parse(s.last_backup_at) : 0;
			if (Date.now() - last < interval * 3600 * 1000) return;
			await runBackup();
			await api('/settings', { method: 'PUT', json: { last_backup_at: new Date().toISOString() } });
		} catch (e) {
			// Backup failure must never block unlocking the vault.
			normalizeError(e);
		}
	}
	function openExportDialog() {
		var enabled = el('input', { type: 'checkbox', id: 'vc-backup-enabled', name: 'backup_enabled' });
		var interval = el('input', {
			class: 'vc-input', id: 'vc-backup-interval', name: 'backup_interval_h',
			type: 'number', min: '1', max: '720', value: '24'
		});
		var path = el('input', {
			class: 'vc-input', id: 'vc-backup-path', name: 'backup_path',
			type: 'text', value: 'Vault backups', maxlength: '512'
		});
		var body = el('div', { class: 'vc-form' }, [
			el('p', { class: 'vc-dialog__text', text: S('Download a signed backup file (.vcx). Everything inside stays encrypted — it only opens with your passphrase.') }),
			(function () {
				var b = el('button', { type: 'button', class: 'vc-btn vc-btn--primary', text: S('Download .vcx') });
				b.addEventListener('click', function () {
					b.disabled = true;
					downloadExport().catch(function (e) { reportError(e); })
						.finally(function () { b.disabled = false; });
				});
				return b;
			})(),
			el('h3', { class: 'vc-label', text: S('Automatic backups') }),
			el('p', { class: 'vc-dialog__text', text: S('When enabled, a signed copy is saved to your Files while your vault is unlocked.') }),
			el('div', { class: 'vc-field vc-switch-field' }, [
				el('label', {}, [enabled, document.createTextNode(' ' + S('Save backups to my Files'))])
			]),
			el('div', { class: 'vc-field' }, [
				el('label', { class: 'vc-label', 'for': 'vc-backup-interval', text: S('Back up every (hours)') }), interval
			]),
			el('div', { class: 'vc-field' }, [
				el('label', { class: 'vc-label', 'for': 'vc-backup-path', text: S('Backup folder') }), path
			]),
			(function () {
				var b = el('button', { type: 'button', class: 'vc-btn vc-btn--secondary', text: S('Back up now') });
				b.addEventListener('click', function () {
					b.disabled = true;
					runBackup().then(function () {
						return api('/settings', { method: 'PUT', json: { last_backup_at: new Date().toISOString() } });
					}).catch(function (e) { reportError(e); })
						.finally(function () { b.disabled = false; });
				});
				return b;
			})()
		]);
		VC.openDialog({
			title: S('Export and backups'), body: body,
			submitLabel: S('Save settings'), cancelLabel: S('Cancel'),
			onSubmit: async function () {
				await api('/settings', {
					method: 'PUT',
					json: {
						backup_enabled: enabled.checked,
						backup_interval_h: Number(interval.value) || 24,
						backup_path: path.value
					}
				});
				announce(S('Settings saved.'));
			},
			onOpen: function () {
				api('/settings').then(function (data) {
					var s = (data && data.settings) || {};
					enabled.checked = s.backup_enabled === true;
					if (s.backup_interval_h) interval.value = String(s.backup_interval_h);
					if (s.backup_path) path.value = s.backup_path;
				}).catch(function () { /* defaults stay */ });
			}
		});
	}

	/* ---------- authenticator import (AIM-04), dedupe (AIM-12), undo (AIM-16) ---------- */

	var OTP_IMAGE_MAX_BYTES = 20 * 1024 * 1024;
	var OTP_IMAGE_MAX_SIDE = 4096;
	var OTP_EXPORT_MAX_BYTES = 5 * 1024 * 1024;
	var zxingLoader = null;
	/* AIM-13: the writer is a separate IIFE build with its own wasm. It is
	   loaded only when the user asks for the claim-link QR, and the module
	   reference is cached here because window.ZXingWASM is shared with the
	   reader build and a later reader load overwrites the global. */
	var zxingWriterLoader = null;
	var zxingWriterModule = null;

	function otpImportFail(code, msgid) {
		var e = new Error(msgid ? S(msgid) : errText(code));
		e.code = code;
		return e;
	}
	function otpEntryKeyOf(e) {
		/* Same tuple as the shared parser's dedupe rule: a re-pasted entry
		   collapses, a renamed one does not. */
		return [e.kind, e.issuer || '', e.account || '',
			String(e.secret || '').toUpperCase(), e.algo || '',
			String(e.digits || ''),
			e.kind === 'hotp' ? 'c' + e.counter : 'p' + e.period].join('\u0000');
	}
	/* What makes two entries the same OTP secret for the vault index:
	   parameters + secret. Issuer/account are deliberately excluded (a
	   renamed item is still the same secret). */
	function otpSecretKeyOf(e) {
		return [String(e.secret || '').toUpperCase(), String(e.algo || '').toUpperCase(),
			String(e.digits || ''),
			e.kind === 'hotp' ? 'c' + e.counter : 'p' + e.period].join('|');
	}
	function otpEntriesOfPlain(p) {
		var out = [];
		if (p && p.totp && p.totp.secret) {
			out.push({
				kind: p.totp.encoding === 'steam' ? 'steam' : 'totp',
				secret: p.totp.secret, algo: p.totp.algo || 'sha1',
				digits: p.totp.digits || 6, period: p.totp.period || 30
			});
		}
		if (p && p.hotp && p.hotp.secret) {
			out.push({
				kind: 'hotp', secret: p.hotp.secret, algo: p.hotp.algo || 'sha1',
				digits: p.hotp.digits || 6, period: 30,
				counter: Number(p.hotp.counter) || 0
			});
		}
		return out;
	}
	function otpIdentityKey(issuer, account) {
		return String(issuer || '').trim().toLowerCase()
			+ '\u0000' + String(account || '').trim().toLowerCase();
	}
	function otpTitle(e) {
		var issuer = String((e && e.issuer) || '').trim();
		var account = String((e && e.account) || '').trim();
		var title = issuer && account ? issuer + ' (' + account + ')'
			: (issuer || account || S('Authenticator'));
		return title.slice(0, 255);
	}
	function otpEntryMeta(e) {
		if (e.kind === 'hotp') return Sf('HOTP · counter %s', [String(e.counter)]);
		return otpMetaLabel({
			algo: e.algo, digits: e.digits, period: e.period,
			encoding: e.kind === 'steam' ? 'steam' : undefined
		});
	}

	/* AIM-12: index OTP secrets under HMAC-SHA256 with a random
	   per-session key. A bare hash of a Base32 secret is reversible by
	   guessing, so the key is mandatory; only digests are stored and the
	   whole index dies on lock (wipeOtpSession). */
	async function otpSessionKey() {
		if (state.otp.dedupeKey) return state.otp.dedupeKey;
		if (!window.crypto || !window.crypto.subtle || !window.crypto.getRandomValues) return null;
		var raw = window.crypto.getRandomValues(new Uint8Array(32));
		try {
			state.otp.dedupeKey = await window.crypto.subtle.importKey(
				'raw', raw, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
		} catch (e) {
			state.otp.dedupeKey = null;
		} finally {
			raw.fill(0);
		}
		return state.otp.dedupeKey;
	}
	async function otpIndexHash(e) {
		var key = await otpSessionKey();
		if (!key) return null;
		var data = new TextEncoder().encode(otpSecretKeyOf(e));
		try {
			var sig = new Uint8Array(await window.crypto.subtle.sign('HMAC', key, data));
			return Array.from(sig).map(function (b) { return b.toString(16).padStart(2, '0'); }).join('');
		} finally {
			data.fill(0);
		}
	}
	async function buildOtpDedupeIndex() {
		var map = new Map();
		if (!(await otpSessionKey())) return { available: false, map: map };
		var recs = Array.from(state.items.values());
		for (var i = 0; i < recs.length; i++) {
			var rec = recs[i];
			var p = plainOf(rec);
			if (!p) continue;
			var title = String(p.title || rec.itemId);
			var entries = otpEntriesOfPlain(p);
			for (var j = 0; j < entries.length; j++) {
				var h = await otpIndexHash(entries[j]);
				if (!h) continue;
				var arr = map.get(h) || [];
				arr.push({ itemId: rec.itemId, title: title });
				map.set(h, arr);
			}
		}
		state.otp.dedupeMap = map;
		return { available: true, map: map };
	}
	function wipeOtpSession() {
		state.otp.dedupeKey = null;
		state.otp.dedupeMap = null;
		state.otp.lastImport = null;
		hideUndoBanner();
	}

	function vendorAssetUrl(file) {
		if (window.OC && typeof OC.filePath === 'function') {
			return OC.filePath('vaultcheck', 'js', 'vendor/' + file);
		}
		var roots = window.OC && OC.appswebroots;
		if (roots && roots.vaultcheck) return roots.vaultcheck + '/js/vendor/' + file;
		return 'js/vendor/' + file;
	}
	function loadZxingReader() {
		if (window.ZXingWASM) return Promise.resolve(window.ZXingWASM);
		if (zxingLoader) return zxingLoader;
		zxingLoader = new Promise(function (resolve, reject) {
			var script = document.createElement('script');
			script.src = vendorAssetUrl('zxing-reader.js');
			script.async = true;
			script.onload = function () {
				if (window.ZXingWASM) resolve(window.ZXingWASM);
				else reject(otpImportFail('qr_reader_unavailable', 'The QR reader could not be loaded. Paste the link text instead.'));
			};
			script.onerror = function () {
				zxingLoader = null;
				reject(otpImportFail('qr_reader_unavailable', 'The QR reader could not be loaded. Paste the link text instead.'));
			};
			document.head.appendChild(script);
		});
		return zxingLoader;
	}
	/* AIM-13 claim-link QR, drawn client-side (see showClaimLink): the
	   fragment is never handed to the server, so no server endpoint could
	   encode the exact URL. Loads the vendored zxing-wasm writer IIFE and
	   its wasm from this app's static path only (no CDN). */
	function loadZxingWriter() {
		if (zxingWriterModule) return Promise.resolve(zxingWriterModule);
		if (zxingWriterLoader) return zxingWriterLoader;
		zxingWriterLoader = new Promise(function (resolve, reject) {
			var script = document.createElement('script');
			script.src = vendorAssetUrl('zxing-writer.js');
			script.async = true;
			script.onload = function () {
				var mod = window.ZXingWASM;
				if (mod && mod.writeBarcode) {
					zxingWriterModule = mod;
					resolve(mod);
				} else {
					zxingWriterLoader = null;
					reject(new Error('qr_writer_unavailable'));
				}
			};
			script.onerror = function () {
				zxingWriterLoader = null;
				reject(new Error('qr_writer_unavailable'));
			};
			document.head.appendChild(script);
		});
		return zxingWriterLoader;
	}
	function clearClaimQr(box) {
		if (box._vcObjectUrl) {
			try { URL.revokeObjectURL(box._vcObjectUrl); } catch (e) { /* already gone */ }
			box._vcObjectUrl = null;
		}
		while (box.firstChild) box.removeChild(box.firstChild);
	}
	async function renderClaimQr(url, box) {
		clearClaimQr(box);
		box.appendChild(el('p', { class: 'vc-loading', role: 'status', text: S('Drawing the QR code…') }));
		try {
			var ZX = await loadZxingWriter();
			var wasmUrl = vendorAssetUrl('zxing_writer.wasm');
			await ZX.prepareZXingModule({
				overrides: {
					locateFile: function (path, prefix) {
						return /\.wasm(\?|$)/.test(path) ? wasmUrl : prefix + path;
					}
				}
			});
			var res = await ZX.writeBarcode(url, { format: 'QRCode', scale: 4, addQuietZones: true });
			if (res.error) throw new Error(res.error);
			if (!res.image) throw new Error('qr_writer_unavailable');
			clearClaimQr(box);
			var objectUrl = URL.createObjectURL(res.image);
			box._vcObjectUrl = objectUrl;
			var img = el('img', {
				class: 'vc-claim-qr__img',
				alt: Sf('QR code for the one-time link: %s', [url])
			});
			img.src = objectUrl;
			box.appendChild(img);
		} catch (e) {
			clearClaimQr(box);
			box.appendChild(el('p', {
				class: 'vc-auth__error', role: 'alert',
				text: S('The QR code could not be drawn. Copy the link instead.')
			}));
		}
	}
	/* AIM-04/AC-26/AC-78: the image never leaves this function. Bounds are
	   checked from the file and the bitmap BEFORE any barcode decode. */
	async function decodeQrImage(file) {
		if (!/^image\/(png|jpeg)$/.test(String(file.type || ''))) {
			throw otpImportFail('image_type_unsupported', 'That image type is not supported. Use a PNG or JPG.');
		}
		if (file.size > OTP_IMAGE_MAX_BYTES) {
			throw otpImportFail('image_too_large', 'That image is too large. Use one up to 4096 × 4096 pixels and 20 MB.');
		}
		var bitmap = null;
		try {
			bitmap = await createImageBitmap(file);
		} catch (e) {
			throw otpImportFail('image_invalid', 'That image could not be read. Use a PNG or JPG screenshot of the QR code.');
		}
		try {
			if (bitmap.width > OTP_IMAGE_MAX_SIDE || bitmap.height > OTP_IMAGE_MAX_SIDE) {
				throw otpImportFail('image_too_large', 'That image is too large. Use one up to 4096 × 4096 pixels and 20 MB.');
			}
			var text = null;
			if ('BarcodeDetector' in window) {
				try {
					var formats = await window.BarcodeDetector.getSupportedFormats();
					if (!formats || formats.indexOf('qr_code') >= 0) {
						var detector = new window.BarcodeDetector({ formats: ['qr_code'] });
						var codes = await detector.detect(bitmap);
						if (codes && codes.length && codes[0].rawValue) text = codes[0].rawValue;
					}
				} catch (e) { text = null; }
			}
			if (!text) {
				var ZXing = await loadZxingReader();
				var wasmUrl = vendorAssetUrl('zxing_reader.wasm');
				await ZXing.prepareZXingModule({
					overrides: {
						locateFile: function (path, prefix) {
							return /\.wasm(\?|$)/.test(path) ? wasmUrl : prefix + path;
						}
					}
				});
				var results = await ZXing.readBarcodesFromImageFile(file, {
					formats: ['QRCode'], tryHarder: true, maxNumberOfSymbols: 1
				});
				if (results && results.length && results[0].text) text = results[0].text;
			}
			if (!text) {
				throw otpImportFail('qr_not_found', 'No QR code was found in that image. Try a sharper screenshot of the QR code.');
			}
			return text;
		} finally {
			if (bitmap && bitmap.close) bitmap.close();
		}
	}

	/* One payload feeder: every source (paste, file, QR image) ends up as
	   text, so parsing has exactly one path. Never logs the text. */
	async function parseImportText(text) {
		var out = { entries: [], skipped: [], errors: [], batches: null, duplicates: 0 };
		if (new TextEncoder().encode(String(text || '')).length > OTP_EXPORT_MAX_BYTES) {
			throw otpImportFail('otp_payload_too_large');
		}
		var rawText = String(text || '');
		var lines = rawText.split(/\r\n|\r|\n/);
		var migration = [];
		var seen = Object.create(null);
		function addResult(r, lineNo) {
			((r && r.entries) || []).forEach(function (e) {
				var k = otpEntryKeyOf(e);
				if (seen[k]) { out.duplicates++; return; }
				seen[k] = true;
				out.entries.push(e);
			});
			((r && r.skipped) || []).forEach(function (s) {
				out.skipped.push({ reason: s.reason, line: lineNo || 0 });
			});
		}
		function pushError(code, lineNo, meta) {
			/* Third-party registry errors carry the detected format and the
			   KDF they would need (AC-47/AC-76); the review names the app
			   instead of showing a generic sentence. */
			out.errors.push({
				code: code || 'otp_payload_invalid',
				line: lineNo || 0,
				format: (meta && meta.format) || null,
				requires: (meta && meta.requires) || null
			});
		}
		/* A whole JSON export (pretty-printed, multi-line) is one payload,
		   not one payload per line. JSONL and mixed text still fall
		   through to the line loop when the text is not valid JSON. */
		var whole = rawText.trim();
		if (whole.charAt(0) === '{' || whole.charAt(0) === '[') {
			var wholeDoc = null;
			try { wholeDoc = JSON.parse(whole); } catch (e) { wholeDoc = null; }
			if (wholeDoc !== null) {
				try {
					addResult(CR.parseAuthenticatorJson(wholeDoc), 0);
				} catch (e) {
					pushError((e && e.code) || 'otp_payload_invalid', 0, e);
				}
				return out;
			}
		}
		for (var i = 0; i < lines.length; i++) {
			var line = lines[i].trim();
			if (!line || line.charAt(0) === '#') continue;
			var lower = line.toLowerCase();
			try {
				if (lower.indexOf('otpauth-migration://') === 0) {
					migration.push(CR.parseOtpMigration(line));
				} else if (lower.indexOf('otpauth://') === 0) {
					addResult(CR.parseOtpAuth(line), i + 1);
				} else if (line.charAt(0) === '{' || line.charAt(0) === '[') {
					if (new TextEncoder().encode(line).length > OTP_EXPORT_MAX_BYTES) throw otpImportFail('otp_payload_too_large');
					addResult(CR.parseAuthenticatorJson(JSON.parse(line)), i + 1);
				} else {
					throw otpImportFail('otp_uri_invalid');
				}
			} catch (e) {
				pushError((e && e.code) || 'otp_payload_invalid', i + 1, e);
			}
		}
		var batched = migration.filter(function (r) { return !!r.batch; });
		if (migration.length && batched.length === migration.length) {
			var size = migration[0].batch.size;
			var batchId = migration[0].batch.id;
			var byIndex = Object.create(null);
			var mismatch = false;
			migration.forEach(function (r) {
				if (r.batch.id !== batchId || r.batch.size !== size) { mismatch = true; return; }
				if (byIndex[r.batch.index]) return; // same QR pasted twice counts once
				byIndex[r.batch.index] = r;
			});
			if (mismatch) {
				pushError('otp_batch_mismatch', 0);
			} else {
				var have = Object.keys(byIndex).length;
				var missing = [];
				for (var b = 0; b < size; b++) if (!byIndex[b]) missing.push(b);
				out.batches = { have: have, size: size, missing: missing };
				if (!missing.length) {
					var ordered = [];
					for (var oi = 0; oi < size; oi++) ordered.push(byIndex[oi]);
					try {
						var merged = CR.mergeOtpMigration(ordered);
						out.duplicates += merged.duplicates || 0;
						addResult(merged, 0);
					} catch (e) {
						pushError((e && e.code) || 'otp_payload_invalid', 0);
					}
				}
			}
		} else {
			migration.forEach(function (r) { addResult(r, 0); });
		}
		return out;
	}

	function openImportDialog() {
		if (!state.vmk) { announce(errText('session_expired')); return; }
		if (state.otp.importApi) return;

		var entries = [];
		var skipped = [];
		var errors = [];
		var sourceErrors = [];
		var batches = null;
		var rowSelected = [];
		var rowOverride = [];
		var rowMatches = [];
		var rowCheckboxes = [];
		var skipDupes = true;
		var parseSeq = 0;
		var parseTimer = null;
		var importDone = false;
		var dedupeIndex = null;
		var submitBtn = null;
		var cancelBtn = null;

		var wrap = el('div', { class: 'vc-form vc-import' });
		var textF = areaField('vc-import-text', S('Paste links or an export'), '', { rows: '6', spellcheck: 'false' });
		wrap.appendChild(textF.node);
		wrap.appendChild(el('p', { class: 'vc-auth__hint', text: S('One otpauth:// link per line, or an authenticator JSON export.') }));

		var fileInput = el('input', {
			type: 'file', class: 'vc-file-input', id: 'vc-import-file',
			accept: '.json,.txt,application/json,text/plain'
		});
		wrap.appendChild(el('div', { class: 'vc-field' }, [
			el('label', { class: 'vc-label', 'for': 'vc-import-file', text: S('Choose a file') }),
			fileInput,
			el('p', { class: 'vc-auth__hint', text: S('JSON or text export, read in this browser only.') })
		]));

		var imageInput = el('input', {
			type: 'file', class: 'vc-file-input', id: 'vc-import-image',
			accept: 'image/png,image/jpeg'
		});
		wrap.appendChild(el('div', { class: 'vc-field' }, [
			el('label', { class: 'vc-label', 'for': 'vc-import-image', text: S('Choose a QR image') }),
			imageInput,
			el('p', { class: 'vc-auth__hint', text: S('PNG or JPG up to 20 MB and 4096 × 4096 pixels, decoded in this browser only.') })
		]));

		var zoneSelect = null;
		var writable = Array.from(state.collections.values()).filter(function (c) {
			return c.status === 'active' && c.ck && roleRank(c.role) >= 2;
		});
		if (writable.length) {
			zoneSelect = el('select', { class: 'vc-select', id: 'vc-import-zone', name: 'vc-import-zone' });
			zoneSelect.appendChild(el('option', { value: '', text: S('My Vault') }));
			writable.forEach(function (c) {
				zoneSelect.appendChild(el('option', { value: String(c.id), text: c.name || S('Shared vault') }));
			});
			if (typeof state.vaultScope === 'number' && writable.some(function (c) { return c.id === state.vaultScope; })) {
				zoneSelect.value = String(state.vaultScope);
			}
			wrap.appendChild(el('div', { class: 'vc-field' }, [
				el('label', { class: 'vc-label', 'for': 'vc-import-zone', text: S('Save to') }),
				zoneSelect
			]));
		}

		var statusEl = el('p', { class: 'vc-auth__hint', id: 'vc-import-status', role: 'status', 'aria-live': 'polite' });
		var batchEl = el('p', { class: 'vc-callout vc-callout--warning', id: 'vc-import-batches', role: 'status', hidden: 'hidden' });
		var errorList = el('ul', { class: 'vc-health-list vc-import-errors', id: 'vc-import-errors', hidden: 'hidden' });
		var dupesBox = el('div', { class: 'vc-import-dupes', id: 'vc-import-dupes' });
		var warnList = el('ul', { class: 'vc-health-list vc-import-warnings', id: 'vc-import-warnings', hidden: 'hidden' });
		var reviewBox = el('div', { class: 'vc-import-review', id: 'vc-import-review' });
		var reportBox = el('div', { class: 'vc-import-report', id: 'vc-import-report', role: 'status' });
		wrap.appendChild(statusEl);
		wrap.appendChild(batchEl);
		wrap.appendChild(errorList);
		wrap.appendChild(dupesBox);
		wrap.appendChild(warnList);
		wrap.appendChild(reviewBox);
		wrap.appendChild(reportBox);

		function readTextFile(file) {
			if (file.text) return file.text();
			return new Promise(function (resolve, reject) {
				var fr = new FileReader();
				fr.onload = function () { resolve(String(fr.result || '')); };
				fr.onerror = function () { reject(fr.error || otpImportFail('otp_payload_invalid')); };
				fr.readAsText(file);
			});
		}
		function selectedCount() {
			var n = 0;
			rowSelected.forEach(function (v) { if (v) n++; });
			return n;
		}
		function updateSelectionStatus() {
			var selected = selectedCount();
			if (textF.input.value.trim()) {
				statusEl.textContent = Sf('%1$s accounts found, %2$s selected.',
					[String(entries.length), String(selected)]);
			}
			if (!submitBtn) return;
			var incomplete = !!(batches && batches.missing.length);
			submitBtn.disabled = importDone || incomplete || selected === 0;
			submitBtn.textContent = selected > 0
				? N('Import %n account', selected)
				: S('Import');
		}
		function applySkipDupes() {
			rowMatches.forEach(function (m, i) {
				if (!m.length) return;
				var want = skipDupes ? !!rowOverride[i] : true;
				rowSelected[i] = want;
				if (rowCheckboxes[i]) rowCheckboxes[i].checked = want;
			});
			updateSelectionStatus();
		}
		function setAllRows(checked) {
			rowSelected = rowSelected.map(function () { return checked; });
			rowCheckboxes.forEach(function (cb) { if (cb) cb.checked = checked; });
			updateSelectionStatus();
		}
		function importRow(en, i) {
			var cbId = 'vc-import-row-' + i;
			var cb = el('input', { type: 'checkbox', id: cbId });
			cb.checked = !!rowSelected[i];
			cb.addEventListener('change', function () {
				rowSelected[i] = cb.checked;
				if (cb.checked) rowOverride[i] = true;
				updateSelectionStatus();
			});
			rowCheckboxes[i] = cb;
			var labelBits = [
				el('span', { class: 'vc-item-row__title', text: otpTitle(en) }),
				el('span', { class: 'vc-item-row__sub', text: [en.account, otpEntryMeta(en)].filter(Boolean).join(' · ') })
			];
			if (rowMatches[i].length) {
				labelBits.push(el('span', { class: 'vc-badge vc-badge--neutral' }, [
					el('span', { class: 'vc-badge__label', text: Sf('Already in your vault: %s', [rowMatches[i][0].title]) })
				]));
			}
			var rowKids = [
				cb,
				el('label', { class: 'vc-import-row__label', 'for': cbId }, labelBits)
			];
			if (rowMatches[i].length) {
				var anyway = el('button', {
					type: 'button', class: 'vc-btn vc-btn--secondary vc-btn--small',
					text: S('Import anyway'), 'aria-label': Sf('Import anyway: %s', [otpTitle(en)])
				});
				anyway.addEventListener('click', function () {
					rowSelected[i] = true;
					rowOverride[i] = true;
					if (rowCheckboxes[i]) rowCheckboxes[i].checked = true;
					updateSelectionStatus();
				});
				rowKids.push(anyway);
			}
			return el('li', { class: 'vc-item-row vc-item-row--static vc-import-row' }, rowKids);
		}
		function buildWarnings() {
			var ident = new Map();
			state.items.forEach(function (rec) {
				var p = plainOf(rec);
				if (!p) return;
				var title = String(p.title || rec.itemId);
				var keys = [title.trim().toLowerCase()];
				if (p.totp && (p.totp.issuer || p.totp.account)) {
					keys.push(otpIdentityKey(p.totp.issuer, p.totp.account));
				}
				keys.forEach(function (k) {
					if (!k) return;
					var arr = ident.get(k) || [];
					arr.push({ itemId: rec.itemId, title: title });
					ident.set(k, arr);
				});
			});
			var out = [];
			entries.forEach(function (en, i) {
				var hitIds = rowMatches[i].map(function (m) { return m.itemId; });
				var seenWarn = Object.create(null);
				[otpTitle(en).trim().toLowerCase(), otpIdentityKey(en.issuer, en.account)].forEach(function (k) {
					if (!k) return;
					(ident.get(k) || []).forEach(function (hit) {
						if (hitIds.indexOf(hit.itemId) >= 0 || seenWarn[hit.itemId]) return;
						seenWarn[hit.itemId] = true;
						out.push({ label: otpTitle(en), title: hit.title });
					});
				});
			});
			return out;
		}
		function renderReview() {
			var dupCount = rowMatches.filter(function (m) { return m.length > 0; }).length;
			statusEl.textContent = !textF.input.value.trim()
				? S('Paste an export or choose a file to start.')
				: Sf('%1$s accounts found, %2$s selected.', [String(entries.length), String(selectedCount())]);
			if (batches) {
				batchEl.hidden = false;
				batchEl.textContent = Sf('%1$s of %2$s batches', [String(batches.have), String(batches.size)])
					+ (batches.missing.length
						? ' · ' + N('%n batch is missing. Add every QR code or link of this export.', batches.missing.length)
						: '');
			} else {
				batchEl.hidden = true;
				batchEl.textContent = '';
			}
			while (errorList.firstChild) errorList.removeChild(errorList.firstChild);
			errorList.hidden = !errors.length && !skipped.length && !sourceErrors.length;
			sourceErrors.forEach(function (msg) {
				errorList.appendChild(el('li', { class: 'vc-health-row' }, [
					el('span', { class: 'vc-health-issue', text: msg })
				]));
			});
			/* A registry error names the app it came from (AC-47/AC-76): the
			   generic code sentence would leave the user guessing. */
			function importErrorText(er) {
				if (er.format) {
					var name = { aegis: 'Aegis', '2fas': '2FAS', authy: 'Authy' }[er.format] || String(er.format);
					return er.requires
						? Sf('The %1$s export is encrypted. This app cannot decrypt it; re-export it without a password and import it again.', [name])
						: Sf('The %1$s export format is not supported here.', [name]);
				}
				return errText(er.code);
			}
			errors.forEach(function (er) {
				errorList.appendChild(el('li', { class: 'vc-health-row' }, [
					el('span', { class: 'vc-health-issue', text: er.line
						? Sf('Line %1$s: %2$s', [String(er.line), importErrorText(er)])
						: importErrorText(er) })
				]));
			});
			skipped.forEach(function (s) {
				errorList.appendChild(el('li', { class: 'vc-health-row' }, [
					el('span', { class: 'vc-health-issue', text: Sf('Skipped: %s', [errText(s.reason)]) })
				]));
			});
			while (dupesBox.firstChild) dupesBox.removeChild(dupesBox.firstChild);
			if (dupCount) {
				var skipCb = el('input', { type: 'checkbox', id: 'vc-import-skip-dupes' });
				skipCb.checked = skipDupes;
				skipCb.addEventListener('change', function () {
					skipDupes = skipCb.checked;
					applySkipDupes();
				});
				dupesBox.appendChild(el('div', { class: 'vc-field vc-switch-field' }, [
					el('label', { 'for': 'vc-import-skip-dupes' }, [
						skipCb,
						document.createTextNode(' ' + N('Skip %n account already in your vault', dupCount))
					])
				]));
			}
			var warnings = entries.length ? buildWarnings() : [];
			while (warnList.firstChild) warnList.removeChild(warnList.firstChild);
			warnList.hidden = !warnings.length;
			warnings.forEach(function (w) {
				warnList.appendChild(el('li', { class: 'vc-health-row' }, [
					el('span', { class: 'vc-health-issue', text: Sf('A different secret for %1$s: your vault has "%2$s". Check which one is right.', [w.label, w.title]) })
				]));
			});
			while (reviewBox.firstChild) reviewBox.removeChild(reviewBox.firstChild);
			if (entries.length) {
				var selectAll = el('button', { type: 'button', class: 'vc-btn vc-btn--secondary vc-btn--small', text: S('Select all') });
				selectAll.addEventListener('click', function () { setAllRows(true); });
				var selectNone = el('button', { type: 'button', class: 'vc-btn vc-btn--secondary vc-btn--small', text: S('Select none') });
				selectNone.addEventListener('click', function () { setAllRows(false); });
				reviewBox.appendChild(el('div', { class: 'vc-import-review__head' }, [
					el('h3', { class: 'vc-dialog__subtitle', text: S('Accounts to import') }),
					el('div', { class: 'vc-btn-row' }, [selectAll, selectNone])
				]));
				var list = el('ul', { class: 'vc-list vc-import-list' });
				entries.forEach(function (en, i) { list.appendChild(importRow(en, i)); });
				reviewBox.appendChild(list);
			}
			updateSelectionStatus();
		}
		async function parseNow() {
			if (importDone) return;
			var seq = ++parseSeq;
			var text = textF.input.value;
			statusEl.textContent = S('Reading…');
			var result;
			try {
				result = await parseImportText(text);
			} catch (e) {
				result = { entries: [], skipped: [], errors: [{ code: (e && e.code) || 'otp_payload_invalid', line: 0 }], batches: null, duplicates: 0 };
			}
			if (seq !== parseSeq) { result.entries.forEach(function (e) { e.secret = ''; }); return; }
			/* Hash matches into locals: a slower older parse must never
			   overwrite (or wipe) the entries of a newer one. */
			var localEntries = result.entries;
			var localMatches = [];
			var localSelected = [];
			var localOverride = [];
			if (localEntries.length) {
				if (!dedupeIndex) dedupeIndex = await buildOtpDedupeIndex();
				if (seq !== parseSeq) { localEntries.forEach(function (e) { e.secret = ''; }); return; }
				for (var i = 0; i < localEntries.length; i++) {
					var h = dedupeIndex.available ? await otpIndexHash(localEntries[i]) : null;
					var hits = (h && dedupeIndex.map.get(h)) || [];
					localMatches.push(hits);
					localOverride.push(false);
					localSelected.push(hits.length === 0 || !skipDupes);
				}
				if (seq !== parseSeq) { localEntries.forEach(function (e) { e.secret = ''; }); return; }
			}
			entries = localEntries;
			skipped = result.skipped;
			errors = result.errors;
			sourceErrors = [];
			batches = result.batches;
			rowMatches = localMatches;
			rowOverride = localOverride;
			rowSelected = localSelected;
			rowCheckboxes = [];
			renderReview();
			if (entries.length) announce(Sf('%s accounts found.', [String(entries.length)]));
		}
		function scheduleParse() {
			window.clearTimeout(parseTimer);
			parseTimer = window.setTimeout(function () { parseNow(); }, 250);
		}
		function showImportError(e) {
			var msg = (e && e.message) ? e.message : errText('generic_fallback');
			sourceErrors.push(msg);
			renderReview();
			announce(msg);
		}

		textF.input.addEventListener('input', scheduleParse);
		fileInput.addEventListener('change', async function () {
			var file = fileInput.files && fileInput.files[0];
			fileInput.value = '';
			if (!file) return;
			try {
				if (file.size > OTP_EXPORT_MAX_BYTES) throw otpImportFail('otp_payload_too_large', 'That file is too large. Use one up to 5 MB.');
				textF.input.value = await readTextFile(file);
				parseNow();
			} catch (e) {
				showImportError(e);
			}
		});
		imageInput.addEventListener('change', async function () {
			var file = imageInput.files && imageInput.files[0];
			imageInput.value = '';
			if (!file) return;
			announce(S('Reading the QR code…'));
			try {
				var decoded = await decodeQrImage(file);
				var prior = textF.input.value;
				textF.input.value = (prior && !/\n$/.test(prior) ? prior + '\n' : prior) + decoded;
				parseNow();
			} catch (e) {
				showImportError(e);
			}
		});

		async function createOtpItem(en, targetCollId) {
			var title = otpTitle(en);
			var plain = {
				schema: 1, type: 'login', title: title,
				username: '', password: '', website: '', notes: '',
				folder: '', tags: [], favorite: false
			};
			if (en.kind === 'hotp') {
				plain.hotp = { secret: en.secret, algo: en.algo, digits: en.digits, counter: en.counter };
			} else {
				plain.totp = { secret: en.secret, algo: en.algo, digits: en.digits, period: en.period };
				if (en.kind === 'steam') plain.totp.encoding = 'steam';
			}
			var zoneKey = targetCollId
				? ((state.collections.get(targetCollId) || {}).ck) : state.vmk;
			if (!zoneKey) fail('session_expired');
			var itemId = await newItemId();
			var enc = await CR.encryptItem(JSON.stringify(plain), zoneKey, itemId, 1);
			var payload = { item_id: itemId, ciphertext: enc.ciphertext, wrapped_cek: enc.wrappedCek };
			if (targetCollId) payload.collection_id = targetCollId;
			var created = await api('/items', { method: 'POST', json: payload });
			var saved = (created && created.item) || created || {};
			var rec = {
				itemId: itemId, collectionId: targetCollId,
				version: Number(saved.version) || 1,
				ciphertext: saved.ciphertext || enc.ciphertext,
				wrappedCek: saved.wrapped_cek || saved.wrappedCek || enc.wrappedCek,
				createdAt: saved.created_at || saved.createdAt || null,
				updatedAt: saved.updated_at || saved.updatedAt || null,
				plain: plain
			};
			state.items.set(itemId, rec);
			return { itemId: itemId, version: rec.version, title: title };
		}
		function renderReport(report) {
			while (reportBox.firstChild) reportBox.removeChild(reportBox.firstChild);
			var okCount = report.filter(function (r) { return r.ok; }).length;
			reportBox.appendChild(el('p', {
				class: 'vc-callout ' + (okCount === report.length ? 'vc-callout--success' : 'vc-callout--warning'),
				text: Sf('%1$s imported, %2$s failed.', [String(okCount), String(report.length - okCount)])
			}));
			var list = el('ul', { class: 'vc-health-list' });
			report.forEach(function (r) {
				list.appendChild(el('li', { class: 'vc-health-row' }, [
					el('span', { class: 'vc-health-title', text: r.title }),
					VC.badge(r.ok ? 'success' : 'danger', r.ok ? S('Imported') : S('Failed')),
					r.error ? el('span', { class: 'vc-health-issue', text: r.error }) : null
				]));
			});
			reportBox.appendChild(list);
		}

		var dialogApi = VC.openDialog({
			title: S('Import from authenticator app'),
			body: wrap,
			submitLabel: S('Import'),
			cancelLabel: S('Cancel'),
			wide: true,
			noDirtyGuard: true,
			onSubmit: async function () {
				if (importDone) return false;
				if (batches && batches.missing.length) throw otpImportFail('otp_batch_incomplete');
				var chosen = [];
				entries.forEach(function (en, i) { if (rowSelected[i]) chosen.push(en); });
				if (!chosen.length) throw otpImportFail('otp_no_entries');
				if (!state.vmk) throw otpImportFail('session_expired');
				var targetCollId = zoneSelect && zoneSelect.value ? Number(zoneSelect.value) : null;
				/* A new import supersedes the previous Undo offer (AIM-16). */
				state.otp.lastImport = null;
				hideUndoBanner();
				var report = [];
				var createdItems = [];
				for (var i = 0; i < chosen.length; i++) {
					try {
						var item = await createOtpItem(chosen[i], targetCollId);
						createdItems.push(item);
						report.push({ ok: true, title: item.title });
						announce(Sf('Imported %1$s of %2$s accounts.', [String(createdItems.length), String(chosen.length)]));
					} catch (e) {
						report.push({
							ok: false, title: otpTitle(chosen[i]),
							error: normalizeError(e).message || errText('generic_fallback')
						});
					}
				}
				importDone = true;
				refreshFilterOptions();
				renderList();
				if (createdItems.length) {
					state.otp.lastImport = { items: createdItems };
					showUndoBanner();
				}
				renderReport(report);
				entries.forEach(function (en) { en.secret = ''; });
				dedupeIndex = null;
				dialogApi.markClean();
				if (cancelBtn) cancelBtn.textContent = S('Done');
				if (submitBtn) {
					submitBtn.remove();
					submitBtn = null;
				}
				return false;
			}
		});
		state.otp.importApi = dialogApi;
		submitBtn = dialogApi.dialog.querySelector('.vc-dialog__actions .vc-btn--primary');
		cancelBtn = dialogApi.dialog.querySelector('.vc-dialog__actions .vc-btn--secondary');
		dialogApi.dialog.addEventListener('close', function () {
			if (state.otp.importApi === dialogApi) state.otp.importApi = null;
			window.clearTimeout(parseTimer);
			parseSeq++;
			entries.forEach(function (en) { en.secret = ''; });
			entries = [];
			rowSelected = [];
			rowMatches = [];
			dedupeIndex = null;
		});
		renderReview();
	}

	/* AIM-16: the banner is a real element in the vault view and lives only
	   as long as this session's last import. */
	function hideUndoBanner() {
		var node = $('vc-undo-banner');
		if (node && node.parentNode) node.parentNode.removeChild(node);
	}
	function showUndoBanner() {
		hideUndoBanner();
		var last = state.otp.lastImport;
		if (!last || !last.items.length) return;
		var host = document.querySelector('.vc-list-pane');
		if (!host) return;
		var count = last.items.length;
		var undoBtn = el('button', { type: 'button', class: 'vc-btn vc-btn--secondary vc-btn--small', text: S('Undo') });
		undoBtn.addEventListener('click', function () {
			undoLastImport().catch(function (e) { reportError(e); });
		});
		var banner = el('div', { class: 'vc-callout vc-undo-banner', id: 'vc-undo-banner', role: 'status' }, [
			el('span', { class: 'vc-undo-banner__text', text: N('Imported %n item.', count) }),
			undoBtn
		]);
		var anchor = $('vc-item-list');
		if (anchor && anchor.parentNode === host) host.insertBefore(banner, anchor);
		else host.appendChild(banner);
	}
	async function undoLastImport() {
		var last = state.otp.lastImport;
		if (!last || !last.items.length) { announce(S('Nothing to undo.')); return; }
		var ok = await VC.confirmDialog(
			S('Undo this import?'),
			Sf('This deletes the %s items created by the last import. Items you changed since then are kept.', [String(last.items.length)]),
			{ confirmLabel: S('Undo import') });
		if (!ok) return;
		var current = {};
		var data = await api('/items');
		((data && data.items) || []).forEach(function (row) {
			if (!row || row.tombstone) return;
			current[row.item_id || row.itemId] = Number(row.version) || 1;
		});
		var deleted = 0;
		var kept = [];
		var failed = [];
		var selectedGone = false;
		for (var i = 0; i < last.items.length; i++) {
			var it = last.items[i];
			var cur = current[it.itemId];
			if (cur === undefined) continue;
			/* The item may have been renamed since the import: report the
			   title the user sees now, falling back to the import-time one. */
			var recNow = state.items.get(it.itemId);
			var nowTitle = (recNow && plainOf(recNow) && plainOf(recNow).title)
				? String(plainOf(recNow).title) : it.title;
			if (cur !== it.version) { kept.push(nowTitle); continue; }
			try {
				await api('/items/' + encodeURIComponent(it.itemId), { method: 'DELETE' });
				state.items.delete(it.itemId);
				if (state.selectedId === it.itemId) { state.selectedId = null; selectedGone = true; }
				deleted++;
			} catch (e) {
				failed.push(nowTitle);
			}
		}
		state.otp.lastImport = null;
		hideUndoBanner();
		if (selectedGone) renderDetailPlaceholder();
		renderList();
		announce(Sf('%1$s items deleted, %2$s kept because they changed since the import.',
			[String(deleted), String(kept.length)]));
		if (kept.length || failed.length) {
			var body = el('div', {});
			if (kept.length) {
				body.appendChild(el('p', { class: 'vc-dialog__text', text: S('Kept because they changed since the import:') }));
				body.appendChild(el('ul', { class: 'vc-health-list' }, kept.map(function (title) {
					return el('li', { class: 'vc-health-row' }, [
						el('span', { class: 'vc-health-title', text: title })
					]);
				})));
			}
			if (failed.length) {
				body.appendChild(el('p', { class: 'vc-dialog__text', text: S('Could not be deleted:') }));
				body.appendChild(el('ul', { class: 'vc-health-list' }, failed.map(function (title) {
					return el('li', { class: 'vc-health-row' }, [
						el('span', { class: 'vc-health-title', text: title })
					]);
				})));
			}
			VC.openDialog({ title: S('Undo import'), body: body, hideSubmit: true, cancelLabel: S('Done'), noDirtyGuard: true });
		}
	}

	/* ---------- static bindings ---------- */
	function bindStatic() {
		$('vc-unlock-form').addEventListener('submit', submitUnlock);
		$('vc-unlock-recovery-form').addEventListener('submit', submitUnlockRecovery);
		$('vc-switch-to-recovery').addEventListener('click', function () { switchUnlockForm(true); });
		$('vc-switch-to-passphrase').addEventListener('click', function () { switchUnlockForm(false); });
		$('vc-init-form').addEventListener('submit', startInit);
		$('vc-init-passphrase').addEventListener('input', updateMeter);
		bindPassToggle('vc-unlock-toggle', 'vc-unlock-passphrase');
		bindPassToggle('vc-init-toggle', 'vc-init-passphrase');
		bindPassToggle('vc-init-confirm-toggle', 'vc-init-passphrase-confirm');
		bindCapsLock('vc-unlock-passphrase', 'vc-unlock-caps');
		bindCapsLock('vc-init-passphrase', 'vc-init-caps');
		/* Forgiving recovery key: uppercase, strip everything but A-Z0-9,
		   regroup in 4s with dashes as you type or paste. */
		var recKey = $('vc-unlock-recovery-key');
		if (recKey) {
			recKey.addEventListener('input', function () {
				var clean = recKey.value.toUpperCase().replace(/[^A-Z0-9]/g, '').slice(0, 32);
				recKey.value = clean.replace(/(.{4})/g, '$1-').replace(/-$/, '');
			});
		}
		var recGroup = $('vc-recovery-confirm-input');
		if (recGroup) {
			recGroup.addEventListener('input', function () {
				recGroup.value = recGroup.value.toUpperCase().replace(/[^A-Z0-9]/g, '');
			});
		}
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
			syncSearchClearBtn();
			if (searchDebounce) clearTimeout(searchDebounce);
			searchDebounce = setTimeout(function () {
				state.filter.q = ($('vc-filter-q').value || '').trim();
				renderList();
			}, 150);
		});
		var searchClearBtn = $('vc-filter-q-clear');
		if (searchClearBtn) searchClearBtn.addEventListener('click', function () {
			var q = $('vc-filter-q');
			if (q) { q.value = ''; q.focus(); }
			syncSearchClearBtn();
			state.filter.q = '';
			renderList();
		});
		// Recipe B type pills via the shared pack (roving tabindex + arrows).
		var typeBar = $('vc-filter-type-bar');
		if (typeBar && window.CheckViewComponents && window.CheckViewComponents.pillGroup) {
			typePills = window.CheckViewComponents.pillGroup(typeBar, function (v) {
				if (state.filter.type !== v) {
					state.filter.type = v;
					if (state.vmk) renderList();
				}
			});
		} else if (typeBar) {
			typeBar.addEventListener('click', function (ev) {
				var b = ev.target.closest ? ev.target.closest('button[data-value]') : null;
				if (b) setTypeFilter(b.dataset.value);
			});
		}
		['vc-filter-sort', 'vc-filter-folder', 'vc-filter-tag', 'vc-filter-favorite'].forEach(function (id) {
			var node = $(id);
			if (node) node.addEventListener('change', function () {
				readFilterControls();
				renderList();
			});
		});
		$('vc-empty-add').addEventListener('click', function () {
			var btn = $('vc-empty-add');
			if (btn && btn.dataset.vcMode === 'add') openNewItem();
			else { clearFilterControls(); renderList(); }
		});
		/* Sidebar entries (family chrome) map to vault-scope switches and
		 * dialogs via their href sentinel; the in-pane duplicate buttons
		 * were removed so each action has exactly one owner. One
		 * dispatcher (navHashAction) serves clicks, initial-load deep
		 * links (completeUnlock) and hashchange. #access configures the
		 * app itself and must not require an unlocked VMK; every other
		 * locked entry teaches by focusing the passphrase field. */
		document.querySelectorAll('#app-navigation a.vc-nav__link').forEach(function (link) {
			var href = link.getAttribute('href');
			// Hrefs render as full routes ('/apps/vaultcheck/#health') — the
			// action maps key on the hash sentinel, so match on that suffix.
			var hash = href && href.indexOf('#') >= 0 ? href.slice(href.indexOf('#')) : href;
			if (!navHashAction(hash)) return;
			link.addEventListener('click', function (ev) {
				ev.preventDefault();
				if (hash !== '#access' && !state.vmk) {
					focusUnlockPassphrase();
					return;
				}
				navHashAction(hash)();
			});
		});
		window.addEventListener('hashchange', dispatchNavHash);
		document.addEventListener('keydown', function (ev) {
			onActivity();
			var tag = (document.activeElement && document.activeElement.tagName) || '';
			var typing = /^(INPUT|TEXTAREA|SELECT)$/.test(tag)
				|| (document.activeElement && document.activeElement.isContentEditable);
			if (ev.key === '/' && !typing && state.vmk
				&& !document.querySelector('dialog[open]')) {
				ev.preventDefault();
				var q = $('vc-filter-q');
				if (q) q.focus();
			}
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
