/*
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
/**
 * VC-12 guest claim page (VIS-01). Standalone /claim/{id} surface — no
 * session, no check-shell. The unwrapping secret lives in the URL
 * fragment and is never sent; send-mode reveals are consumed atomically
 * server-side (GET claims/{id}); request-mode submissions pin the served
 * pubkey to the fragment fingerprint (SEC-21) and carry a PoW nonce
 * (SEC-B09).
 *
 * Wire contract:
 *   GET  {base}/api/v1/claims/{id}/info   → {mode,status,pass_required,
 *                                          expires_at,sealed_to?,pow_difficulty?}
 *   GET  {base}/api/v1/claims/{id}        → send payload (consuming)
 *   POST {base}/api/v1/claims/{id}/submit → {ok:true}
 * Pass gate: client sends SHA256("vaultcheck-claim-pass-v1|"+pass) hex in
 * the X-VaultCheck-Claim-Pass header (never a query field).
 */
(function () {
	'use strict';

	var CR = window.VaultCrypto;
	var root = document.querySelector('[data-vc-claim-root]');
	var claimId = root ? (root.getAttribute('data-claim-id') || '') : '';

	/* ---------- strings ---------- */
	var island = {};
	try {
		var islandEl = document.getElementById('vc-claim-strings');
		if (islandEl) island = JSON.parse(islandEl.textContent || '{}');
	} catch (e) { island = {}; }
	function S(id) { return island[id] || id; }

	/* ---------- fragment ---------- */
	var frag = (window.location.hash || '').replace(/^#/, '');
	var reqFrag = CR && CR.parseRequestFragment ? CR.parseRequestFragment(frag) : null;
	var fragSecret = reqFrag ? reqFrag.secret : frag;
	var fragFp = reqFrag ? reqFrag.fingerprint : null;

	/* ---------- api ---------- */
	function apiBase() {
		var path = window.location.pathname;
		var idx = path.indexOf('/claim/');
		return (idx >= 0 ? path.slice(0, idx) : path) + '/api/v1/claims/' + encodeURIComponent(claimId);
	}
	async function call(method, suffix, opts) {
		opts = opts || {};
		var headers = { 'Accept': 'application/json' };
		if (opts.passHash) headers['X-VaultCheck-Claim-Pass'] = opts.passHash;
		if (opts.body) headers['Content-Type'] = 'application/json';
		var res = await fetch(apiBase() + (suffix || ''), {
			method: method,
			credentials: 'omit',
			headers: headers,
			body: opts.body ? JSON.stringify(opts.body) : undefined,
		});
		var body = await res.json().catch(function () { return {}; });
		if (!res.ok) {
			var err = new Error(body.error || 'generic_fallback');
			err.code = body.error || 'generic_fallback';
			err.status = res.status;
			throw err;
		}
		return body;
	}

	/* ---------- dom ---------- */
	function $(id) { return document.getElementById(id); }
	function show(name) {
		['vcc-loading', 'vcc-passgate', 'vcc-reveal', 'vcc-secret', 'vcc-submit', 'vcc-sent', 'vcc-dead']
			.forEach(function (id) { $(id).hidden = id !== name; });
		var heading = $(name) && $(name).querySelector('h1');
		if (heading) heading.focus();
	}
	function showDead(title, lead) {
		$('vcc-dead-title').textContent = title;
		$('vcc-dead-lead').textContent = lead || '';
		show('vcc-dead');
	}
	function errToState(code) {
		if (code === 'claim_consumed') {
			showDead(S('This link was already used. Ask the sender to issue a new one.'));
		} else if (code === 'claim_expired') {
			showDead(S('This link has expired. Ask the sender to issue a new one.'));
		} else if (code === 'not_found') {
			showDead(S('This link does not exist. Check that you copied the whole address.'));
		} else if (code === 'rate_limited' || code === 'quota_exceeded') {
			showDead(S('Too many attempts. Please wait and try again.'));
		} else {
			showDead(S('Something went wrong. Please try again.'));
		}
	}
	function setErr(id, text) {
		var elx = $(id);
		if (!elx) return;
		if (text) { elx.textContent = text; elx.hidden = false; }
		else { elx.textContent = ''; elx.hidden = true; }
	}
	function el(tag, attrs, children) {
		var node = document.createElement(tag);
		Object.keys(attrs || {}).forEach(function (k) {
			var v = attrs[k];
			if (v === null || v === undefined || v === false) return;
			if (k === 'class') node.className = v;
			else if (k === 'text') node.textContent = v;
			else node.setAttribute(k, v === true ? '' : String(v));
		});
		(children || []).forEach(function (c) { node.appendChild(c); });
		return node;
	}
	async function sha256Hex(text) {
		var bytes = new TextEncoder().encode(text);
		if (window.crypto && crypto.subtle && crypto.subtle.digest) {
			var buf = await crypto.subtle.digest('SHA-256', bytes);
			return Array.from(new Uint8Array(buf)).map(function (b) {
				return b.toString(16).padStart(2, '0');
			}).join('');
		}
		// crypto.subtle is secure-context-only; plain-http LAN installs lack it.
		// libsodium (already vendored for this page) provides the same SHA-256.
		var s = await CR.sodiumReady();
		return s.to_hex(s.crypto_hash_sha256(bytes));
	}
	function passHash(pass) {
		return sha256Hex('vaultcheck-claim-pass-v1|' + pass);
	}

	/* ---------- send mode ---------- */
	var passGateHash = null;

	async function doReveal() {
		try {
			var payload = await call('GET', '', { passHash: passGateHash });
			var plain;
			if (payload.payload_kind === 'item') {
				var cek = await CR.unsealClaimCek(payload.sealed_cek, fragSecret);
				if (!cek) throw Object.assign(new Error('unseal'), { code: 'generic_fallback' });
				try {
					plain = await CR.openAead(
						payload.ciphertext, cek, CR.itemAad(payload.item_id, payload.item_version));
				} finally {
					CR.wipe(cek);
				}
			} else {
				plain = await CR.openClaimPayload(payload.ciphertext, payload.sealed_cek, fragSecret);
			}
			if (!plain) throw Object.assign(new Error('decrypt'), { code: 'generic_fallback' });
			await renderPayload(plain, payload.payload_kind);
		} catch (e) {
			if (e && e.code === 'claim_pass_required') {
				setErr('vcc-passgate-error',
					passGateHash ? S('Wrong passphrase. Check it with the sender and try again.') : '');
				show('vcc-passgate');
				return;
			}
			errToState(e && e.code);
		}
	}

	function fieldRow(labelText, value, isFile, fileBytes) {
		var valueNode = el('span', { class: 'vc-claim-field__value', text: value });
		var copyBtn = el('button', {
			type: 'button', class: 'vc-btn vc-btn--secondary vc-claim-field__copy',
			text: S(isFile ? 'Download file' : 'Copy'),
		});
		copyBtn.addEventListener('click', function () {
			if (isFile) {
				var blob = new Blob([fileBytes], { type: 'application/octet-stream' });
				var a = document.createElement('a');
				a.href = URL.createObjectURL(blob);
				a.download = value || 'download';
				document.body.appendChild(a); a.click();
				setTimeout(function () { URL.revokeObjectURL(a.href); a.remove(); }, 200);
				return;
			}
			if (navigator.clipboard && navigator.clipboard.writeText) {
				navigator.clipboard.writeText(value).then(function () {
					copyBtn.textContent = S('Copied to clipboard. It will be cleared automatically.');
				}).catch(function () { /* clipboard may be unavailable on http */ });
			}
		});
		return el('div', { class: 'vc-claim-field' }, [
			el('span', { class: 'vc-claim-field__label', text: labelText }),
			el('div', { class: 'vc-claim-field__row' }, [valueNode, copyBtn]),
		]);
	}

	async function renderPayload(plain, kind) {
		var box = $('vcc-secret-fields');
		box.textContent = '';
		var text = new TextDecoder().decode(plain);
		if (kind === 'file') {
			var file;
			try { file = JSON.parse(text); } catch (e) { file = null; }
			if (file && typeof file.file_name === 'string' && typeof file.data_b64 === 'string') {
				box.appendChild(fieldRow(S('File'), file.file_name, true, await CR.fromB64(file.data_b64)));
				show('vcc-secret');
				return;
			}
			box.appendChild(fieldRow(S('File'), S('Download file'), true, plain));
			show('vcc-secret');
			return;
		}
		var item;
		try { item = JSON.parse(text); } catch (e) { item = null; }
		if (item && typeof item === 'object' && (item.title || item.username || item.password || item.url || item.notes)) {
			if (item.title) box.appendChild(fieldRow(S('Title'), item.title));
			if (item.username) box.appendChild(fieldRow(S('Username'), item.username));
			if (item.password) box.appendChild(fieldRow(S('Password'), item.password));
			if (item.url) box.appendChild(fieldRow(S('Website'), item.url));
			if (item.notes) box.appendChild(fieldRow(S('Notes'), item.notes));
		} else {
			box.appendChild(fieldRow(S('Secret'), text));
		}
		show('vcc-secret');
	}

	/* ---------- request mode ---------- */
	var requesterPubkey = null;
	var powDifficulty = 12;

	async function startRequest(meta) {
		// SEC-21: pin the served pubkey to the fragment fingerprint — a
		// hostile server substituting its own key is caught client-side.
		var servedFp = await CR.fingerprint(meta.sealed_to);
		if (!fragFp || servedFp.toLowerCase() !== fragFp) {
			setErr('vcc-fingerprint-error',
				S('The request does not match this link. Do not send anything — the request may have been tampered with.'));
			$('vcc-submit-form').hidden = true;
			show('vcc-submit');
			return;
		}
		requesterPubkey = meta.sealed_to;
		powDifficulty = meta.pow_difficulty || powDifficulty;
		show('vcc-submit');
	}

	async function doSubmit() {
		var title = $('vcc-f-title').value.trim();
		var password = $('vcc-f-password').value;
		var username = $('vcc-f-username').value.trim();
		var url = $('vcc-f-url').value.trim();
		var notes = $('vcc-f-notes').value;
		setErr('vcc-submit-error', '');
		if (!title) { setErr('vcc-submit-error', S('A title is required.')); return; }
		if (!password && !notes) { setErr('vcc-submit-error', S('Please enter the secret to send.')); return; }

		var btn = $('vcc-submit-btn');
		btn.disabled = true;
		btn.textContent = S('Sending…');
		try {
			var nonce = await CR.powSolve(claimId, powDifficulty);
			var plain = JSON.stringify({
				schema: 1, type: 'login', title: title,
				username: username, password: password, url: url, notes: notes,
			});
			var sealed = await CR.sealToPubkey(CR.utf8(plain), requesterPubkey);
			await call('POST', '/submit', {
				passHash: passGateHash,
				body: { sealed_payload: sealed, pow_nonce: nonce },
			});
			show('vcc-sent');
		} catch (e) {
			if (e && e.code === 'pow_required') {
				// Server raised difficulty after a failed/burned attempt —
				// re-read info for the new target and let the user retry.
				try {
					var meta = await call('GET', '/info', { passHash: passGateHash });
					if (meta.pow_difficulty) powDifficulty = meta.pow_difficulty;
					setErr('vcc-submit-error', S('Too many attempts. Please wait and try again.'));
				} catch (e2) { errToState(e2 && e2.code); }
			} else if (e && e.code === 'claim_pass_required') {
				show('vcc-passgate');
			} else {
				errToState(e && e.code);
			}
			btn.disabled = false;
			btn.textContent = S('Send secret');
		}
	}

	/* ---------- boot ---------- */
	async function boot() {
		if (!CR || !fragSecret) {
			errToState('generic_fallback');
			return;
		}
		try { await CR.sodiumReady(); } catch (e) { errToState('generic_fallback'); return; }
		if (!claimId) { errToState('not_found'); return; }

		$('vcc-reveal-btn').addEventListener('click', function () {
			var btn = $('vcc-reveal-btn');
			btn.disabled = true;
			btn.textContent = S('Revealing…');
			doReveal().finally(function () {
				btn.disabled = false;
				btn.textContent = S('Reveal the secret');
			});
		});
		$('vcc-passgate-form').addEventListener('submit', function (ev) {
			ev.preventDefault();
			setErr('vcc-passgate-error', '');
			var pass = $('vcc-passphrase').value;
			passHash(pass).then(function (hash) {
				passGateHash = hash;
				// Re-probe with the pass: non-consuming, and it resolves
				// the mode (request links can carry a pass gate too).
				return call('GET', '/info', { passHash: hash });
			}).then(function (meta) {
				if (meta.mode === 'request') { return startRequest(meta); }
				return doReveal();
			}).catch(function (e) {
				if (e && e.code === 'claim_pass_required') {
					setErr('vcc-passgate-error',
						S('Wrong passphrase. Check it with the sender and try again.'));
				} else {
					errToState(e && e.code);
				}
			});
		});
		$('vcc-submit-form').addEventListener('submit', function (ev) {
			ev.preventDefault();
			doSubmit();
		});

		// Non-consuming info probe picks the flow; nothing is burned here.
		try {
			var meta = await call('GET', '/info', { passHash: passGateHash });
			if (meta.status === 'expired') { errToState('claim_expired'); return; }
			if (meta.status !== 'pending') { errToState('claim_consumed'); return; }
			if (meta.mode === 'request') { await startRequest(meta); return; }
			if (meta.pass_required) { show('vcc-passgate'); return; }
			show('vcc-reveal');
		} catch (e) {
			if (e && e.code === 'claim_pass_required') {
				show('vcc-passgate');
				return;
			}
			errToState(e && e.code);
		}
	}

	if (document.readyState === 'loading') {
		document.addEventListener('DOMContentLoaded', boot);
	} else {
		boot();
	}
})();
