/*
 * SPDX-FileCopyrightText: 2026 Alexander Mäule <info@software-by-design.de>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * VaultCheck client crypto core (VC-04).
 *
 * Zero-knowledge credential vault: VMK/KEK model with libsodium
 * (libsodium-wrappers sumo). The server stores ciphertext only; all
 * key material derives and unwraps client-side.
 *
 * Expects a global `sodium` (libsodium-wrappers sumo) to be loaded
 * before use. Attaches to `globalThis.VaultCrypto` (browser page and
 * Web Worker `self`) and `module.exports` (Node).
 *
 * Canonical wire formats (frozen by crypto-vectors.json, F1–F7):
 *   AEAD envelope : {"v":1,"alg":"xchacha20poly1305-ietf","n":b64(24B),"c":b64}
 *   seal envelope : {"v":1,"alg":"x25519-seal","c":b64}
 *   KDF salt      : effective = SHA256("vaultcheck-kdf-salt-v1|" ‖ salt32)[0:16]
 *   item AAD      : utf8(JSON.stringify({item_id, version, schema:1}))
 *
 * All functions that need the sodium wasm module are async. Pure
 * deterministic helpers (utf8, itemAad, normalizeRecoveryKey,
 * assertKdfFloor, wipe, totpDefault) are sync. There is no
 * `insecure PRNG` anywhere in this file — all randomness comes from
 * libsodium's CSPRNG (`randombytes_buf`).
 */
(function () {
	'use strict';

	// ── sodium resolution ──────────────────────────────────────────────────

	let _sodium = null;
	let _sodiumPromise = null;

	function getSodiumGlobal() {
		const candidates = [];
		if (typeof globalThis !== 'undefined') candidates.push(globalThis);
		if (typeof window !== 'undefined') candidates.push(window);
		if (typeof self !== 'undefined') candidates.push(self);
		for (const c of candidates) {
			if (c && c.sodium) return c.sodium;
		}
		return null;
	}

	async function sodium() {
		if (_sodium) return _sodium;
		if (!_sodiumPromise) {
			_sodiumPromise = (async () => {
				const s = getSodiumGlobal();
				if (!s) throw new Error('libsodium not loaded');
				if (s.ready && typeof s.ready.then === 'function') await s.ready;
				_sodium = s;
				return s;
			})();
		}
		return _sodiumPromise;
	}

	async function sodiumReady() {
		return sodium();
	}

	// ── encoding helpers ───────────────────────────────────────────────────

	const b64Sync = (s, bytes) => s.to_base64(bytes, s.base64_variants.ORIGINAL);
	const fromB64Sync = (s, str) => s.from_base64(str, s.base64_variants.ORIGINAL);

	async function toB64(bytes) {
		const s = await sodium();
		return b64Sync(s, bytes);
	}

	async function fromB64(str) {
		const s = await sodium();
		return fromB64Sync(s, str);
	}

	async function toHex(bytes) {
		const s = await sodium();
		return s.to_hex(bytes);
	}

	async function fromHex(str) {
		const s = await sodium();
		return s.from_hex(str);
	}

	/**
	 * Encode a JS string to UTF-8 bytes (current-realm Uint8Array).
	 * Prefers TextEncoder; falls back to a pure-JS encoder so the
	 * result always matches the realm `Uint8Array` that sodium checks.
	 */
	function utf8(str) {
		if (typeof TextEncoder !== 'undefined') {
			return new TextEncoder().encode(str);
		}
		const encoded = unescape(encodeURIComponent(str));
		const out = new Uint8Array(encoded.length);
		for (let i = 0; i < encoded.length; i++) out[i] = encoded.charCodeAt(i) & 0xff;
		return out;
	}

	/** Decode UTF-8 bytes to a JS string. Uses sodium when available. */
	async function decodeUtf8(bytes) {
		const s = await sodium();
		return s.to_string(bytes);
	}

	/** Zero-fill a byte array in place (key wipe helper). */
	function wipe(bytes) {
		if (bytes && typeof bytes.fill === 'function') bytes.fill(0);
		return bytes;
	}

	/** Bytewise equality over equal-length byte arrays (ADV-01). */
	function bytesEqual(a, b) {
		if (!a || !b || a.length !== b.length) return false;
		let d = 0;
		for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i];
		return d === 0;
	}

	/** True iff `obj` is a non-array object with exactly `keys` (ADV-07). */
	function hasExactKeys(obj, keys) {
		if (!obj || typeof obj !== 'object' || Array.isArray(obj)) return false;
		const actual = Object.keys(obj);
		if (actual.length !== keys.length) return false;
		for (const k of keys) {
			if (!Object.prototype.hasOwnProperty.call(obj, k)) return false;
		}
		return true;
	}

	// ── randomness (libsodium CSPRNG only — never insecure PRNG) ─────────────

	async function randomBytes(n) {
		const s = await sodium();
		return s.randombytes_buf(n);
	}

	async function randomKey() {
		const s = await sodium();
		return s.crypto_secretbox_keygen();
	}

	/**
	 * Unbiased integer in [0, max) via rejection sampling on
	 * randombytes_buf. Rejects draws ≥ floor(range/max)*max, then
	 * reduces mod max — no modulo bias.
	 */
	async function randomIntBelow(max) {
		if (!Number.isSafeInteger(max) || max < 1) {
			throw new RangeError('randomIntBelow: max must be a positive integer');
		}
		if (max === 1) return 0;
		const s = await sodium();
		let nbytes = 0;
		for (let v = max - 1; v > 0; v = Math.floor(v / 256)) nbytes++;
		const range = Math.pow(256, nbytes);
		const limit = Math.floor(range / max) * max;
		let x;
		do {
			const buf = s.randombytes_buf(nbytes);
			x = 0;
			for (let i = 0; i < nbytes; i++) x = x * 256 + buf[i];
		} while (x >= limit);
		return x % max;
	}

	// ── KDF (Argon2id) ─────────────────────────────────────────────────────

	/** Spec profile (RFC 9106 recommended): 64 MiB, t=3, p=1, 32 B out. */
	const KDF_SPEC = { m: 65536, t: 3, p: 1, outLen: 32 };

	/** OWASP floor (19 MiB): clients hard-refuse anything below. */
	const KDF_FLOOR = { m: 19456, t: 2, p: 1 };

	/**
	 * Hard-fail below the KDF floor (hostile-server downgrade defense,
	 * VC-01). Throws an Error with `.code === 'kdf_params_unsupported'`.
	 */
	function assertKdfFloor(params) {
		if (!params || params.m < KDF_FLOOR.m || params.t < KDF_FLOOR.t || params.p < KDF_FLOOR.p) {
			const e = new Error('kdf_params_unsupported');
			e.code = 'kdf_params_unsupported';
			throw e;
		}
	}

	/**
	 * F1: libsodium crypto_pwhash requires a 16-byte salt; the stored
	 * salt is an independent 32-byte CSPRNG value. Effective salt is
	 * SHA256("vaultcheck-kdf-salt-v1|" ‖ salt32raw)[0:16].
	 */
	async function effectiveSalt(salt32B64) {
		const s = await sodium();
		const salt32 = fromB64Sync(s, salt32B64);
		const prefix = utf8('vaultcheck-kdf-salt-v1|');
		const msg = new Uint8Array(prefix.length + salt32.length);
		msg.set(prefix);
		msg.set(salt32, prefix.length);
		return s.crypto_hash_sha256(msg).slice(0, 16);
	}

	/**
	 * Derive a KEK from a secret string (passphrase or normalized
	 * recovery key) and a stored 32-byte salt (base64). Argon2id via
	 * crypto_pwhash(outLen, passwd, salt16, opsLimit=t, memLimit=m*1024).
	 */
	async function deriveKek(secretString, salt32B64, params) {
		const p = params || KDF_SPEC;
		assertKdfFloor(p);
		const s = await sodium();
		const eff = await effectiveSalt(salt32B64);
		const outLen = p.outLen || 32;
		return s.crypto_pwhash(outLen, utf8(secretString), eff, p.t, p.m * 1024,
			s.crypto_pwhash_ALG_ARGON2ID13);
	}

	// ── AEAD envelope (F3: XChaCha20-Poly1305-IETF) ────────────────────────

	const ALG_AEAD = 'xchacha20poly1305-ietf';
	const ALG_SEAL = 'x25519-seal';

	async function sealAead(plainBytes, key32, aadBytes, nonceOverrideB64) {
		const s = await sodium();
		const nonce = nonceOverrideB64 ? fromB64Sync(s, nonceOverrideB64)
			: s.randombytes_buf(s.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES);
		// libsodium-wrappers signature: encrypt(message, ad, secretNonce|null, nonce, key)
		const ct = s.crypto_aead_xchacha20poly1305_ietf_encrypt(plainBytes, aadBytes, null, nonce, key32);
		return JSON.stringify({ v: 1, alg: ALG_AEAD, n: b64Sync(s, nonce), c: b64Sync(s, ct) });
	}

	/**
	 * Returns plaintext bytes, or null on any failure — never throws.
	 * ADV-07 pinning: env.v must be strictly 1, env.alg must be exactly
	 * ALG_AEAD (never branch on it), and env must have exactly the keys
	 * {v, alg, n, c}. Anything else is null (alg-confusion defense).
	 */
	async function openAead(envelopeJson, key32, aadBytes) {
		const s = await sodium();
		try {
			const env = JSON.parse(envelopeJson);
			if (!hasExactKeys(env, ['v', 'alg', 'n', 'c'])) return null;
			if (env.v !== 1 || env.alg !== ALG_AEAD) return null;
			if (typeof env.n !== 'string' || typeof env.c !== 'string') return null;
			// decrypt(secretNonce|null, ciphertext, ad, nonce, key)
			return s.crypto_aead_xchacha20poly1305_ietf_decrypt(null,
				fromB64Sync(s, env.c), aadBytes, fromB64Sync(s, env.n), key32);
		} catch (e) {
			return null;
		}
	}

	/**
	 * Wrap key material under another key with a domain label as AAD:
	 * aad = utf8(label). nonceOverride (base64) is for test vectors.
	 */
	async function wrapKey(keyBytes, wrappingKey, label, nonceOverrideB64) {
		return sealAead(keyBytes, wrappingKey, utf8(label), nonceOverrideB64);
	}

	async function unwrapKey(envelope, wrappingKey, label) {
		return openAead(envelope, wrappingKey, utf8(label));
	}

	// ── X25519 keypair / sealed box ────────────────────────────────────────

	async function generateKeypair() {
		const s = await sodium();
		const kp = s.crypto_box_keypair();
		return {
			publicKeyB64: b64Sync(s, kp.publicKey),
			secretKey: kp.privateKey,
			publicKey: kp.publicKey,
		};
	}

	/** Deterministic keypair from a 32-byte seed (tests/vectors only). */
	async function keypairFromSeed(seed32) {
		const s = await sodium();
		const kp = s.crypto_box_seed_keypair(seed32);
		return {
			publicKeyB64: b64Sync(s, kp.publicKey),
			secretKey: kp.privateKey,
			publicKey: kp.publicKey,
		};
	}

	async function sealToPubkey(plainBytes, publicKeyB64) {
		const s = await sodium();
		const pk = fromB64Sync(s, publicKeyB64);
		const ct = s.crypto_box_seal(plainBytes, pk);
		return JSON.stringify({ v: 1, alg: ALG_SEAL, c: b64Sync(s, ct) });
	}

	/**
	 * Returns plaintext bytes, or null on any failure — never throws.
	 * ADV-07 pinning: env.v must be strictly 1, env.alg must be exactly
	 * ALG_SEAL, and env must have exactly the keys {v, alg, c}.
	 */
	async function unsealFromPubkey(envelopeJson, publicKeyBytes, secretKeyBytes) {
		const s = await sodium();
		try {
			const env = JSON.parse(envelopeJson);
			if (!hasExactKeys(env, ['v', 'alg', 'c'])) return null;
			if (env.v !== 1 || env.alg !== ALG_SEAL) return null;
			if (typeof env.c !== 'string') return null;
			return s.crypto_box_seal_open(fromB64Sync(s, env.c), publicKeyBytes, secretKeyBytes);
		} catch (e) {
			return null;
		}
	}

	async function fingerprint(publicKeyB64) {
		const s = await sodium();
		return s.to_hex(s.crypto_hash_sha256(fromB64Sync(s, publicKeyB64)));
	}

	// RFC 4648 base32, no padding.
	const B32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

	function base32Encode(bytes) {
		let out = '';
		let bits = 0;
		let bitCount = 0;
		for (let i = 0; i < bytes.length; i++) {
			bits = (bits << 8) | bytes[i];
			bitCount += 8;
			while (bitCount >= 5) {
				bitCount -= 5;
				out += B32_ALPHABET[(bits >>> bitCount) & 31];
			}
		}
		if (bitCount > 0) {
			out += B32_ALPHABET[(bits << (5 - bitCount)) & 31];
		}
		return out;
	}

	/**
	 * VC-11 pairing fingerprint: base32(pubkey)[:12], lowercase.
	 * (Spec writes `base32(pubkey)[:12]`; we lowercase for display.)
	 */
	async function pubkeyBase32Short(publicKeyB64) {
		const s = await sodium();
		return base32Encode(fromB64Sync(s, publicKeyB64)).toLowerCase().slice(0, 12);
	}

	// ── Recovery key (F5) ──────────────────────────────────────────────────

	/**
	 * 31-char unambiguous alphabet (excludes 0/O/1/I/L). 32 chars gives
	 * ≈158-bit entropy — above the spec's 128-bit floor (31^32).
	 */
	const RECOVERY_ALPHABET = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789';
	const RECOVERY_LEN = 32;

	async function generateRecoveryKey() {
		let normalized = '';
		for (let i = 0; i < RECOVERY_LEN; i++) {
			normalized += RECOVERY_ALPHABET[await randomIntBelow(RECOVERY_ALPHABET.length)];
		}
		const display = normalized.replace(/(.{4})(?=.)/g, '$1-');
		return { display, normalized };
	}

	// ADV-11 drop-set (code points): ASCII '-' + Unicode dashes/minus +
	// the frozen whitespace set. Everything not dropped, not ASCII
	// a-z (mapped to A-Z), and not in RECOVERY_ALPHABET is a hard reject.
	const RECOVERY_DROP = new Set([
		0x002d, // '-' HYPHEN-MINUS
		0x2010, 0x2011, 0x2012, 0x2013, 0x2014, // hyphen .. em dash
		0x2212, // minus sign
		0x00a0, // no-break space
		0x2000, 0x2001, 0x2002, 0x2003, 0x2004, 0x2005,
		0x2006, 0x2007, 0x2008, 0x2009, 0x200a, // en quad .. hair space
		0x202f, 0x205f, 0x3000, // narrow nbsp, medium math space, ideographic space
		0xfeff, // zero width no-break space / BOM
		0x2028, 0x2029, // line / paragraph separator
		0x0020, 0x0009, 0x000a, 0x000d, // ASCII space, tab, LF, CR
	]);

	/**
	 * ADV-11 ordered normalisation pipeline (sync, null on any reject):
	 *   (1) Unicode NFC (`String.prototype.normalize('NFC')`);
	 *   (2) iterate code points: drop RECOVERY_DROP chars, map ASCII
	 *       a-z to A-Z by code-point arithmetic (never locale
	 *       `toUpperCase()`), keep RECOVERY_ALPHABET chars, hard-reject
	 *       (null) on ANY other char — confusables (Cyrillic, fullwidth,
	 *       ß, …) must never pass through to the KDF;
	 *   (3) final length must be exactly 32.
	 */
	function normalizeRecoveryKey(input) {
		if (typeof input !== 'string') return null;
		const nfc = input.normalize('NFC');
		let out = '';
		for (const ch of nfc) {
			const cp = ch.codePointAt(0);
			if (RECOVERY_DROP.has(cp)) continue;
			if (cp >= 0x61 && cp <= 0x7a) { // ASCII a-z -> A-Z
				const up = String.fromCharCode(cp - 0x20);
				if (RECOVERY_ALPHABET.indexOf(up) < 0) return null;
				out += up;
				continue;
			}
			if (RECOVERY_ALPHABET.indexOf(ch) >= 0) {
				out += ch;
				continue;
			}
			return null;
		}
		if (out.length !== RECOVERY_LEN) return null;
		return out;
	}

	// ── Vault orchestration (VC-01) ────────────────────────────────────────

	const LABEL_VMK_PASS = 'vc-vmk-pass-v1';
	const LABEL_VMK_RECOVERY = 'vc-vmk-recovery-v1';
	const LABEL_SK = 'vc-sk-v1';

	/**
	 * Create fresh vault key material.
	 *   vmk  = random32
	 *   salt/salt2 = independent random32 each (SEC-A01 — never reused)
	 *   wrappedVmkPass     = wrap(vmk, KEK_pass, 'vc-vmk-pass-v1')
	 *   wrappedVmkRecovery = wrap(vmk, KEK_rec,  'vc-vmk-recovery-v1')
	 *   wrappedSk          = wrap(X25519 secret, vmk, 'vc-sk-v1')
	 */
	async function initVault(passphrase) {
		const vmk = await randomBytes(32);
		const salt = await randomBytes(32);
		let salt2 = await randomBytes(32); // independent — NEVER reuse salt
		// ADV-01: enforce salt != salt2 at construction (CSPRNG redraw).
		while (bytesEqual(salt, salt2)) {
			salt2 = await randomBytes(32);
		}
		const saltB64 = await toB64(salt);
		const salt2B64 = await toB64(salt2);
		const recovery = await generateRecoveryKey();
		const kekPass = await deriveKek(passphrase, saltB64, KDF_SPEC);
		const kekRec = await deriveKek(recovery.normalized, salt2B64, KDF_SPEC);
		const keypair = await generateKeypair();
		const wrappedVmkPass = await wrapKey(vmk, kekPass, LABEL_VMK_PASS);
		const wrappedVmkRecovery = await wrapKey(vmk, kekRec, LABEL_VMK_RECOVERY);
		const wrappedSk = await wrapKey(keypair.secretKey, vmk, LABEL_SK);
		return {
			vmk,
			kekPass,
			kekRec,
			recoveryDisplay: recovery.display,
			recoveryNormalized: recovery.normalized,
			saltB64,
			salt2B64,
			pubkeyB64: keypair.publicKeyB64,
			wrappedVmkPass,
			wrappedVmkRecovery,
			wrappedSk,
		};
	}

	function blobSalt(blob) {
		return blob.saltB64 || blob.salt || (blob.kdf && blob.kdf.salt) || null;
	}
	function blobSalt2(blob) {
		return blob.salt2B64 || blob.salt2 || (blob.kdfRec && blob.kdfRec.salt) || null;
	}
	function blobParams(blob) {
		return blob.kdf && blob.kdf.m ? blob.kdf : KDF_SPEC;
	}
	function blobField(blob, camel, snake) {
		return blob[camel] !== undefined ? blob[camel] : blob[snake];
	}

	/**
	 * Unlock with passphrase. blob carries salt, wrappedVmkPass,
	 * wrappedSk, pubkey (camelCase or snake_case accepted).
	 * Returns {vmk, secretKey, pubkeyB64} or null — wrong secret is an
	 * AEAD failure, never a throw.
	 */
	async function unlockVault(blob, passphrase) {
		try {
			const saltB64 = blobSalt(blob);
			if (!saltB64) return null;
			const kek = await deriveKek(passphrase, saltB64, blobParams(blob));
			const vmk = await unwrapKey(blobField(blob, 'wrappedVmkPass', 'wrapped_vmk_pass'), kek, LABEL_VMK_PASS);
			if (!vmk) return null;
			const secretKey = await unwrapKey(blobField(blob, 'wrappedSk', 'wrapped_sk'), vmk, LABEL_SK);
			if (!secretKey) return null;
			return { vmk, secretKey, pubkeyB64: blobField(blob, 'pubkeyB64', 'pubkey') || blob.pubkey || null };
		} catch (e) {
			return null;
		}
	}

	/**
	 * Unlock with a recovery key (any formatting — normalize first).
	 * Uses salt2 + wrappedVmkRecovery. Same return as unlockVault.
	 */
	async function unlockVaultRecovery(blob, recoveryInput) {
		try {
			const normalized = normalizeRecoveryKey(recoveryInput);
			if (!normalized) return null;
			const salt2B64 = blobSalt2(blob);
			if (!salt2B64) return null;
			const kekRec = await deriveKek(normalized, salt2B64, blobParams(blob));
			const vmk = await unwrapKey(blobField(blob, 'wrappedVmkRecovery', 'wrapped_vmk_recovery'), kekRec, LABEL_VMK_RECOVERY);
			if (!vmk) return null;
			const secretKey = await unwrapKey(blobField(blob, 'wrappedSk', 'wrapped_sk'), vmk, LABEL_SK);
			if (!secretKey) return null;
			return { vmk, secretKey, pubkeyB64: blobField(blob, 'pubkeyB64', 'pubkey') || blob.pubkey || null };
		} catch (e) {
			return null;
		}
	}

	// ── Items (F2/F7) ──────────────────────────────────────────────────────

	/**
	 * F2 + ADV-04: AAD = utf8(JSON.stringify({item_id, version, schema:1}))
	 * with exactly this key order, no spaces (JS `JSON.stringify` leaves
	 * `/` and non-ASCII raw — PHP must use JSON_UNESCAPED_SLASHES |
	 * JSON_UNESCAPED_UNICODE to match byte-for-byte). `version` must be a
	 * safe integer in [1, 2147483647], else throw
	 * `Error('item_aad_version_invalid')`. Sync.
	 */
	function itemAad(itemId, version) {
		if (!Number.isSafeInteger(version) || version < 1 || version > 2147483647) {
			const e = new Error('item_aad_version_invalid');
			e.code = 'item_aad_version_invalid';
			throw e;
		}
		return utf8(JSON.stringify({ item_id: itemId, version: version, schema: 1 }));
	}

	function concatBytes(a, b) {
		const out = new Uint8Array(a.length + b.length);
		out.set(a);
		out.set(b, a.length);
		return out;
	}

	/**
	 * Encrypt an item plaintext (JSON string) under a fresh CEK.
	 *   ciphertext = sealAead(pt, cek, aad)
	 *   wrappedCek = sealAead(cek, zoneKey, aad ‖ '|cek-v1')
	 * cekOverrideB64 / nonceOverrideB64 / cekWrapNonceOverrideB64 exist
	 * for test vectors; production calls leave them undefined (fresh
	 * random CEK + fresh random nonces per write).
	 */
	async function encryptItem(plaintextString, zoneKey32, itemId, version,
		cekOverrideB64, nonceOverrideB64, cekWrapNonceOverrideB64) {
		const s = await sodium();
		const cek = cekOverrideB64 ? fromB64Sync(s, cekOverrideB64) : await randomBytes(32);
		const aad = itemAad(itemId, version);
		const ciphertext = await sealAead(utf8(plaintextString), cek, aad, nonceOverrideB64);
		const wrappedCek = await sealAead(cek, zoneKey32,
			concatBytes(aad, utf8('|cek-v1')), cekWrapNonceOverrideB64);
		return { ciphertext, wrappedCek };
	}

	/**
	 * Decrypt an item: unwrap CEK under the zone key, then open the
	 * ciphertext. Returns the plaintext string, or null on any failure.
	 */
	async function decryptItem(ciphertext, wrappedCek, zoneKey32, itemId, version) {
		let aad;
		try {
			aad = itemAad(itemId, version);
		} catch (e) {
			return null; // invalid version (ADV-04): fail closed, never throw
		}
		const cek = await openAead(wrappedCek, zoneKey32, concatBytes(aad, utf8('|cek-v1')));
		if (!cek) return null;
		const pt = await openAead(ciphertext, cek, aad);
		if (!pt) return null;
		try {
			return await decodeUtf8(pt);
		} catch (e) {
			return null;
		}
	}

	// ── TOTP (RFC 6238) ────────────────────────────────────────────────────

	/** SEC-B04: SHA-256 default for new items; SHA-1 legacy only. Sync. */
	function totpDefault() {
		return { algo: 'sha256', digits: 6, period: 30 };
	}

	/**
	 * Pure-JS SHA-1 (FIPS 180-1). Needed for legacy HMAC-SHA1 TOTP
	 * secrets; libsodium has no SHA-1. Standard implementation.
	 */
	function sha1Pure(message) {
		const ml = message.length;
		const bitLenHi = Math.floor(ml / 0x20000000); // (ml*8) / 2^32
		const bitLenLo = (ml << 3) >>> 0;
		const withPad = ml + 1;
		const padLen = (56 - (withPad % 64) + 64) % 64;
		const total = withPad + padLen + 8;
		const msg = new Uint8Array(total);
		msg.set(message);
		msg[ml] = 0x80;
		const dv = new DataView(msg.buffer);
		dv.setUint32(total - 8, bitLenHi >>> 0);
		dv.setUint32(total - 4, bitLenLo);

		let h0 = 0x67452301, h1 = 0xEFCDAB89, h2 = 0x98BADCFE, h3 = 0x10325476, h4 = 0xC3D2E1F0;
		const w = new Uint32Array(80);
		const rotl = (x, n) => ((x << n) | (x >>> (32 - n))) >>> 0;

		for (let off = 0; off < total; off += 64) {
			for (let t = 0; t < 16; t++) w[t] = dv.getUint32(off + t * 4);
			for (let t = 16; t < 80; t++) w[t] = rotl(w[t - 3] ^ w[t - 8] ^ w[t - 14] ^ w[t - 16], 1);
			let a = h0, b = h1, c = h2, d = h3, e = h4;
			for (let t = 0; t < 80; t++) {
				let f, k;
				if (t < 20) { f = (b & c) | (~b & d); k = 0x5A827999; }
				else if (t < 40) { f = b ^ c ^ d; k = 0x6ED9EBA1; }
				else if (t < 60) { f = (b & c) | (b & d) | (c & d); k = 0x8F1BBCDC; }
				else { f = b ^ c ^ d; k = 0xCA62C1D6; }
				const tmp = (rotl(a, 5) + f + e + k + w[t]) >>> 0;
				e = d; d = c; c = rotl(b, 30); b = a; a = tmp;
			}
			h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0;
			h3 = (h3 + d) >>> 0; h4 = (h4 + e) >>> 0;
		}
		const out = new Uint8Array(20);
		const odv = new DataView(out.buffer);
		odv.setUint32(0, h0); odv.setUint32(4, h1); odv.setUint32(8, h2);
		odv.setUint32(12, h3); odv.setUint32(16, h4);
		return out;
	}

	/** HMAC with a caller-supplied hash function and block size. */
	function hmacWith(hashFn, blockSize, keyBytes, messageBytes) {
		let key = keyBytes;
		if (key.length > blockSize) key = hashFn(key);
		const kPadded = new Uint8Array(blockSize);
		kPadded.set(key);
		const inner = new Uint8Array(blockSize + messageBytes.length);
		const outerHead = new Uint8Array(blockSize);
		for (let i = 0; i < blockSize; i++) {
			inner[i] = kPadded[i] ^ 0x36;
			outerHead[i] = kPadded[i] ^ 0x5c;
		}
		inner.set(messageBytes, blockSize);
		const innerHash = hashFn(inner);
		const outer = new Uint8Array(blockSize + innerHash.length);
		outer.set(outerHead);
		outer.set(innerHash, blockSize);
		return hashFn(outer);
	}

	/**
	 * RFC 6238 TOTP. secretBytes = raw TOTP secret. Options:
	 *   algo: 'sha1' | 'sha256' | 'sha512' (default 'sha256')
	 *   digits: 6 | 8 (default 6)
	 *   period: seconds, 15..60 (default 30)
	 *   t: unix seconds (default now)
	 * Returns {code, expiresIn}. Throws `.code='totp_params_unsupported'`
	 * on out-of-range parameters.
	 */
	function otpParamsError() {
		const e = new Error('totp_params_unsupported');
		e.code = 'totp_params_unsupported';
		return e;
	}

	function otpCounterMessage(counter) {
		const msg = new Uint8Array(8);
		const mdv = new DataView(msg.buffer);
		mdv.setUint32(0, Math.floor(counter / 0x100000000));
		mdv.setUint32(4, counter >>> 0);
		return msg;
	}

	async function otpHmac(secretBytes, msg, algo) {
		if (algo === 'sha1') return hmacWith(sha1Pure, 64, secretBytes, msg);
		const s = await sodium();
		const hashFn = algo === 'sha256'
			? ((b) => s.crypto_hash_sha256(b))
			: ((b) => s.crypto_hash_sha512(b));
		return hmacWith(hashFn, algo === 'sha256' ? 64 : 128, secretBytes, msg);
	}

	/** RFC 4226 §5.3 dynamic truncation → 31-bit integer. */
	function otpDynamicTruncate(hash) {
		const offset = hash[hash.length - 1] & 0x0f;
		return (((hash[offset] & 0x7f) << 24)
			| ((hash[offset + 1] & 0xff) << 16)
			| ((hash[offset + 2] & 0xff) << 8)
			| (hash[offset + 3] & 0xff)) >>> 0;
	}

	const STEAM_ALPHABET = '23456789BCDFGHJKMNPQRTVWXY';

	async function totp(secretBytes, options) {
		const opts = options || {};
		const steam = opts.encoding === 'steam';
		/* Steam Guard is SHA-1 / 30 s by definition; digits:5 is display-only
		   and must never reach the numeric path (AC-71). */
		const algo = steam ? 'sha1' : (opts.algo || 'sha256');
		const digits = steam ? 5 : (opts.digits === undefined ? 6 : opts.digits);
		const period = steam ? 30 : (opts.period === undefined ? 30 : opts.period);
		const t = opts.t === undefined ? Math.floor(Date.now() / 1000) : Math.floor(opts.t);
		if ((algo !== 'sha1' && algo !== 'sha256' && algo !== 'sha512')
			|| (steam ? (opts.digits !== undefined && opts.digits !== 5) : (digits !== 6 && digits !== 8))
			|| !(period >= 15 && period <= 60)) {
			throw otpParamsError();
		}
		const counter = Math.floor(t / period);
		const hash = await otpHmac(secretBytes, otpCounterMessage(counter), algo);
		const binary = otpDynamicTruncate(hash);
		if (steam) {
			let value = binary;
			let code = '';
			for (let i = 0; i < 5; i++) {
				code += STEAM_ALPHABET[value % 26];
				value = Math.floor(value / 26);
			}
			return { code, expiresIn: period - (t % period) };
		}
		const code = String(binary % Math.pow(10, digits)).padStart(digits, '0');
		return { code, expiresIn: period - (t % period) };
	}

	/**
	 * RFC 4226 HOTP. Options: algo (sha1|sha256|sha512), digits (6|8),
	 * counter (safe integer >= 0). Throws totp_params_unsupported on
	 * invalid parameters. Never mutates the counter.
	 */
	async function hotp(secretBytes, options) {
		const opts = options || {};
		const algo = opts.algo || 'sha256';
		const digits = opts.digits === undefined ? 6 : opts.digits;
		const counter = opts.counter === undefined ? 0 : opts.counter;
		if ((algo !== 'sha1' && algo !== 'sha256' && algo !== 'sha512')
			|| (digits !== 6 && digits !== 8)
			|| !Number.isSafeInteger(counter) || counter < 0) {
			throw otpParamsError();
		}
		const hash = await otpHmac(secretBytes, otpCounterMessage(counter), algo);
		const binary = otpDynamicTruncate(hash);
		const code = String(binary % Math.pow(10, digits)).padStart(digits, '0');
		return { code, counter };
	}

	// ── Password generation (CSPRNG, unambiguous charset) ──────────────────

	/**
	 * Visually unambiguous charset: excludes I/L/O (upper), i/l/o
	 * (lower) and 0/1 (digits) so generated passwords survive being
	 * read aloud or photographed. 74 symbols, each picked with the
	 * unbiased rejection sampler — no modulo bias.
	 */
	const PASSWORD_CHARSET =
		'ABCDEFGHJKMNPQRSTUVWXYZ' + // 23 upper (no I, L, O)
		'abcdefghjkmnpqrstuvwxyz' + // 23 lower (no i, l, o)
		'23456789' +                // 8 digits (no 0, 1)
		'!@#$%^&*()-_=+[]{}<>?';    // 20 symbols

	async function generatePassword(length) {
		const len = length === undefined ? 20 : length;
		let out = '';
		for (let i = 0; i < len; i++) {
			out += PASSWORD_CHARSET[await randomIntBelow(PASSWORD_CHARSET.length)];
		}
		return out;
	}

	async function generatePin(digits) {
		const len = digits === undefined ? 6 : digits;
		let out = '';
		for (let i = 0; i < len; i++) out += String(await randomIntBelow(10));
		return out;
	}

	/** Pick n words (with replacement) from a word list — passphrase presets. */
	async function pickWord(words, n) {
		const out = [];
		for (let i = 0; i < n; i++) out.push(words[await randomIntBelow(words.length)]);
		return out;
	}

	// ── Claim links (VC-12, freeze F13–F15) ────────────────────────────────
	//
	// The unwrapping secret lives in the URL fragment and never reaches
	// the server. claimUnwrapKey = SHA256("vaultcheck-claim-unwrap-v1|" ‖
	// secretBytes); the item/freeform CEK is AEAD-sealed under it with
	// AAD 'vaultcheck-claim-ceck-v1' (exactly 48 B decoded, like every
	// wrapped key). Request mode additionally binds the requester pubkey
	// fingerprint into the fragment (SEC-21): the submit page derives
	// the fingerprint from the served pubkey and refuses on mismatch.

	const CLAIM_CEKK_AAD = 'vaultcheck-claim-ceck-v1';
	const CLAIM_PAYLOAD_AAD = 'vaultcheck-claim-payload-v1';
	const CLAIM_UNWRAP_PREFIX = 'vaultcheck-claim-unwrap-v1|';

	function toB64UrlSync(s, bytes) {
		return b64Sync(s, bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
	}

	function fromB64UrlSync(s, str) {
		let std = String(str).replace(/-/g, '+').replace(/_/g, '/');
		while (std.length % 4 !== 0) std += '=';
		return fromB64Sync(s, std);
	}

	async function claimUnwrapKey(fragmentSecretB64u) {
		const s = await sodium();
		const secret = fromB64UrlSync(s, fragmentSecretB64u);
		const prefix = utf8(CLAIM_UNWRAP_PREFIX);
		const msg = new Uint8Array(prefix.length + secret.length);
		msg.set(prefix);
		msg.set(secret, prefix.length);
		return s.crypto_hash_sha256(msg);
	}

	/** Unwrap an item CEK under its zone key (VC-12 issuance path). */
	async function unwrapItemCek(wrappedCek, zoneKey32, itemId, version) {
		let aad;
		try {
			aad = itemAad(itemId, version);
		} catch (e) {
			return null;
		}
		const cek = await openAead(wrappedCek, zoneKey32, concatBytes(aad, utf8('|cek-v1')));
		return cek && cek.length === 32 ? cek : null;
	}

	async function sealClaimCek(cekBytes, fragmentSecretB64u) {
		const key = await claimUnwrapKey(fragmentSecretB64u);
		try {
			return await sealAead(cekBytes, key, utf8(CLAIM_CEKK_AAD));
		} finally {
			wipe(key);
		}
	}

	async function unsealClaimCek(envelopeJson, fragmentSecretB64u) {
		const key = await claimUnwrapKey(fragmentSecretB64u);
		try {
			const cek = await openAead(envelopeJson, key, utf8(CLAIM_CEKK_AAD));
			return cek && cek.length === 32 ? cek : null;
		} finally {
			wipe(key);
		}
	}

	/**
	 * Freeform claim payload: fresh random key K seals the plaintext,
	 * K itself is sealed under the fragment-derived key. Returns the
	 * two envelopes the server stores ({ciphertext, sealed_cek}).
	 */
	async function createClaimPayload(plainBytes, fragmentSecretB64u) {
		const k = await randomBytes(32);
		try {
			const ciphertext = await sealAead(plainBytes, k, utf8(CLAIM_PAYLOAD_AAD));
			const sealed = await sealClaimCek(k, fragmentSecretB64u);
			return { ciphertext, sealed_cek: sealed };
		} finally {
			wipe(k);
		}
	}

	async function openClaimPayload(ciphertext, sealedCek, fragmentSecretB64u) {
		const k = await unsealClaimCek(sealedCek, fragmentSecretB64u);
		if (!k) return null;
		try {
			return await openAead(ciphertext, k, utf8(CLAIM_PAYLOAD_AAD));
		} finally {
			wipe(k);
		}
	}

	/** Request-mode fragment: "<secretB64u>.<sha256hex(pubkey)>". */
	async function requestFragment(secretB64u, publicKeyB64) {
		return secretB64u + '.' + (await fingerprint(publicKeyB64));
	}

	function parseRequestFragment(fragment) {
		if (typeof fragment !== 'string') return null;
		const dot = fragment.indexOf('.');
		if (dot < 1) return null;
		const secret = fragment.slice(0, dot);
		const fp = fragment.slice(dot + 1);
		if (!/^[A-Za-z0-9_-]{16,}$/.test(secret) || !/^[0-9a-f]{64}$/.test(fp)) return null;
		return { secret, fingerprint: fp };
	}

	/**
	 * Lightweight proof-of-work for request-mode submits (SEC-B09):
	 * SHA256(challenge + '|' + nonce) must start with `difficultyBits`
	 * zero bits. Difficulty grows with failed attempts server-side.
	 */
	async function powHashHex(challenge, nonce) {
		const s = await sodium();
		return s.to_hex(s.crypto_hash_sha256(utf8(String(challenge) + '|' + String(nonce))));
	}

	function powLeadingZeroBits(hashBytes) {
		let bits = 0;
		for (let i = 0; i < hashBytes.length; i++) {
			const b = hashBytes[i];
			if (b === 0) { bits += 8; continue; }
			let v = b;
			while ((v & 0x80) === 0) { bits++; v <<= 1; }
			break;
		}
		return bits;
	}

	async function powVerify(challenge, nonce, difficultyBits) {
		const s = await sodium();
		const h = s.crypto_hash_sha256(utf8(String(challenge) + '|' + String(nonce)));
		return powLeadingZeroBits(h) >= difficultyBits;
	}

	async function powSolve(challenge, difficultyBits) {
		const s = await sodium();
		for (let nonce = 0; nonce < 100000000; nonce++) {
			const h = s.crypto_hash_sha256(utf8(String(challenge) + '|' + String(nonce)));
			if (powLeadingZeroBits(h) >= difficultyBits) return nonce;
		}
		throw new Error('pow_solve_exhausted');
	}

	// ── Encrypted export (VC-17, freeze F16) ───────────────────────────────
	//
	// .vcx manifest authenticity = HMAC-SHA256 under a VMK-derived key
	// over the canonical manifest JSON (exported_at + vault version +
	// each collection key_version, SEC-A06). The server cannot forge
	// it: producing a valid MAC requires the VMK, which never leaves
	// the client.

	const EXPORT_MAC_PREFIX = 'vaultcheck-export-mac-v1|';

	function exportManifestCanonical(manifest) {
		const kv = (manifest && manifest.collection_key_versions) || {};
		const pairs = Object.keys(kv)
			.map((k) => [Number(k), Number(kv[k])])
			.filter(([id, v]) => Number.isSafeInteger(id) && Number.isSafeInteger(v))
			.sort((a, b) => a[0] - b[0])
			.map(([id, v]) => JSON.stringify(String(id)) + ':' + String(v))
			.join(',');
		return '{"collection_key_versions":{' + pairs + '},'
			+ '"exported_at":' + JSON.stringify(String((manifest || {}).exported_at || '')) + ','
			+ '"format_version":' + String(Number((manifest || {}).format_version) || 1) + ','
			+ '"vault_version":' + String(Number((manifest || {}).vault_version) || 0) + '}';
	}

	async function exportMacKey(vmkBytes) {
		const s = await sodium();
		const prefix = utf8(EXPORT_MAC_PREFIX);
		const msg = new Uint8Array(prefix.length + vmkBytes.length);
		msg.set(prefix);
		msg.set(vmkBytes, prefix.length);
		return s.crypto_hash_sha256(msg);
	}

	async function signExportManifest(manifest, vmkBytes) {
		const s = await sodium();
		const key = await exportMacKey(vmkBytes);
		try {
			const msg = utf8(exportManifestCanonical(manifest));
			let mac;
			if (typeof s.crypto_hash_hmacsha256 === 'function') {
				mac = s.crypto_hash_hmacsha256(msg, key);
			} else {
				mac = hmacWith((m) => s.crypto_hash_sha256(m), 64, key, msg);
			}
			return s.to_hex(mac);
		} finally {
			wipe(key);
		}
	}

	async function verifyExportManifest(manifest, macHex, vmkBytes) {
		if (typeof macHex !== 'string' || !/^[0-9a-f]{64}$/.test(macHex)) return false;
		const expected = await signExportManifest(manifest, vmkBytes);
		if (expected.length !== macHex.length) return false;
		let diff = 0;
		for (let i = 0; i < expected.length; i++) diff |= expected.charCodeAt(i) ^ macHex.charCodeAt(i);
		return diff === 0;
	}

	// ── Agent grants (VC-11) ───────────────────────────────────────────────

	const PAIRING_PREFIX = 'vcag-pair-1:';

	/** SHA-256 hex of the raw bearer — the only token form the server stores. */
	async function agentTokenHash(rawToken) {
		const s = await sodium();
		return s.to_hex(s.crypto_hash_sha256(utf8(rawToken)));
	}

	/**
	 * Pairing code the agent prints: 'vcag-pair-1:<pubkeyB64>:<bootstrapB64>'.
	 * The owner UI parses + shows base32(pubkey)[:12] for TOFU confirm.
	 */
	async function makePairingCode(pubkeyB64, bootstrapSecretBytes) {
		return PAIRING_PREFIX + pubkeyB64 + ':' + await toB64(bootstrapSecretBytes);
	}

	/** → {pubkeyB64, bootstrapB64} or null on any malformed input. */
	async function parsePairingCode(code) {
		if (typeof code !== 'string' || !code.startsWith(PAIRING_PREFIX)) return null;
		const rest = code.slice(PAIRING_PREFIX.length);
		const parts = rest.split(':');
		if (parts.length !== 2) return null;
		try {
			const s = await sodium();
			const pk = fromB64Sync(s, parts[0]);
			const bs = fromB64Sync(s, parts[1]);
			if (pk.length !== 32 || bs.length < 16 || bs.length > 64) return null;
			return { pubkeyB64: parts[0], bootstrapB64: parts[1] };
		} catch (e) {
			return null;
		}
	}

	/**
	 * Owner side: the grant package sealed to the agent pubkey. Contents:
	 * {v, token, fields, inject_targets, scope_version, collection_key?} —
	 * the enforced scope copy (the server's scope_json is advisory only).
	 */
	async function buildAgentPackage(pkg, agentPubkeyB64) {
		return sealToPubkey(utf8(JSON.stringify(Object.assign({ v: 1 }, pkg))), agentPubkeyB64);
	}

	/** Agent side: open + parse the grant package; null on failure. */
	async function openAgentPackage(envelopeJson, pubkeyBytes, secretKeyBytes) {
		const pt = await unsealFromPubkey(envelopeJson, pubkeyBytes, secretKeyBytes);
		if (!pt) return null;
		try {
			const pkg = JSON.parse(await decodeUtf8(pt));
			if (pkg.v !== 1 || typeof pkg.token !== 'string') return null;
			return pkg;
		} catch (e) {
			return null;
		}
	}

	/**
	 * Item-scoped view (SEC-11 cryptographic field scope): the item's
	 * decrypted fields are filtered by the scope map — 'deny' fields are
	 * physically absent from the re-encrypted view; 'inject-only' fields
	 * are present but tagged so the broker never returns them as values.
	 * The view embeds {grant_id, scope_version, item_version} so a stale
	 * or hostile-rescoped package is detectable.
	 *
	 * fieldMap: {field: 'expose'|'inject-only'|'deny'}; absent key = deny.
	 * → {item_id, sealed_cek, view_ciphertext, item_version}
	 */
	async function buildAgentItemView(opts) {
		const { grantId, itemId, itemVersion, scopeVersion, itemPlainObj, fieldMap, agentPubkeyB64 } = opts;
		const fields = {};
		for (const [name, action] of Object.entries(fieldMap || {})) {
			if (action === 'deny') continue;
			if (itemPlainObj && Object.prototype.hasOwnProperty.call(itemPlainObj, name)) {
				fields[name] = { v: itemPlainObj[name], mode: action };
			}
		}
		const viewPt = JSON.stringify({
			t: 'vc-agent-view', grant_id: grantId,
			scope_version: scopeVersion, item_version: itemVersion,
			fields,
		});
		const grantCek = await randomBytes(32);
		const aad = utf8('vc-agent-view|' + grantId + '|' + itemId + '|' + itemVersion);
		const view_ciphertext = await sealAead(utf8(viewPt), grantCek, aad);
		const sealed_cek = await sealToPubkey(grantCek, agentPubkeyB64);
		return { item_id: itemId, sealed_cek, view_ciphertext, item_version: itemVersion };
	}

	/**
	 * VC-19 dead man's switch: the handover package the owner seals to a
	 * trustee's pubkey. Contents: {v, vmk, recovery_key, cks:{collId:ckB64}}
	 * — everything the heir needs to decrypt the owner's personal zone
	 * (VMK + recovery key) plus scoped collection keys. The enforced
	 * content lives INSIDE the seal; the server's scope_json is advisory.
	 */
	async function buildHandoverPackage(opts, trusteePubkeyB64) {
		const { vmk, recoveryKey, cks } = opts || {};
		if (!(vmk instanceof Uint8Array) || vmk.length !== 32) {
			throw new Error('handover: vmk must be 32 bytes');
		}
		if (typeof recoveryKey !== 'string' || recoveryKey === '') {
			throw new Error('handover: recovery_key required');
		}
		const ckMap = {};
		for (const [cid, ck] of Object.entries(cks || {})) {
			if (!(ck instanceof Uint8Array) || ck.length !== 32) {
				throw new Error('handover: every collection key must be 32 bytes');
			}
			ckMap[String(cid)] = await toB64(ck);
		}
		const pkg = { v: 1, vmk: await toB64(vmk), recovery_key: recoveryKey, cks: ckMap };
		return sealToPubkey(utf8(JSON.stringify(pkg)), trusteePubkeyB64);
	}

	/** Trustee side: open + parse a handover package; null on failure. */
	async function openHandoverPackage(envelopeJson, pubkeyBytes, secretKeyBytes) {
		const pt = await unsealFromPubkey(envelopeJson, pubkeyBytes, secretKeyBytes);
		if (!pt) return null;
		try {
			const pkg = JSON.parse(await decodeUtf8(pt));
			if (pkg.v !== 1 || typeof pkg.vmk !== 'string' || typeof pkg.recovery_key !== 'string') return null;
			const vmk = await fromB64(pkg.vmk);
			if (!vmk || vmk.length !== 32) return null;
			const cks = {};
			for (const [cid, ckB64] of Object.entries(pkg.cks || {})) {
				const ck = await fromB64(ckB64);
				if (ck && ck.length === 32) cks[cid] = ck;
			}
			return { v: 1, vmk, recovery_key: pkg.recovery_key, cks };
		} catch (e) {
			return null;
		}
	}

	/** Agent side: open a scoped item view; null on failure/stale scope. */
	async function openAgentItemView(view, grantCekBytes, aadGrantId, aadItemId, aadItemVersion) {
		const aad = utf8('vc-agent-view|' + aadGrantId + '|' + aadItemId + '|' + aadItemVersion);
		const pt = await openAead(view.view_ciphertext, grantCekBytes, aad);
		if (!pt) return null;
		try {
			const obj = JSON.parse(await decodeUtf8(pt));
			if (obj.t !== 'vc-agent-view') return null;
			return obj;
		} catch (e) {
			return null;
		}
	}


	// ── OTP payload parsing (AIM-01) ──────────────────────────────────────
	// One implementation shared by web, companion and CLI. Pure and
	// synchronous: no I/O, logging, network or DOM. Error messages are the
	// stable code only (plus derived indices), never a substring of the
	// input, so they are safe to log.

	const OTP_LIMITS = Object.freeze({
		textBytes: 16 * 1024,
		protoBytes: 12 * 1024,
		entries: 500,
		secretChars: 128,
		labelChars: 128,
		protoDepth: 2,
		varintBytes: 10,
		jsonDepth: 8,
	});

	function otpError(code, detail) {
		const e = new Error(detail === undefined ? code : code + ': ' + detail);
		e.code = code;
		if (detail !== undefined) e.detail = detail;
		return e;
	}

	function otpUtf8Len(s) { return new TextEncoder().encode(String(s)).length; }

	function otpWipe(bytes) { if (bytes && bytes.fill) bytes.fill(0); }

	function otpDecodeUtf8(bytes) {
		try { return new TextDecoder('utf-8', { fatal: false }).decode(bytes); } catch (e) {
			let out = '';
			for (let i = 0; i < bytes.length; i++) out += String.fromCharCode(bytes[i]);
			return out;
		}
	}

	const OTP_B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

	function otpBase32Encode(bytes) {
		let out = '', bits = 0, bitCount = 0;
		for (let i = 0; i < bytes.length; i++) {
			bits = (bits << 8) | bytes[i];
			bitCount += 8;
			while (bitCount >= 5) {
				bitCount -= 5;
				out += OTP_B32[(bits >>> bitCount) & 31];
			}
		}
		if (bitCount > 0) out += OTP_B32[(bits << (5 - bitCount)) & 31];
		return out;
	}

	/** RFC 4648 base32 (no padding); throws otp_secret_invalid on bad input. */
	function base32Decode(input) {
		const s = String(input).toUpperCase().replace(/[\s-]/g, '').replace(/=+$/, '');
		const out = [];
		let bits = 0, value = 0;
		for (const ch of s) {
			const idx = OTP_B32.indexOf(ch);
			if (idx === -1) throw otpError('otp_secret_invalid');
			value = (value << 5) | idx;
			bits += 5;
			if (bits >= 8) { out.push((value >>> (bits - 8)) & 0xff); bits -= 8; }
		}
		return new Uint8Array(out);
	}

	/** Normalize a Base32 secret: uppercase, no padding/spaces/dashes. */
	function otpNormalizeSecret(raw) {
		if (typeof raw !== 'string') throw otpError('otp_secret_invalid');
		const s = raw.toUpperCase().replace(/[\s-]/g, '').replace(/=+$/, '');
		if (s === '' || s.length > OTP_LIMITS.secretChars) throw otpError('otp_secret_invalid');
		for (const ch of s) if (OTP_B32.indexOf(ch) === -1) throw otpError('otp_secret_invalid');
		const rem = s.length % 8;
		if (rem === 1 || rem === 3 || rem === 6) throw otpError('otp_secret_invalid');
		return s;
	}

	/** NFC, strip C0/C1 controls + bidi overrides, trim, cap at 128 chars. */
	function otpSanitizeLabel(raw) {
		let s = raw === undefined || raw === null ? '' : String(raw);
		if (s.length > 4096) s = s.slice(0, 4096);
		if (typeof s.normalize === 'function') { try { s = s.normalize('NFC'); } catch (e) { /* keep */ } }
		const kept = [];
		for (const ch of s) {
			const cp = ch.codePointAt(0);
			if (cp <= 0x1f || (cp >= 0x7f && cp <= 0x9f)) continue;
			if (cp >= 0x202a && cp <= 0x202e) continue;
			if (cp >= 0x2066 && cp <= 0x2069) continue;
			kept.push(ch);
			if (kept.length >= OTP_LIMITS.labelChars) break;
		}
		return kept.join('').trim();
	}

	function otpDecodeComponent(s, plusAsSpace) {
		if (plusAsSpace) s = s.replace(/\+/g, ' ');
		try { return decodeURIComponent(s); } catch (e) { throw otpError('otp_uri_invalid'); }
	}

	function otpParseQuery(q) {
		const params = Object.create(null);
		if (!q) return params;
		for (const pair of q.split('&')) {
			if (pair === '') continue;
			const eq = pair.indexOf('=');
			const k = otpDecodeComponent(eq === -1 ? pair : pair.slice(0, eq), true);
			const v = eq === -1 ? '' : otpDecodeComponent(pair.slice(eq + 1), true);
			/* first occurrence wins — defined here so JS and PHP agree */
			if (!(k in params)) params[k] = v;
		}
		return params;
	}

	function otpAlgoName(raw) {
		const a = String(raw === undefined ? 'SHA1' : raw).toUpperCase().replace(/[-_\s]/g, '');
		if (a === 'SHA1') return 'SHA1';
		if (a === 'SHA256') return 'SHA256';
		if (a === 'SHA512') return 'SHA512';
		if (a === 'MD5') return 'MD5';
		return null;
	}

	function otpSkip(reason, index) {
		return { entries: [], skipped: [{ index: index, reason: reason }], duplicates: 0 };
	}

	function otpParseDigits(raw) {
		if (raw === undefined || raw === '') return 6;
		if (!/^\d+$/.test(raw)) throw otpError('otp_uri_invalid');
		return parseInt(raw, 10);
	}

	function otpParseCounter(raw) {
		if (raw === undefined || raw === '') return 0;
		if (!/^\d+$/.test(raw)) return NaN;
		const n = parseInt(raw, 10);
		return Number.isSafeInteger(n) ? n : NaN;
	}

	/**
	 * Parse one otpauth:// URI (Key URI Format).
	 * @returns {{entries: Array, skipped: Array, duplicates: number}}
	 */
	function parseOtpAuth(uri) {
		if (typeof uri !== 'string') throw otpError('otp_uri_invalid');
		const text = uri.trim();
		if (otpUtf8Len(text) > OTP_LIMITS.textBytes) throw otpError('otp_payload_too_large');
		const m = /^otpauth:\/\/([^/?#]*)([^?#]*)(?:\?([^#]*))?/i.exec(text);
		if (!m) {
			if (/^[a-z][a-z0-9+.-]*:/i.test(text)) throw otpError('otp_scheme_unknown');
			throw otpError('otp_uri_invalid');
		}
		const kindRaw = m[1].toLowerCase();
		if (kindRaw !== 'totp' && kindRaw !== 'hotp' && kindRaw !== 'steam') throw otpError('otp_uri_invalid');
		const params = otpParseQuery(m[3] || '');
		const label = otpDecodeComponent(m[2].replace(/^\//, ''), false);
		/* The label is always split on its first ':' (AC-01: the account is
		   the part after it); an explicit issuer parameter only wins as the
		   issuer VALUE. */
		let issuer = '';
		let account = label;
		const labelColon = label.indexOf(':');
		if (labelColon !== -1) { issuer = label.slice(0, labelColon); account = label.slice(labelColon + 1); }
		if (params.issuer !== undefined) issuer = params.issuer;
		issuer = otpSanitizeLabel(issuer);
		account = otpSanitizeLabel(account);
		if (params.secret === undefined) throw otpError('otp_secret_invalid');
		const secret = otpNormalizeSecret(params.secret);

		const steam = kindRaw === 'steam' || String(params.encoder || '').toLowerCase() === 'steam';
		const kind = steam ? 'steam' : kindRaw;
		const digitsProvided = params.digits !== undefined && params.digits !== '';
		let digits = otpParseDigits(params.digits);
		if (steam && !digitsProvided) digits = 5;
		let period = params.period === undefined || params.period === ''
			? 30
			: (/^\d+$/.test(params.period) ? parseInt(params.period, 10) : NaN);
		if (Number.isNaN(period)) throw otpError('otp_uri_invalid');
		const algo = otpAlgoName(params.algorithm);
		if (algo === null || algo === 'MD5') return otpSkip('algo_unsupported', 0);
		if (steam) {
			if (digits !== 5) return otpSkip('digits_unsupported', 0);
			digits = 5;
			period = 30;
		} else if (digits !== 6 && digits !== 8) {
			return otpSkip('digits_unsupported', 0);
		}
		if (kind !== 'hotp' && !(period >= 15 && period <= 60)) return otpSkip('period_unsupported', 0);
		if (kind === 'hotp') {
			const counter = otpParseCounter(params.counter);
			if (!Number.isSafeInteger(counter) || counter < 0) return otpSkip('counter_invalid', 0);
			return {
				entries: [{ kind: 'hotp', secret: secret, algo: algo, digits: digits, period: 30, counter: counter, issuer: issuer, account: account }],
				skipped: [], duplicates: 0,
			};
		}
		const entry = { kind: kind, secret: secret, algo: algo, digits: digits, period: period, issuer: issuer, account: account };
		if (steam) entry.kind = 'steam';
		return { entries: [entry], skipped: [], duplicates: 0 };
	}

	// ── Google Authenticator migration (community-documented protobuf) ──

	const OTP_B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';

	function otpB64Decode(input) {
		const s = String(input).replace(/\s+/g, '').replace(/-/g, '+').replace(/_/g, '/').replace(/=+$/, '');
		if (s === '') return new Uint8Array(0);
		if (s.length % 4 === 1) throw otpError('otp_payload_invalid');
		const out = [];
		let bits = 0, value = 0;
		for (const ch of s) {
			const idx = OTP_B64.indexOf(ch);
			if (idx === -1) throw otpError('otp_payload_invalid');
			value = (value << 6) | idx;
			bits += 6;
			if (bits >= 8) { out.push((value >>> (bits - 8)) & 0xff); bits -= 8; }
		}
		return new Uint8Array(out);
	}

	function otpMakeVarintReader(bytes) {
		let pos = 0;
		return {
			get pos() { return pos; },
			remaining() { return bytes.length - pos; },
			done() { return pos >= bytes.length; },
			bytes(n) {
				if (n > bytes.length - pos) throw otpError('otp_payload_invalid');
				const chunk = bytes.subarray(pos, pos + n);
				pos += n;
				return chunk;
			},
			varint() {
				let result = 0, shift = 0, count = 0;
				for (;;) {
					if (pos >= bytes.length) throw otpError('otp_payload_invalid');
					const b = bytes[pos++];
					count += 1;
					if (count > OTP_LIMITS.varintBytes) throw otpError('otp_payload_invalid');
					if (shift < 53) result += (b & 0x7f) * Math.pow(2, shift);
					else if ((b & 0x7f) !== 0) result = Number.MAX_SAFE_INTEGER + 1;
					shift += 7;
					if ((b & 0x80) === 0) return result;
				}
			},
		};
	}

	/** Parse one decoded MigrationPayload message. */
	function otpParseMigrationBytes(bytes) {
		const r = otpMakeVarintReader(bytes);
		const raw = [];
		let version = 0, batchSize = 0, batchIndex = 0, batchId = 0;
		while (!r.done()) {
			const tag = r.varint();
			const field = Math.floor(tag / 8), wire = tag % 8;
			if (field === 0) throw otpError('otp_payload_invalid');
			if (wire === 0) {
				const v = r.varint();
				if (field === 2) version = v;
				else if (field === 3) batchSize = v;
				else if (field === 4) batchIndex = v;
				else if (field === 5) batchId = v;
			} else if (wire === 2) {
				const len = r.varint();
				const chunk = r.bytes(len);
				if (field === 1) raw.push(otpParseOtpParameters(chunk));
			} else if (wire === 1) {
				r.bytes(8);
			} else if (wire === 5) {
				r.bytes(4);
			} else {
				throw otpError('otp_payload_invalid');
			}
		}
		/* Only version 1 is understood; unknown semantics are never guessed. */
		if (version !== 1) throw otpError('otp_format_unsupported');
		if (batchSize > 0 && batchIndex >= batchSize) throw otpError('otp_batch_mismatch');
		const entries = [], skipped = [];
		for (const e of raw) {
			if (e.skip) skipped.push({ index: entries.length + skipped.length, reason: e.skip });
			else entries.push(e.entry);
		}
		if (entries.length > OTP_LIMITS.entries) throw otpError('otp_payload_too_large');
		const result = { entries: entries, skipped: skipped, duplicates: 0 };
		if (batchSize > 0) result.batch = { id: String(batchId), index: batchIndex, size: batchSize };
		return result;
	}

	/** Parse one OtpParameters message → {entry} | {skip: reason}. */
	function otpParseOtpParameters(bytes) {
		const r = otpMakeVarintReader(bytes);
		let secretBytes = null, name = '', issuer = '';
		let algorithm = 0, digitsEnum = 0, typeEnum = 0, counter = 0, counterBig = false;
		while (!r.done()) {
			const tag = r.varint();
			const field = Math.floor(tag / 8), wire = tag % 8;
			if (field === 0) throw otpError('otp_payload_invalid');
			if (wire === 0) {
				const v = r.varint();
				if (field === 4) algorithm = v;
				else if (field === 5) digitsEnum = v;
				else if (field === 6) typeEnum = v;
				else if (field === 7) { counter = v; counterBig = !Number.isSafeInteger(v); }
			} else if (wire === 2) {
				const len = r.varint();
				const chunk = r.bytes(len);
				if (field === 1) secretBytes = chunk;
				else if (field === 2) name = otpDecodeUtf8(chunk);
				else if (field === 3) issuer = otpDecodeUtf8(chunk);
			} else if (wire === 1) {
				r.bytes(8);
			} else if (wire === 5) {
				r.bytes(4);
			} else {
				throw otpError('otp_payload_invalid');
			}
		}
		if (!secretBytes || secretBytes.length === 0) return { skip: 'secret_invalid' };
		const secret = otpBase32Encode(secretBytes);
		if (secret.length > OTP_LIMITS.secretChars) return { skip: 'entry_oversize' };
		const algo = algorithm === 0 || algorithm === 1 ? 'SHA1'
			: algorithm === 2 ? 'SHA256'
				: algorithm === 4 ? 'SHA512'
					: algorithm === 3 ? 'MD5' : null;
		if (algo === null || algo === 'MD5') return { skip: 'algo_unsupported' };
		const digits = digitsEnum === 0 || digitsEnum === 1 ? 6 : digitsEnum === 2 ? 8 : null;
		if (digits === null) return { skip: 'digits_unsupported' };
		const iss = otpSanitizeLabel(issuer);
		const acc = otpSanitizeLabel(name);
		if (typeEnum === 1) {
			if (counterBig) return { skip: 'counter_invalid' };
			return { entry: { kind: 'hotp', secret: secret, algo: algo, digits: digits, period: 30, counter: counter, issuer: iss, account: acc } };
		}
		return { entry: { kind: 'totp', secret: secret, algo: algo, digits: digits, period: 30, issuer: iss, account: acc } };
	}

	/** Parse one otpauth-migration:// payload. */
	function parseOtpMigration(text) {
		if (typeof text !== 'string') throw otpError('otp_payload_invalid');
		const t = text.trim();
		if (otpUtf8Len(t) > OTP_LIMITS.textBytes) throw otpError('otp_payload_too_large');
		const m = /^otpauth-migration:\/\/[^?#]*(?:\?([^#]*))?/i.exec(t);
		if (!m) {
			if (/^[a-z][a-z0-9+.-]*:/i.test(t)) throw otpError('otp_scheme_unknown');
			throw otpError('otp_payload_invalid');
		}
		const params = otpParseQuery(m[1] || '');
		if (params.data === undefined) throw otpError('otp_payload_invalid');
		const bytes = otpB64Decode(params.data);
		try {
			if (bytes.length > OTP_LIMITS.protoBytes) throw otpError('otp_payload_too_large');
			return otpParseMigrationBytes(bytes);
		} finally {
			otpWipe(bytes);
		}
	}

	function otpEntryKey(e) {
		return [e.kind, e.issuer, e.account, e.secret, e.algo, e.digits,
			e.kind === 'hotp' ? 'c' + e.counter : 'p' + e.period].join('\u0000');
	}

	/** Merge GA multi-QR batches; rejects partial/mixed sets, dedupes. */
	function mergeOtpMigration(payloads) {
		if (!Array.isArray(payloads) || payloads.length === 0) throw otpError('otp_no_entries');
		const parsed = payloads.map(function (p) {
			const r = typeof p === 'string' ? parseOtpMigration(p) : p;
			if (!r || !Array.isArray(r.entries)) throw otpError('otp_payload_invalid');
			return r;
		});
		const batched = parsed.filter(function (r) { return !!r.batch; });
		let ordered = parsed;
		if (batched.length) {
			if (batched.length !== parsed.length) throw otpError('otp_batch_mismatch');
			const id = batched[0].batch.id, size = batched[0].batch.size;
			const seen = Object.create(null);
			for (const r of parsed) {
				if (r.batch.id !== id || r.batch.size !== size) throw otpError('otp_batch_mismatch');
				if (seen[r.batch.index]) throw otpError('otp_batch_mismatch');
				seen[r.batch.index] = r;
			}
			const missing = [];
			for (let i = 0; i < size; i++) if (!seen[i]) missing.push(i);
			if (missing.length) throw otpError('otp_batch_incomplete', 'missing ' + missing.join(','));
			ordered = [];
			for (let i = 0; i < size; i++) ordered.push(seen[i]);
		}
		const all = [];
		for (const r of ordered) for (const e of r.entries) all.push(e);
		const out = [], keys = Object.create(null);
		let duplicates = 0;
		for (const e of all) {
			const k = otpEntryKey(e);
			if (keys[k]) { duplicates += 1; continue; }
			keys[k] = true;
			out.push(e);
		}
		if (out.length > OTP_LIMITS.entries) throw otpError('otp_payload_too_large');
		if (out.length === 0) {
			let skipped = 0;
			for (const r of ordered) skipped += r.skipped.length;
			if (skipped === 0) throw otpError('otp_no_entries');
		}
		const result = { entries: out, skipped: [], duplicates: duplicates };
		ordered.forEach(function (r) { result.skipped = result.skipped.concat(r.skipped); });
		if (batched.length) result.batch = { id: batched[0].batch.id, index: batched[0].batch.index, size: batched[0].batch.size };
		return result;
	}

	// ── Third-party JSON formats (AIM-10) ─────────────────────────────────
	//
	// The registry lives with the parser so every client shares one shape
	// detection. Entry shape: {id, detect(doc), parse(doc), requires,
	// supportsEncryption}. `requires` names the KDF an encrypted export
	// needs; this core exposes Argon2id only, so scrypt/pbkdf2 formats are
	// detected and then refused with otp_format_unsupported (AC-76)
	// instead of attempting a wrong KDF. Field names follow the vendors'
	// documented export shapes (Aegis vault.md, 2FAS exchange JSON,
	// andOTP plain backup, FreeOTP+ JSON, Bitwarden Authenticator JSON,
	// Authy authenticator_tokens); an unverified shape is never guessed.

	const OTP_JSON_MAX_BYTES = 5 * 1024 * 1024;

	/** Own-property read that can never reach a polluted prototype. */
	function otpGet(obj, key) {
		if (!obj || typeof obj !== 'object') return undefined;
		if (key === '__proto__' || key === 'constructor' || key === 'prototype') return undefined;
		if (!Object.prototype.hasOwnProperty.call(obj, key)) return undefined;
		return obj[key];
	}

	/** Reject JSON deeper than OTP_LIMITS.jsonDepth (recursion is bounded). */
	function otpJsonDepthCheck(value) {
		function walk(v, depth) {
			if (depth > OTP_LIMITS.jsonDepth) throw otpError('otp_payload_invalid');
			if (v === null || typeof v !== 'object') return;
			if (Array.isArray(v)) {
				for (let i = 0; i < v.length; i++) walk(v[i], depth + 1);
				return;
			}
			const keys = Object.keys(v);
			for (let i = 0; i < keys.length; i++) walk(v[keys[i]], depth + 1);
		}
		walk(value, 1);
	}

	/** Accept a parsed document or JSON text; text is capped at 5 MiB. */
	function otpJsonDoc(doc) {
		if (typeof doc === 'string') {
			if (otpUtf8Len(doc) > OTP_JSON_MAX_BYTES) throw otpError('otp_payload_too_large');
			const text = doc.charCodeAt(0) === 0xfeff ? doc.slice(1) : doc;
			try { doc = JSON.parse(text); } catch (e) { throw otpError('otp_payload_invalid'); }
		} else if (doc === null || typeof doc !== 'object') {
			throw otpError('otp_payload_invalid');
		}
		otpJsonDepthCheck(doc);
		return doc;
	}

	/** Read an optional array field, capped at OTP_LIMITS.entries rows. */
	function otpJsonArray(obj, key) {
		const v = otpGet(obj, key);
		if (v === undefined || v === null) return null;
		if (!Array.isArray(v)) throw otpError('otp_payload_invalid');
		if (v.length > OTP_LIMITS.entries) throw otpError('otp_payload_too_large');
		return v;
	}

	function otpJsonStr(v) {
		if (typeof v === 'string') return v;
		if (typeof v === 'number' && isFinite(v)) return String(v);
		return '';
	}

	function otpJsonInt(v) {
		if (typeof v === 'number') return Number.isSafeInteger(v) ? v : NaN;
		if (typeof v === 'string' && /^\d+$/.test(v)) {
			const n = parseInt(v, 10);
			return Number.isSafeInteger(n) ? n : NaN;
		}
		return NaN;
	}

	/** Capability gate: the platform cannot run the format's KDF. */
	function otpFormatGate(id, kdf) {
		const e = otpError('otp_format_unsupported');
		e.format = id;
		if (kdf !== undefined) e.requires = kdf;
		return e;
	}

	/**
	 * One third-party row → the shared OtpEntry contract.
	 * → entry | {skip: OtpSkipReason}. `type_unsupported` is the registry
	 * extension for an OTP flavor with no OtpEntry kind (e.g. Aegis
	 * Yandex), reported instead of silently dropping the row.
	 */
	function otpJsonEntry(f) {
		const kind = otpJsonStr(f.type).toLowerCase() || 'totp';
		let secret;
		try { secret = otpNormalizeSecret(f.secret); } catch (e) { return { skip: 'secret_invalid' }; }
		/* Algorithm first: MD5 is always reported as unsupported, whatever
		   the row's OTP flavor is (Aegis MOTP is MD5). */
		const algo = otpAlgoName(f.algo);
		if (algo === null || algo === 'MD5') return { skip: 'algo_unsupported' };
		if (kind !== 'totp' && kind !== 'hotp' && kind !== 'steam') return { skip: 'type_unsupported' };
		let digits;
		if (kind === 'steam') {
			digits = f.digits === undefined || f.digits === null || f.digits === ''
				? 5 : otpJsonInt(f.digits);
			if (digits !== 5) return { skip: 'digits_unsupported' };
		} else {
			digits = f.digits === undefined || f.digits === null || f.digits === '' ? 6 : otpJsonInt(f.digits);
			if (Number.isNaN(digits)) return { skip: 'digits_unsupported' };
		}
		const period = f.period === undefined || f.period === null || f.period === '' ? 30 : otpJsonInt(f.period);
		const issuer = otpSanitizeLabel(f.issuer);
		const account = otpSanitizeLabel(f.account);
		if (kind === 'hotp') {
			if (digits !== 6 && digits !== 8) return { skip: 'digits_unsupported' };
			const counter = f.counter === undefined || f.counter === null || f.counter === '' ? 0 : otpJsonInt(f.counter);
			if (Number.isNaN(counter) || counter < 0) return { skip: 'counter_invalid' };
			return { kind: 'hotp', secret: secret, algo: algo, digits: digits, period: 30, counter: counter, issuer: issuer, account: account };
		}
		if (kind === 'steam') {
			return { kind: 'steam', secret: secret, algo: algo, digits: 5, period: 30, issuer: issuer, account: account };
		}
		if (Number.isNaN(period)) return { skip: 'period_unsupported' };
		if (digits !== 6 && digits !== 8) return { skip: 'digits_unsupported' };
		if (!(period >= 15 && period <= 60)) return { skip: 'period_unsupported' };
		return { kind: 'totp', secret: secret, algo: algo, digits: digits, period: period, issuer: issuer, account: account };
	}

	// ── Aegis (vault.md: version/header/db, entries[].info) ────────────────

	function otpDetectAegis(doc) {
		if (!doc || typeof doc !== 'object' || Array.isArray(doc)) return false;
		if (otpGet(doc, 'version') !== 1) return false;
		const header = otpGet(doc, 'header');
		if (!header || typeof header !== 'object') return false;
		const db = otpGet(doc, 'db');
		if (db && typeof db === 'object' && otpGet(db, 'entries') !== undefined) return true;
		if (typeof db === 'string' && (otpGet(header, 'slots') !== undefined || otpGet(header, 'params') !== undefined)) return true;
		return false;
	}

	function otpParseAegis(doc) {
		const db = otpGet(doc, 'db');
		if (typeof db === 'string') throw otpFormatGate('aegis', 'scrypt');
		if (!db || typeof db !== 'object') throw otpError('otp_payload_invalid');
		const rows = otpJsonArray(db, 'entries');
		if (rows === null) throw otpError('otp_payload_invalid');
		return rows.map(function (row) {
			if (!row || typeof row !== 'object') return { skip: 'secret_invalid' };
			const info = otpGet(row, 'info');
			if (!info || typeof info !== 'object') return { skip: 'secret_invalid' };
			return otpJsonEntry({
				type: otpGet(row, 'type'),
				secret: otpGet(info, 'secret'),
				algo: otpGet(info, 'algo'),
				digits: otpGet(info, 'digits'),
				period: otpGet(info, 'period'),
				counter: otpGet(info, 'counter'),
				issuer: otpGet(row, 'issuer'),
				account: otpGet(row, 'name'),
			});
		});
	}

	// ── 2FAS (.2fas exchange JSON: schemaVersion/services/otp) ────────────

	function otpDetectTwoFas(doc) {
		if (!doc || typeof doc !== 'object' || Array.isArray(doc)) return false;
		if (Array.isArray(otpGet(doc, 'services'))) return true;
		return typeof otpGet(doc, 'servicesEncrypted') === 'string';
	}

	function otpParseTwoFas(doc) {
		/* Encrypted backups: PBKDF2-HMAC-SHA256 + AES-256-GCM. */
		if (typeof otpGet(doc, 'servicesEncrypted') === 'string') throw otpFormatGate('2fas', 'pbkdf2');
		const rows = otpJsonArray(doc, 'services');
		if (rows === null) throw otpError('otp_payload_invalid');
		return rows.map(function (row) {
			if (!row || typeof row !== 'object') return { skip: 'secret_invalid' };
			const otp = otpGet(row, 'otp');
			const info = otp && typeof otp === 'object' ? otp : {};
			const type = otpGet(info, 'tokenType') !== undefined ? otpGet(info, 'tokenType') : otpGet(info, 'type');
			const issuer = otpJsonStr(otpGet(info, 'issuer')) !== '' ? otpGet(info, 'issuer') : otpGet(row, 'name');
			const account = otpGet(info, 'account') !== undefined ? otpGet(info, 'account') : otpGet(info, 'label');
			return otpJsonEntry({
				type: type,
				secret: otpGet(row, 'secret'),
				algo: otpGet(info, 'algorithm'),
				digits: otpGet(info, 'digits'),
				period: otpGet(info, 'period'),
				counter: otpGet(info, 'counter'),
				issuer: issuer,
				account: account,
			});
		});
	}

	// ── andOTP (plain backup: bare array, or {accounts: []} wrapper) ───────

	function otpLooksLikeAndOtpRow(row) {
		if (!row || typeof row !== 'object' || Array.isArray(row)) return false;
		if (otpGet(row, 'secret') === undefined) return false;
		const type = otpJsonStr(otpGet(row, 'type')).toUpperCase();
		if (type !== 'TOTP' && type !== 'HOTP' && type !== 'STEAM') return false;
		return otpGet(row, 'label') !== undefined || otpGet(row, 'issuer') !== undefined;
	}

	function otpDetectAndOtp(doc) {
		if (Array.isArray(doc)) return doc.some(otpLooksLikeAndOtpRow);
		if (!doc || typeof doc !== 'object') return false;
		const rows = otpGet(doc, 'accounts');
		return Array.isArray(rows) && rows.some(otpLooksLikeAndOtpRow);
	}

	function otpParseAndOtp(doc) {
		const rows = Array.isArray(doc) ? doc : otpJsonArray(doc, 'accounts');
		if (rows === null) throw otpError('otp_payload_invalid');
		if (rows.length > OTP_LIMITS.entries) throw otpError('otp_payload_too_large');
		return rows.map(function (row) {
			if (!row || typeof row !== 'object') return { skip: 'secret_invalid' };
			return otpJsonEntry({
				type: otpGet(row, 'type'),
				secret: otpGet(row, 'secret'),
				algo: otpGet(row, 'algorithm'),
				digits: otpGet(row, 'digits'),
				period: otpGet(row, 'period'),
				counter: otpGet(row, 'counter'),
				issuer: otpGet(row, 'issuer'),
				account: otpGet(row, 'label'),
			});
		});
	}

	// ── FreeOTP+ (JSON backup: tokens[] with signed-byte secrets) ─────────

	function otpDetectFreeOtp(doc) {
		if (!doc || typeof doc !== 'object' || Array.isArray(doc)) return false;
		const rows = otpGet(doc, 'tokens');
		return Array.isArray(rows) && (rows.length === 0 || (rows[0] && typeof rows[0] === 'object'));
	}

	function otpParseFreeOtp(doc) {
		const rows = otpJsonArray(doc, 'tokens');
		if (rows === null) throw otpError('otp_payload_invalid');
		return rows.map(function (row) {
			if (!row || typeof row !== 'object') return { skip: 'secret_invalid' };
			let secret = otpGet(row, 'secret_base32');
			if (typeof secret !== 'string' || secret === '') {
				const list = otpGet(row, 'secret');
				if (!Array.isArray(list) || list.length === 0) return { skip: 'secret_invalid' };
				const bytes = new Uint8Array(list.length);
				for (let i = 0; i < list.length; i++) {
					const n = list[i];
					if (!Number.isInteger(n) || n < -128 || n > 255) return { skip: 'secret_invalid' };
					bytes[i] = n & 0xff;
				}
				secret = otpBase32Encode(bytes);
			}
			return otpJsonEntry({
				type: otpGet(row, 'type'),
				secret: secret,
				algo: otpGet(row, 'algo'),
				digits: otpGet(row, 'digits'),
				period: otpGet(row, 'period'),
				counter: otpGet(row, 'counter'),
				issuer: otpGet(row, 'issuerExt') !== undefined ? otpGet(row, 'issuerExt') : otpGet(row, 'issuerInt'),
				account: otpGet(row, 'label'),
			});
		});
	}

	// ── Bitwarden Authenticator (items[].login.totp) ──────────────────────

	function otpDetectBitwardenAuth(doc) {
		if (!doc || typeof doc !== 'object' || Array.isArray(doc)) return false;
		if (!Array.isArray(otpGet(doc, 'items'))) return false;
		return typeof otpGet(doc, 'encrypted') === 'boolean';
	}

	function otpParseBitwardenAuth(doc) {
		/* The Authenticator export cannot be encrypted; an encrypted
		   Bitwarden vault export hides its KDF, so no KDF is claimed. */
		if (otpGet(doc, 'encrypted') === true) throw otpFormatGate('bitwarden-auth');
		const rows = otpJsonArray(doc, 'items');
		if (rows === null) throw otpError('otp_payload_invalid');
		const out = [];
		for (const row of rows) {
			if (!row || typeof row !== 'object') { out.push({ skip: 'secret_invalid' }); continue; }
			const login = otpGet(row, 'login');
			const totpRaw = otpGet(login, 'totp');
			/* Items without a TOTP field are not OTP entries at all. */
			if (typeof totpRaw !== 'string' || totpRaw.trim() === '') continue;
			const totpText = totpRaw.trim();
			const issuer = otpGet(row, 'name');
			const account = otpGet(login, 'username');
			if (/^otpauth:\/\//i.test(totpText)) {
				let parsed;
				try { parsed = parseOtpAuth(totpText); } catch (e) { out.push({ skip: 'secret_invalid' }); continue; }
				if (parsed.entries.length) out.push(parsed.entries[0]);
				else out.push({ skip: parsed.skipped.length ? parsed.skipped[0].reason : 'secret_invalid' });
				continue;
			}
			if (/^steam:\/\//i.test(totpText)) {
				out.push(otpJsonEntry({ type: 'steam', secret: totpText.slice(8), digits: 5, algo: 'SHA1', period: 30, issuer: issuer, account: account }));
				continue;
			}
			out.push(otpJsonEntry({ type: 'totp', secret: totpText, algo: 'SHA1', digits: 6, period: 30, issuer: issuer, account: account }));
		}
		return out;
	}

	// ── Authy (authenticator_tokens: PBKDF2-HMAC-SHA1 + AES-256-CBC) ──────

	function otpDetectAuthy(doc) {
		if (!doc || typeof doc !== 'object' || Array.isArray(doc)) return false;
		const rows = otpGet(doc, 'authenticator_tokens');
		return Array.isArray(rows) && (rows.length === 0 || (rows[0] && typeof rows[0] === 'object'));
	}

	function otpParseAuthy(doc) {
		const rows = otpJsonArray(doc, 'authenticator_tokens');
		if (rows === null) throw otpError('otp_payload_invalid');
		for (const row of rows) {
			if (otpGet(row, 'encrypted_seed') !== undefined) throw otpFormatGate('authy', 'pbkdf2');
		}
		/* No encrypted seed means no verifiable token shape to import. */
		return [];
	}

	const OTP_JSON_FORMATS = [
		{ id: 'aegis', requires: 'scrypt', supportsEncryption: true, detect: otpDetectAegis, parse: otpParseAegis },
		{ id: '2fas', requires: 'pbkdf2', supportsEncryption: true, detect: otpDetectTwoFas, parse: otpParseTwoFas },
		{ id: 'authy', requires: 'pbkdf2', supportsEncryption: true, detect: otpDetectAuthy, parse: otpParseAuthy },
		{ id: 'freeotp', requires: 'none', supportsEncryption: false, detect: otpDetectFreeOtp, parse: otpParseFreeOtp },
		{ id: 'andotp', requires: 'none', supportsEncryption: false, detect: otpDetectAndOtp, parse: otpParseAndOtp },
		{ id: 'bitwarden-auth', requires: 'none', supportsEncryption: false, detect: otpDetectBitwardenAuth, parse: otpParseBitwardenAuth },
	];

	/**
	 * Describe the registered format a document matches (no parse, no
	 * secret access): → {id, requires, supportsEncryption} | null.
	 */
	function detectAuthenticatorFormat(doc) {
		doc = otpJsonDoc(doc);
		for (const r of OTP_JSON_FORMATS) {
			if (r.detect(doc)) return { id: r.id, requires: r.requires, supportsEncryption: r.supportsEncryption };
		}
		return null;
	}

	/**
	 * Parse a third-party authenticator export (AIM-10).
	 * doc: parsed JSON value or JSON text (≤ 5 MiB, depth ≤ 8).
	 * format: optional registry id; omitted = shape detection.
	 */
	function parseAuthenticatorJson(doc, format) {
		doc = otpJsonDoc(doc);
		const fmt = format === undefined || format === null ? null : String(format);
		let reg = null;
		for (const r of OTP_JSON_FORMATS) {
			if (fmt === null) { if (r.detect(doc)) { reg = r; break; } }
			else if (r.id === fmt) { reg = r; break; }
		}
		if (!reg) throw otpError('otp_format_unsupported');
		const raw = reg.parse(doc);
		if (!Array.isArray(raw)) throw otpError('otp_payload_invalid');
		if (raw.length > OTP_LIMITS.entries) throw otpError('otp_payload_too_large');
		const entries = [], skipped = [];
		raw.forEach(function (e, i) {
			if (e && e.skip) skipped.push({ index: i, reason: e.skip });
			else entries.push(e);
		});
		if (entries.length > OTP_LIMITS.entries) throw otpError('otp_payload_too_large');
		if (entries.length === 0 && skipped.length === 0) throw otpError('otp_no_entries');
		return { entries: entries, skipped: skipped, duplicates: 0 };
	}

	// ── AIM-17 otpauth URI builder ─────────────────────────────────────────

	/** RFC 3986 percent-encoding (encodeURIComponent plus !'()*). */
	function otpUriEncode(s) {
		return encodeURIComponent(String(s)).replace(/[!'()*]/g, function (c) {
			return '%' + c.charCodeAt(0).toString(16).toUpperCase();
		});
	}

	/**
	 * Build the canonical otpauth:// URI for one OtpEntry (AIM-17):
	 *   otpauth://totp/<issuer>:<account>?secret=<b32>&issuer=<issuer>
	 *     &algorithm=<SHA1|SHA256|SHA512>&digits=<6|8>&period=<n>
	 * HOTP uses the hotp scheme + counter=<n>; Steam keeps digits=5 and
	 * adds encoder=steam. An empty issuer is omitted from label and query.
	 * parseOtpAuth(otpauthUri(entry)) returns the same entry for labels
	 * whose issuer has no ':' (AC-77 fields always round-trip).
	 */
	function otpauthUri(entry) {
		if (!entry || typeof entry !== 'object') throw otpError('otp_uri_invalid');
		const kind = entry.kind === undefined ? 'totp' : String(entry.kind).toLowerCase();
		if (kind !== 'totp' && kind !== 'hotp' && kind !== 'steam') throw otpError('otp_uri_invalid');
		const secret = otpNormalizeSecret(entry.secret);
		const algo = otpAlgoName(entry.algo);
		if (algo === null || algo === 'MD5') throw otpError('otp_uri_invalid');
		const issuer = otpSanitizeLabel(entry.issuer);
		const account = otpSanitizeLabel(entry.account);
		let label;
		if (issuer !== '') label = otpUriEncode(issuer) + ':' + otpUriEncode(account);
		else label = (account.indexOf(':') === -1 ? '' : ':') + otpUriEncode(account);
		let query = 'secret=' + otpUriEncode(secret);
		if (issuer !== '') query += '&issuer=' + otpUriEncode(issuer);
		query += '&algorithm=' + otpUriEncode(algo);
		if (kind === 'hotp') {
			const digits = entry.digits === undefined ? 6 : otpJsonInt(entry.digits);
			if (digits !== 6 && digits !== 8) throw otpError('otp_uri_invalid');
			const counter = entry.counter === undefined ? 0 : otpJsonInt(entry.counter);
			if (Number.isNaN(counter) || counter < 0) throw otpError('otp_uri_invalid');
			return 'otpauth://hotp/' + label + '?' + query + '&digits=' + digits + '&counter=' + counter;
		}
		if (kind === 'steam') {
			if (entry.digits !== undefined && otpJsonInt(entry.digits) !== 5) throw otpError('otp_uri_invalid');
			return 'otpauth://totp/' + label + '?' + query + '&digits=5&period=30&encoder=steam';
		}
		const digits = entry.digits === undefined ? 6 : otpJsonInt(entry.digits);
		if (digits !== 6 && digits !== 8) throw otpError('otp_uri_invalid');
		const period = entry.period === undefined ? 30 : otpJsonInt(entry.period);
		if (Number.isNaN(period) || period < 15 || period > 60) throw otpError('otp_uri_invalid');
		return 'otpauth://totp/' + label + '?' + query + '&digits=' + digits + '&period=' + period;
	}

	// ── AIM-12 keyed dedupe index ──────────────────────────────────────────

	const SHA256_K = [
		0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
		0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
		0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
		0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
		0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
		0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
		0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
		0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
	];

	/**
	 * Pure-JS SHA-256 (FIPS 180-4). libsodium has SHA-256 but only behind
	 * the async sodium() gate; the keyed dedupe index is synchronous and
	 * pure, so it uses hmacWith() with this hash instead.
	 */
	function sha256Pure(message) {
		const ml = message.length;
		const bitLenHi = Math.floor(ml / 0x20000000);
		const bitLenLo = (ml << 3) >>> 0;
		const withPad = ml + 1;
		const padLen = (56 - (withPad % 64) + 64) % 64;
		const total = withPad + padLen + 8;
		const msg = new Uint8Array(total);
		msg.set(message);
		msg[ml] = 0x80;
		const dv = new DataView(msg.buffer);
		dv.setUint32(total - 8, bitLenHi >>> 0);
		dv.setUint32(total - 4, bitLenLo);

		let h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
		let h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
		const w = new Uint32Array(64);
		const rotr = (x, n) => ((x >>> n) | (x << (32 - n))) >>> 0;

		for (let off = 0; off < total; off += 64) {
			for (let t = 0; t < 16; t++) w[t] = dv.getUint32(off + t * 4);
			for (let t = 16; t < 64; t++) {
				const s0 = (rotr(w[t - 15], 7) ^ rotr(w[t - 15], 18) ^ (w[t - 15] >>> 3)) >>> 0;
				const s1 = (rotr(w[t - 2], 17) ^ rotr(w[t - 2], 19) ^ (w[t - 2] >>> 10)) >>> 0;
				w[t] = (w[t - 16] + s0 + w[t - 7] + s1) >>> 0;
			}
			let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
			for (let t = 0; t < 64; t++) {
				const S1 = (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) >>> 0;
				const ch = ((e & f) ^ (~e & g)) >>> 0;
				const t1 = (h + S1 + ch + SHA256_K[t] + w[t]) >>> 0;
				const S0 = (rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) >>> 0;
				const maj = ((a & b) ^ (a & c) ^ (b & c)) >>> 0;
				const t2 = (S0 + maj) >>> 0;
				h = g; g = f; f = e; e = (d + t1) >>> 0;
				d = c; c = b; b = a; a = (t1 + t2) >>> 0;
			}
			h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0;
			h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0; h6 = (h6 + g) >>> 0; h7 = (h7 + h) >>> 0;
		}
		const out = new Uint8Array(32);
		const odv = new DataView(out.buffer);
		odv.setUint32(0, h0); odv.setUint32(4, h1); odv.setUint32(8, h2); odv.setUint32(12, h3);
		odv.setUint32(16, h4); odv.setUint32(20, h5); odv.setUint32(24, h6); odv.setUint32(28, h7);
		return out;
	}

	function otpToHexLower(bytes) {
		let out = '';
		for (let i = 0; i < bytes.length; i++) out += (bytes[i] < 16 ? '0' : '') + bytes[i].toString(16);
		return out;
	}

	/** Canonical dedupe string: secret|algo|digits|period (counter for HOTP). */
	function otpDedupeCanonical(entry) {
		if (!entry || typeof entry !== 'object') throw otpError('otp_payload_invalid');
		const secret = otpNormalizeSecret(entry.secret);
		const algo = otpAlgoName(entry.algo);
		if (algo === null || algo === 'MD5') throw otpError('otp_payload_invalid');
		const digits = otpJsonInt(entry.digits);
		if (Number.isNaN(digits)) throw otpError('otp_payload_invalid');
		const kind = entry.kind === undefined ? 'totp' : String(entry.kind).toLowerCase();
		if (kind === 'hotp') {
			const counter = otpJsonInt(entry.counter);
			if (Number.isNaN(counter) || counter < 0) throw otpError('otp_payload_invalid');
			return secret + '|' + algo + '|' + digits + '|' + counter;
		}
		const period = entry.period === undefined ? 30 : otpJsonInt(entry.period);
		if (Number.isNaN(period)) throw otpError('otp_payload_invalid');
		return secret + '|' + algo + '|' + digits + '|' + period;
	}

	/**
	 * AIM-12: lowercase hex HMAC-SHA256(sessionKey, canonical entry
	 * string). Keyed so the index never holds a bare secret hash.
	 */
	function otpDedupeKey(entry, sessionKeyBytes) {
		if (!(sessionKeyBytes instanceof Uint8Array) || sessionKeyBytes.length === 0) {
			throw otpError('otp_dedupe_key_invalid');
		}
		const mac = hmacWith(sha256Pure, 64, sessionKeyBytes, utf8(otpDedupeCanonical(entry)));
		return otpToHexLower(mac);
	}

	/**
	 * AIM-12: {dedupeKeyHex: {titles: [existing item titles]}} for a set of
	 * vault entries. Only keyed hashes and titles are stored, never a
	 * secret; the map is wiped with the session key on lock.
	 */
	function buildOtpDedupeIndex(entries, sessionKeyBytes) {
		if (!Array.isArray(entries)) throw otpError('otp_payload_invalid');
		const index = {};
		for (const e of entries) {
			const key = otpDedupeKey(e, sessionKeyBytes);
			const title = otpSanitizeLabel(e.issuer
				? (e.account ? e.issuer + ' (' + e.account + ')' : e.issuer)
				: e.account) || 'Authenticator';
			if (!Object.prototype.hasOwnProperty.call(index, key)) index[key] = { titles: [] };
			if (index[key].titles.indexOf(title) === -1) index[key].titles.push(title);
		}
		return index;
	}

	// ── AIM-11 HOTP counter merge ──────────────────────────────────────────

	/**
	 * Merge a local and a remote HOTP counter after a sync conflict:
	 * the maximum wins (never loses a code), both values are reported so
	 * the UI can show the conflict notice. Negative or non-safe integers
	 * are rejected with hotp_counter_invalid.
	 */
	function mergeHotpCounter(local, remote) {
		if (!Number.isSafeInteger(local) || local < 0 || !Number.isSafeInteger(remote) || remote < 0) {
			throw otpError('hotp_counter_invalid');
		}
		return { counter: Math.max(local, remote), conflict: local !== remote, values: [local, remote] };
	}

	// ── AIM-14 backup codes ────────────────────────────────────────────────

	/**
	 * Parse pasted backup codes: one per line, trimmed, deduped,
	 * case preserved (codes are case-sensitive), 4–20 alphanumeric
	 * characters each. Blank lines are ignored; every other bad line is
	 * returned in `invalid` so nothing is silently dropped.
	 */
	function parseBackupCodes(text) {
		if (typeof text !== 'string') throw otpError('otp_payload_invalid');
		const codes = [], invalid = [], seen = Object.create(null);
		const lines = text.split(/\r\n|\r|\n/);
		for (const line of lines) {
			const t = line.trim();
			if (t === '') continue;
			if (!/^[A-Za-z0-9]{4,20}$/.test(t)) { invalid.push(t); continue; }
			if (seen[t]) continue;
			seen[t] = true;
			codes.push(t);
		}
		return { codes: codes, invalid: invalid };
	}

	// ── exports ────────────────────────────────────────────────────────────

	const api = {
		sodiumReady,
		toB64, fromB64, toHex, fromHex, utf8, decodeUtf8, wipe, bytesEqual, sha1: sha1Pure,
		randomBytes, randomIntBelow, randomKey,
		KDF_SPEC, KDF_FLOOR, assertKdfFloor, effectiveSalt, deriveKek,
		sealAead, openAead, wrapKey, unwrapKey,
		generateKeypair, keypairFromSeed, sealToPubkey, unsealFromPubkey,
		fingerprint, pubkeyBase32Short,
		RECOVERY_ALPHABET, generateRecoveryKey, normalizeRecoveryKey,
		initVault, unlockVault, unlockVaultRecovery,
		itemAad, encryptItem, decryptItem, unwrapItemCek,
		claimUnwrapKey, sealClaimCek, unsealClaimCek,
		agentTokenHash, makePairingCode, parsePairingCode,
		buildAgentPackage, openAgentPackage,
		buildAgentItemView, openAgentItemView,
		buildHandoverPackage, openHandoverPackage,
		createClaimPayload, openClaimPayload,
		requestFragment, parseRequestFragment,
		powSolve, powVerify, powLeadingZeroBits, powHashHex,
		exportManifestCanonical, signExportManifest, verifyExportManifest,
		toB64Url: async (bytes) => { const s = await sodium(); return toB64UrlSync(s, bytes); },
		fromB64Url: async (str) => { const s = await sodium(); return fromB64UrlSync(s, str); },
		totp, hotp, totpDefault, STEAM_ALPHABET,
		parseOtpAuth, parseOtpMigration, mergeOtpMigration, parseAuthenticatorJson,
		detectAuthenticatorFormat, otpauthUri,
		otpDedupeKey, buildOtpDedupeIndex, mergeHotpCounter, parseBackupCodes,
		base32Decode, otpNormalizeSecret, otpSanitizeLabel, OTP_LIMITS,
		PASSWORD_CHARSET, generatePassword, generatePin, pickWord,
	};

	const g = typeof globalThis !== 'undefined' ? globalThis
		: (typeof window !== 'undefined' ? window : self);
	g.VaultCrypto = api;
	if (typeof module !== 'undefined' && module.exports) {
		module.exports = api;
	}
})();
