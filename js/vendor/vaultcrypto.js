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
	async function totp(secretBytes, options) {
		const opts = options || {};
		const algo = opts.algo || 'sha256';
		const digits = opts.digits === undefined ? 6 : opts.digits;
		const period = opts.period === undefined ? 30 : opts.period;
		const t = opts.t === undefined ? Math.floor(Date.now() / 1000) : Math.floor(opts.t);
		if ((algo !== 'sha1' && algo !== 'sha256' && algo !== 'sha512')
			|| (digits !== 6 && digits !== 8)
			|| !(period >= 15 && period <= 60)) {
			const e = new Error('totp_params_unsupported');
			e.code = 'totp_params_unsupported';
			throw e;
		}
		const counter = Math.floor(t / period);
		const msg = new Uint8Array(8);
		const mdv = new DataView(msg.buffer);
		mdv.setUint32(0, Math.floor(counter / 0x100000000));
		mdv.setUint32(4, counter >>> 0);

		let hash;
		if (algo === 'sha1') {
			hash = hmacWith(sha1Pure, 64, secretBytes, msg);
		} else {
			const s = await sodium();
			const hashFn = algo === 'sha256'
				? ((b) => s.crypto_hash_sha256(b))
				: ((b) => s.crypto_hash_sha512(b));
			const blockSize = algo === 'sha256' ? 64 : 128;
			hash = hmacWith(hashFn, blockSize, secretBytes, msg);
		}
		const offset = hash[hash.length - 1] & 0x0f;
		const binary = (((hash[offset] & 0x7f) << 24)
			| ((hash[offset + 1] & 0xff) << 16)
			| ((hash[offset + 2] & 0xff) << 8)
			| (hash[offset + 3] & 0xff)) >>> 0;
		const code = String(binary % Math.pow(10, digits)).padStart(digits, '0');
		return { code, expiresIn: period - (t % period) };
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
		itemAad, encryptItem, decryptItem,
		totp, totpDefault,
		PASSWORD_CHARSET, generatePassword, generatePin, pickWord,
	};

	const g = typeof globalThis !== 'undefined' ? globalThis
		: (typeof window !== 'undefined' ? window : self);
	g.VaultCrypto = api;
	if (typeof module !== 'undefined' && module.exports) {
		module.exports = api;
	}
})();
