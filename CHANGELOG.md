# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## 1.5.0 - 2026-12-14

Initial public release.

### Added
- Zero-knowledge credential vault: client-side-encrypted logins, TOTP secrets and secure notes (libsodium Argon2id + XChaCha20-Poly1305); the server stores ciphertext only.
- Passphrase + recovery-key wrapped master key; lockdown mode with proof-verified unlock (sealed nonce challenge).
- Idempotent item sync with HMAC-signed cursors and CAS versions.
- Collections, handover and DMS item types for shared credential workflows.
- Peppered, salted audit log with 90-day retention — no content is ever logged.
- Companion gate for mobile clients covering app-password and Basic credentials.
- Support-us surface and `.env` paste import/copy-out for the broker CLI.
- Public privacy pages for the mobile companion (EN/DE).

### Requirements
- Nextcloud 32–35 · PHP 8.2–8.5 with the sodium extension.
