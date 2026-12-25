# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## 1.6.0 - 2026-12-25

### Added

- Authenticator import: paste `otpauth` links, Google Authenticator QR batches or third-party exports in the web app, scan QR codes in the companion, or import from the command line. Plain exports from Aegis, 2FAS, andOTP, FreeOTP and Bitwarden Authenticator are recognised; encrypted exports are refused with a pointer to re-export unencrypted.
- HOTP and Steam Guard one-time codes. The HOTP counter only moves when you explicitly generate the next code, and conflicting counters merge to the higher value with a visible notice.
- OTP parity across web and companion: metadata badge and parameter display, per-item `otpauth` URI reveal behind re-authentication, backup codes stored as linked notes, clock-skew setting, next-code preview, issuer avatars, pinning and list sorting.
- Duplicate detection against your vault when importing, with a per-row override and a duplicate count in the health report.
- Undo for the last import in the web app and the companion.
- Claim-link QR display. The QR is drawn in your browser because the part of the link that unlocks the secret never goes to the server; the link stays available as text.

### Fixed

- Editing an item no longer rewrites its one-time-code parameters to SHA-256/6/30. Imported SHA-1, 8-digit, 60-second and Steam entries keep working after an edit.

## 1.5.2 - 2026-12-20

### Fixed

- Release packaging: bundled runtime assets (`js/vendor`, `css/vendor`, public docs) are no longer dropped from the archive; the build now fails if any runtime file is missing.

### Changed

- resync contract test (architecture-tolerant shell asset check)

## 1.5.1 - 2026-12-17

### Security

- companion gate fires only on token-backed Basic (Atlas Lens 2 refinement)

### Fixed

- catalog conflict error literals
- Grant agent access dialog explains the pairing flow it asks for
- centre the passphrase eye toggle, shrink "More options" to a 52px row
- gratis bootstrap claim — strict-shape first-run for the companion (VC-06 BQ-2)
- workspace Recipe-A rebuild — toggleable full-width filter panel, deduped titles, active-filter chips
- MOMOS audit pass-19 — directory enumeration privacy, DMS mail dedupe, editor secret visibility, dialog chrome, help popover, l10n catalog repair
- production-readiness backlog BL-3..BL-7 + adversarial race fixes
- preserve unknown plaintext keys on item edit
- CAS + row locks everywhere, commit-order sync_seq cursor (Atlas Lens 1)

### Added

- visible search, sort and type pills — panel no longer hidden behind a toggle
- tab-session key wrap — passphrase once per tab, navigation no longer relocks
- VC-20.1 l10n catalogs + durable seat-gate e2e probe
- VC-20.1 collection seat gate — shared items require a license seat
- dialog simplification sweep — action-card picker, forgiving unlock, one-exit dialogs
- app-store screenshots, info.xml entries, capture spec

### Changed

- add VerifyDeployedTree pre-migration guard
- save pending .env paste, dirty-guard collections, detail focus restore
- canonical signed-release Makefile targets
- commit pending worktree changes
- prove remaining rendered matrix surfaces
- make seat and health e2e proofs hermetic
- close web validation residual classes
- repair untranslated l10n catalog rows
- close unique-index write race paths
- harden access chrome and ATLAS web contracts
- vaults-first overview slice 1: sidebar places, one filter band, detail on demand (pass-25)
- resync app-feedback l10n consumer copies
- refreshed app screenshots from capture spec
- durable VC-20.1 seat-gate Playwright spec (5/5 live)
- localized info.xml + real app screenshots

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
