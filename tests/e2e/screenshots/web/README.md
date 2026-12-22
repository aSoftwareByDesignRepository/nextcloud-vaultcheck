# Web evidence screenshots (ATLAS audit round, 2026-12-22)

Captured by `tests/e2e/otp-evidence-capture.spec.js` from surfaces that had
just passed their checks in the same session. Regenerate with:

```
NODE_PATH=../../../tourcheck/node_modules npx playwright test -c tests/e2e/playwright.config.js tests/e2e/otp-evidence-capture.spec.js
```

| File | Surface | Proves |
|---|---|---|
| `import-dialog.png` | "Import from authenticator app" dialog | The new web import surface renders with paste, file and QR-image inputs |
| `import-review.png` | Review list after pasting a TOTP + HOTP URI | Metadata-only rows (issuer/account/algorithm/digits/period), no secret |
| `import-report.png` | Per-row report after import | Created/failed counts per row |
| `detail-otp-actions.png` | Item detail of an imported HOTP entry | HOTP counter shown, no countdown |
| `detail-actions-menu.png` | Detail overflow menu | New OTP actions (`Add backup codes`, `Show otpauth URI`) are in the one overflow |
| `claim-qr.png` | One-time-link dialog with the QR | The QR is drawn client-side from the exact claim URL |

No mobile screenshots: Android/iOS device runs are an environment gap in this
session (see the ATLAS report next to the feature spec).
