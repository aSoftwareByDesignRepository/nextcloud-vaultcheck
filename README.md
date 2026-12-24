# VaultCheck for Nextcloud

App ID in Nextcloud: **`vaultcheck`**. Clone path:

```bash
git clone https://github.com/aSoftwareByDesignRepository/nextcloud-vaultcheck.git /path/to/nextcloud/apps/vaultcheck
```

---

Zero-knowledge credential vault for Nextcloud — client-side encrypted passwords, TOTP secrets and secure notes.

## Overview

VaultCheck stores credentials (logins, TOTP secrets, secure notes) as **client-side-encrypted ciphertext only** — the server never sees a master key, passphrase, or plaintext item. A free AGPL web app; an optional mobile companion lets you take the same vault with you.

## Features

- **True zero-knowledge personal vault**: passphrase + recovery-key wrapped master key — neither Software by Design nor your server operator can read vault contents
- **Client-side encryption** via libsodium (Argon2id + XChaCha20-Poly1305)
- **Lockdown mode** with proof-verified unlock (sealed nonce challenge)
- **Idempotent item sync** with HMAC-signed cursors and CAS versions — safe retries, no duplicates
- **Collections, handover and document-management items** for team credential workflows
- **Peppered, salted audit log** (90-day retention) — no content is ever logged
- **Companion gate** for mobile clients (app-password and Basic credentials)
- **Scoped agent access**: grant a helper program (AI assistant, script) temporary, field-scoped access to single items — inject-only secrets never leave the local broker

## Local agent CLI

`bin/vaultcheck-agent` brokers granted secrets into child processes (`exec`), an MCP stdio server (`mcp`), a scoped inject-proxy (`proxy`), or an `ssh-agent` socket. It ships inside the app; to run it on any device:

```bash
curl -fsSLO https://<your-instance>/apps/vaultcheck/agent/vaultcheck-agent \
  && php vaultcheck-agent pair --server https://<your-instance>
```

The grant dialog in the app renders the same command with your server address filled in.

## Requirements

- Nextcloud 32–35
- PHP 8.2–8.5 with the sodium extension

## Privacy

The server stores ciphertext only. The companion app's privacy policy lives at
<https://nextcloud.software-by-design.de/en/privacy-vaultcheck-mobile.html>
([German](https://nextcloud.software-by-design.de/de/datenschutz-vaultcheck-mobile.html)).

## License

[AGPL-3.0](LICENSE) — Software by Design GbR, Schleswig
