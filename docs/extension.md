# Firefox Extension

The browser extension lives in `extension/` as a zero-dependency, zero-build Firefox Manifest V3 add-on following the same packaging and signing workflow as `tab-volume-booster`.

## Files

| File | Role |
| --- | --- |
| `extension/manifest.json` | Firefox MV3 manifest (`strict_min_version: "142.0"`, `data_collection_permissions.required: ["none"]`, self-hosted `update_url` pointing to GitHub Releases `updates.json`, `action` popup, and `sidebar_action` panel). |
| `extension/background.js` | Stores `{ guildId, enabled }` in `browser.storage.local`, imports the hard-coded AES-256-GCM key via Web Crypto, fetches and decrypts `.sb1` attachments from Discord CDN (returning chunked base64), updates the toolbar badge (`SB`) on matching Discord server tabs, and checks `updates.json` with a 1-hour success / 5-minute failure session cache. |
| `extension/content.js` | Activates only on `https://(ptb.\|canary.)?discord.com/channels/<configuredGuildId>/*`. Observes `[id^="message-content-"]` nodes via `MutationObserver`, hides ciphertext and `.sb1` attachment wrappers non-destructively via `.sb-cipher-hidden`, renders closed Shadow DOM cards with inline safe media/downloads and a `Raw` toggle, and syncs `{ enabled, guildId }` to `page-encrypt.js` over `window.postMessage`. |
| `extension/page-encrypt.js` | Runs at `document_start` in `"world": "MAIN"`; wraps `XMLHttpRequest` and `fetch` to encrypt `POST /api/v*/channels/*/messages` content into `[SB1:...]` and Discord's 3-step `/attachments` → `PUT` upload → `/messages` file flow into `.sb1` blobs when enabled on the configured Discord server, passing plaintext through untouched when paused. |
| `extension/popup.html` / `extension/popup.js` | Native popup and sidebar UI for configuring `DISCORD_GUILD_ID`, pausing/enabling encryption/decryption, granting Discord CDN attachment permissions if missing (`Grant Attachment Access`), checking active tab status, and viewing update status. |
| `extension/icon.svg` | Toolbar and add-on icon. |
| `extension/sign.sh` | Local AMO unlisted signing helper (`npx --yes web-ext sign --channel=unlisted`), reading `WEB_EXT_API_KEY` / `WEB_EXT_API_SECRET` from `.env` or prompting and saving to gitignored `extension/.env`. |

## Permissions

- `permissions`: `["storage"]` only (`tabs` is omitted).
- `host_permissions`: restricted to Discord web origins (`discord.com`, `ptb.discord.com`, `canary.discord.com`), Discord CDN attachment hosts (`cdn.discordapp.com`, `media.discordapp.net`), and GitHub release hosts for the read-only `updates.json` check.

## Signing and Auto-Updates

- **Local signing:** Run `./extension/sign.sh` to sign the 7 packaged files into `extension/web-ext-artifacts/` and open the `.xpi` in Firefox.
- **CI release:** `.github/workflows/release.yml` runs on `main` whenever `extension/manifest.json` changes (or via `workflow_dispatch`), lints with `web-ext lint --self-hosted`, signs via AMO (`--channel=unlisted` using `WEB_EXT_API_KEY` and `WEB_EXT_API_SECRET` repository secrets), generates `updates.json` with SHA-256 `update_hash`, and publishes a GitHub Release (`v<version>`). Bump `"version"` in `extension/manifest.json` on every extension change.
