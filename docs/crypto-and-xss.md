# Encryption and XSS Immunity

## Wire Format (AES-256-GCM)

`bridge/crypto.js` (Node `node:crypto`) and `extension/background.js` (Web Crypto `crypto.subtle`) share an identical wire format:

- **Key:** A fixed 32-byte key (`SHARED_ENCRYPTION_KEY` / `SHARED_KEY_B64`) is intentionally hard-coded in both `bridge/crypto.js` and `extension/background.js` so Discord's servers never receive plaintext messages (the goal is keeping plaintext off Discord rather than hiding ciphertext from users of this repository/extension).
- **Cipher:** `AES-256-GCM` with a fresh random 12-byte IV per message and a 128-bit (16-byte) authentication tag.
- **Additional Authenticated Data (AAD):** UTF-8 bytes of `signal-bridge:v1:<DISCORD_GUILD_ID>`. Ciphertexts are cryptographically bound to the target Discord server and fail authentication if replayed into another server.
- **Envelope:** `` `[SB1:<base64url(iv || ciphertext || tag)>]` `` (wrapped in inline code backticks so Discord Markdown never italicizes `_` characters inside base64url).
- **Attachment binary format:** `SB1A || iv (12B) || ciphertext || tag (16B)` (max `8 MiB` plaintext), authenticated with AAD `signal-bridge:v1:att:<DISCORD_GUILD_ID>` and uploaded to Discord as opaque `att-<idx>.sb1` (`application/octet-stream`).
- **Plaintext JSON (v1):**
  - `v`: `1`
  - `d`: `"s2d"` (Signal → Discord) or `"d2s"` (Discord → Signal)
  - `s`: sender name (capped at 128 chars)
  - `t`: Unix epoch milliseconds
  - `b`: message body (capped at 4000 chars; optional when `a` is non-empty)
  - `q`: optional `{ s, b }` reply quote (capped at 300 chars, attached only to chunk 1)
  - `a`: optional array (up to 10 items) of `{ f, n, m, z }` attachment metadata (`f`: `att-<idx>.sb1`, `n`: sanitized filename, `m`: MIME type, `z`: byte size; attached only to chunk 1)
  - `p`: optional `[partIndex, partTotal]` when long messages are split across multiple Discord messages to stay within Discord's 2000-character limit.

## Browser Extension XSS Defenses

1. **Zero HTML or script sinks:** Neither `content.js`, `background.js`, `popup.js`, nor `popup.html` uses `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `eval`, `new Function`, inline event handlers, or unvalidated `href`/`src` attributes. Decrypted sender names, quotes, and bodies are rendered strictly via `document.createElement` and `textContent`.
2. **Closed Shadow DOM isolation:** Every decrypted message card and the encrypted reply composer live inside `attachShadow({ mode: 'closed' })` roots so Discord page scripts and stylesheets cannot inspect or alter decrypted DOM nodes.
3. **Background-only key isolation:** The AES-256 `CryptoKey` is imported as non-extractable (`extractable: false`) inside `extension/background.js`. `content.js` never receives the raw key; it sends `decrypt` / `encrypt` requests over `browser.runtime.sendMessage`, and `background.js` validates `sender.url` against Discord hosts and `/channels/<configuredGuildId>/` before performing crypto.
4. **Strict payload sanitization & CSP:** Decrypted JSON is copied onto `Object.create(null)` with explicit type and length bounds to block prototype pollution. `extension/manifest.json` enforces `script-src 'self'; object-src 'none'; base-uri 'none';`.
5. **Safe attachment rendering:** Only allowlisted raster images (`jpeg`, `png`, `gif`, `webp`, `avif` — never `image/svg+xml`), `mp4`/`webm`/`quicktime` video, and safe audio formats render inline via revoked-on-clear `blob:` URLs inside closed Shadow DOM. All other file types (including SVG, HTML, PDF, and scripts) render strictly as a Download button creating an `application/octet-stream` Blob.
6. **Automated enforcement:** `test/extension-xss.test.js` runs both a static sink audit across `extension/` and dynamic sandboxed DOM tests feeding `<script>`, `<img onerror>`, `<svg onload>`, `javascript:`, and `image/svg+xml` payloads through `extension/content.js`.
