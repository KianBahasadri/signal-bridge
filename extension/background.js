'use strict';

const CONFIG_STORAGE_KEY = 'signalBridgeConfig';
const UPDATE_CACHE_KEY = 'updateStatus';
const UPDATE_SUCCESS_TTL_MS = 60 * 60 * 1000;
const UPDATE_FAILURE_TTL_MS = 5 * 60 * 1000;
const UPDATE_TIMEOUT_MS = 5000;

const ENVELOPE_PREFIX = '[SB1:';
const ENVELOPE_SUFFIX = ']';
const EXACT_TOKEN_REGEX = /^[A-Za-z0-9_-]{40,2600}$/;
const GUILD_ID_REGEX = /^\d{17,22}$/;
const KEY_B64_REGEX = /^[A-Za-z0-9_-]{43}=?$/;
const SHARED_KEY_B64 = 'y5cw7H3IDIXi-ylMRngWAhV53s1N1fr2Dv5yyxkkLM4';
const DISCORD_HOSTS = new Set(['discord.com', 'ptb.discord.com', 'canary.discord.com']);
const IV_BYTES = 12;
const TAG_BYTES = 16;
const DISCORD_MAX_CHARS = 2000;
const MAX_SENDER_CHARS = 128;
const MAX_QUOTE_CHARS = 300;
const MAX_BODY_CHARS = 4000;
const ATTACHMENT_MAGIC = new Uint8Array([0x53, 0x42, 0x31, 0x41]); // "SB1A"
const MAX_ATTACHMENT_BYTES = 8 * 1024 * 1024;
const MAX_ATTACHMENTS = 10;
const ATT_FILENAME_REGEX = /^att-\d+\.sb1$/;
const ATTACHMENT_HOSTS = new Set(['cdn.discordapp.com', 'media.discordapp.net']);
const ATTACHMENT_TIMEOUT_MS = 15_000;

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder('utf-8', { fatal: true });

let config = { guildId: '', enabled: true };
let cryptoKey = null;
let loaded = false;
let loadPromise = null;
let updateCheckPromise = null;

function base64UrlToBytes(str) {
  const normalized = str.replace(/-/g, '+').replace(/_/g, '/');
  const pad = normalized.length % 4 === 0 ? '' : '='.repeat(4 - (normalized.length % 4));
  const binary = atob(normalized + pad);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

function bytesToBase64Url(bytes) {
  let binary = '';
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function bytesToBase64(bytes) {
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let binary = '';
  const chunkSize = 0x8000;
  for (let i = 0; i < arr.length; i += chunkSize) {
    binary += String.fromCharCode.apply(null, arr.subarray(i, i + chunkSize));
  }
  return btoa(binary);
}

async function hasCdnPermissions() {
  try {
    if (browser?.permissions?.contains) {
      return Boolean(
        await browser.permissions.contains({
          origins: ['https://cdn.discordapp.com/*', 'https://media.discordapp.net/*'],
        })
      );
    }
  } catch {
    return true;
  }
  return true;
}

async function importAesKey(keyB64) {
  if (!keyB64 || !KEY_B64_REGEX.test(keyB64)) {
    return null;
  }
  const raw = base64UrlToBytes(keyB64);
  if (raw.length !== 32) {
    return null;
  }
  return crypto.subtle.importKey('raw', raw, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
}

function makeAad(guildId) {
  return textEncoder.encode(`signal-bridge:v1:${guildId}`);
}

function makeAttachmentAad(guildId) {
  return textEncoder.encode(`signal-bridge:v1:att:${guildId}`);
}

function sanitizeFilename(name, fallback = 'attachment') {
  if (typeof name !== 'string') return fallback;
  const cleaned = name
    .replace(/[\x00-\x1f\x7f/\\]/g, '_')
    .replace(/^\.+/, '')
    .trim()
    .slice(0, 120);
  return cleaned || fallback;
}

async function encryptAttachmentBytes(plainBytes, guildId, key) {
  if (!GUILD_ID_REGEX.test(guildId)) {
    throw new Error('Invalid guild ID.');
  }
  const input = plainBytes instanceof Uint8Array ? plainBytes : new Uint8Array(plainBytes);
  if (input.length === 0 || input.length > MAX_ATTACHMENT_BYTES) {
    throw new Error(`Attachment must be between 1 byte and 8 MiB.`);
  }
  const iv = crypto.getRandomValues(new Uint8Array(IV_BYTES));
  const cipherBuf = await crypto.subtle.encrypt(
    {
      name: 'AES-GCM',
      iv,
      additionalData: makeAttachmentAad(guildId),
      tagLength: 128,
    },
    key,
    input
  );
  const cipherBytes = new Uint8Array(cipherBuf);
  const packed = new Uint8Array(ATTACHMENT_MAGIC.length + IV_BYTES + cipherBytes.length);
  packed.set(ATTACHMENT_MAGIC, 0);
  packed.set(iv, ATTACHMENT_MAGIC.length);
  packed.set(cipherBytes, ATTACHMENT_MAGIC.length + IV_BYTES);
  return packed;
}

async function decryptAttachmentBytes(packedBytes, guildId, key) {
  if (!GUILD_ID_REGEX.test(guildId)) {
    throw new Error('Invalid guild ID.');
  }
  const packed = packedBytes instanceof Uint8Array ? packedBytes : new Uint8Array(packedBytes);
  if (packed.length <= ATTACHMENT_MAGIC.length + IV_BYTES + TAG_BYTES) {
    throw new Error('Encrypted attachment too short.');
  }
  for (let i = 0; i < ATTACHMENT_MAGIC.length; i += 1) {
    if (packed[i] !== ATTACHMENT_MAGIC[i]) {
      throw new Error('Invalid encrypted attachment header.');
    }
  }
  const offset = ATTACHMENT_MAGIC.length;
  const iv = packed.subarray(offset, offset + IV_BYTES);
  const ciphertextAndTag = packed.subarray(offset + IV_BYTES);
  const plainBuf = await crypto.subtle.decrypt(
    {
      name: 'AES-GCM',
      iv,
      additionalData: makeAttachmentAad(guildId),
      tagLength: 128,
    },
    key,
    ciphertextAndTag
  );
  return new Uint8Array(plainBuf);
}

function isAllowedAttachmentUrl(rawUrl) {
  if (typeof rawUrl !== 'string' || !rawUrl) return false;
  try {
    const parsed = new URL(rawUrl);
    return parsed.protocol === 'https:' && ATTACHMENT_HOSTS.has(parsed.hostname);
  } catch {
    return false;
  }
}

function sanitizeDecryptedPayload(parsed) {
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed) || parsed.v !== 1) {
    throw new Error('Unsupported message payload.');
  }

  const attachments = [];
  if (Array.isArray(parsed.a)) {
    for (const rawAtt of parsed.a.slice(0, MAX_ATTACHMENTS)) {
      if (
        !rawAtt ||
        typeof rawAtt !== 'object' ||
        Array.isArray(rawAtt) ||
        typeof rawAtt.f !== 'string' ||
        !ATT_FILENAME_REGEX.test(rawAtt.f)
      ) {
        continue;
      }
      const att = Object.create(null);
      att.f = rawAtt.f;
      att.n = sanitizeFilename(rawAtt.n);
      att.m = typeof rawAtt.m === 'string' && rawAtt.m.trim()
        ? rawAtt.m.trim().toLowerCase().slice(0, 100)
        : 'application/octet-stream';
      att.z = Number.isSafeInteger(rawAtt.z) && rawAtt.z >= 0 && rawAtt.z <= MAX_ATTACHMENT_BYTES
        ? rawAtt.z
        : 0;
      attachments.push(att);
    }
  }

  const bodyStr = typeof parsed.b === 'string' ? parsed.b.slice(0, MAX_BODY_CHARS) : '';
  if (bodyStr.length === 0 && attachments.length === 0) {
    throw new Error('Empty decrypted body.');
  }

  const clean = Object.create(null);
  clean.v = 1;
  clean.d = parsed.d === 'd2s' ? 'd2s' : 's2d';
  clean.s = typeof parsed.s === 'string' ? parsed.s.trim().slice(0, MAX_SENDER_CHARS) : '';
  clean.t = Number.isSafeInteger(parsed.t) && parsed.t > 0 ? parsed.t : 0;
  clean.b = bodyStr;

  if (attachments.length > 0) {
    clean.a = attachments;
  }

  if (parsed.q && typeof parsed.q === 'object' && !Array.isArray(parsed.q) && typeof parsed.q.b === 'string') {
    const quoteBody = parsed.q.b.trim().slice(0, MAX_QUOTE_CHARS);
    if (quoteBody) {
      const q = Object.create(null);
      q.s = typeof parsed.q.s === 'string' ? parsed.q.s.trim().slice(0, MAX_SENDER_CHARS) : '';
      q.b = quoteBody;
      clean.q = q;
    }
  }

  if (
    Array.isArray(parsed.p) &&
    parsed.p.length === 2 &&
    Number.isInteger(parsed.p[0]) &&
    Number.isInteger(parsed.p[1]) &&
    parsed.p[0] >= 1 &&
    parsed.p[0] <= parsed.p[1] &&
    parsed.p[1] <= 20
  ) {
    clean.p = [parsed.p[0], parsed.p[1]];
  }

  return clean;
}

async function decryptTokenWithKey(token, guildId, key) {
  if (typeof token !== 'string' || !EXACT_TOKEN_REGEX.test(token)) {
    throw new Error('Invalid token format.');
  }
  if (!GUILD_ID_REGEX.test(guildId)) {
    throw new Error('Invalid guild ID.');
  }
  const packed = base64UrlToBytes(token);
  if (packed.length <= IV_BYTES + TAG_BYTES) {
    throw new Error('Payload too short.');
  }
  const iv = packed.subarray(0, IV_BYTES);
  const ciphertextAndTag = packed.subarray(IV_BYTES);

  const plainBuf = await crypto.subtle.decrypt(
    {
      name: 'AES-GCM',
      iv,
      additionalData: makeAad(guildId),
      tagLength: 128,
    },
    key,
    ciphertextAndTag
  );

  const parsed = JSON.parse(textDecoder.decode(plainBuf));
  return sanitizeDecryptedPayload(parsed);
}

async function encryptSingleEnvelope(payload, guildId, key) {
  const plaintext = textEncoder.encode(JSON.stringify(payload));
  const iv = crypto.getRandomValues(new Uint8Array(IV_BYTES));
  const cipherBuf = await crypto.subtle.encrypt(
    {
      name: 'AES-GCM',
      iv,
      additionalData: makeAad(guildId),
      tagLength: 128,
    },
    key,
    plaintext
  );
  const cipherBytes = new Uint8Array(cipherBuf);
  const packed = new Uint8Array(IV_BYTES + cipherBytes.length);
  packed.set(iv, 0);
  packed.set(cipherBytes, IV_BYTES);
  return `\`${ENVELOPE_PREFIX}${bytesToBase64Url(packed)}${ENVELOPE_SUFFIX}\``;
}

function splitByCodePoints(str, maxChars) {
  const chars = Array.from(str);
  const parts = [];
  let start = 0;
  while (start < chars.length) {
    let end = Math.min(start + maxChars, chars.length);
    if (end < chars.length) {
      for (let i = end; i > start + Math.floor(maxChars * 0.6); i -= 1) {
        if (chars[i - 1] === '\n' || chars[i - 1] === ' ') {
          end = i;
          break;
        }
      }
    }
    parts.push(chars.slice(start, end).join(''));
    start = end;
  }
  return parts;
}

async function encryptBodyWithKey(body, guildId, key, attachmentsMeta = []) {
  const trimmed = typeof body === 'string' ? body.trim().slice(0, MAX_BODY_CHARS) : '';
  const hasAttachments = Array.isArray(attachmentsMeta) && attachmentsMeta.length > 0;
  if (!trimmed && !hasAttachments) {
    throw new Error('Message cannot be empty.');
  }
  const now = Date.now();
  const basePayload = { v: 1, d: 'd2s', s: 'You', t: now, b: trimmed };
  if (hasAttachments) {
    basePayload.a = attachmentsMeta.slice(0, MAX_ATTACHMENTS);
  }
  const single = await encryptSingleEnvelope(basePayload, guildId, key);
  if (single.length <= DISCORD_MAX_CHARS) {
    return [single];
  }

  let chunkChars = 700;
  while (chunkChars >= 120) {
    const rawParts = splitByCodePoints(trimmed, chunkChars);
    const parts = rawParts.length > 0 ? rawParts : [''];
    if (parts.length > 20) {
      throw new Error('Message too long.');
    }
    const envelopes = [];
    for (let i = 0; i < parts.length; i += 1) {
      const partPayload = { v: 1, d: 'd2s', s: 'You', t: now, b: parts[i], p: [i + 1, parts.length] };
      if (i === 0 && hasAttachments) {
        partPayload.a = attachmentsMeta.slice(0, MAX_ATTACHMENTS);
      }
      envelopes.push(await encryptSingleEnvelope(partPayload, guildId, key));
    }
    if (envelopes.every((e) => e.length <= DISCORD_MAX_CHARS)) {
      return envelopes;
    }
    chunkChars = Math.floor(chunkChars * 0.75);
  }
  throw new Error('Message exceeds Discord size limit after encryption.');
}

function extractGuildIdFromUrl(url) {
  if (typeof url !== 'string' || !url) return '';
  try {
    const parsed = new URL(url);
    if (parsed.protocol !== 'https:' || !DISCORD_HOSTS.has(parsed.hostname)) {
      return '';
    }
    const match = parsed.pathname.match(/^\/channels\/(\d{17,22})(?:\/|$)/);
    return match ? match[1] : '';
  } catch {
    return '';
  }
}

async function ensureLoaded() {
  if (loaded) return;
  loadPromise ??= (async () => {
    cryptoKey ??= await importAesKey(SHARED_KEY_B64);
    const data = await browser.storage.local.get([CONFIG_STORAGE_KEY]);
    const saved = data[CONFIG_STORAGE_KEY];
    if (saved && typeof saved === 'object') {
      const guildId = typeof saved.guildId === 'string' && GUILD_ID_REGEX.test(saved.guildId)
        ? saved.guildId
        : '';
      const enabled = saved.enabled !== false;
      config = { guildId, enabled };
    }
    loaded = true;
  })().finally(() => {
    loadPromise = null;
  });
  await loadPromise;
}

function publicState() {
  return {
    guildId: config.guildId,
    enabled: config.enabled,
    configured: Boolean(config.guildId && cryptoKey),
  };
}

async function updateTabBadge(tabId, url) {
  if (typeof tabId !== 'number') return;
  const tabGuildId = extractGuildIdFromUrl(url);
  const active = Boolean(config.enabled && config.guildId && cryptoKey && tabGuildId === config.guildId);
  try {
    await browser.action.setBadgeText({ tabId, text: active ? 'SB' : '' });
    if (active) {
      await browser.action.setBadgeBackgroundColor({ tabId, color: '#2456a3' });
    }
  } catch {
    // Tab may have closed.
  }
}

async function broadcastConfigChanged() {
  const state = publicState();
  const tabs = await browser.tabs.query({
    url: ['https://discord.com/*', 'https://ptb.discord.com/*', 'https://canary.discord.com/*'],
  }).catch(() => []);

  for (const tab of tabs) {
    if (typeof tab.id === 'number') {
      updateTabBadge(tab.id, tab.url);
      browser.tabs.sendMessage(tab.id, { type: 'config-changed', state }).catch(() => {});
    }
  }
  browser.runtime.sendMessage({ type: 'config-changed', state }).catch(() => {});
}

// --- Self-hosted GitHub Releases update status check (matches tab-volume-booster) ---

function parseVersion(value) {
  if (typeof value !== 'string' || !/^\d+(?:\.\d+)*$/.test(value)) return null;
  return value.split('.').map(Number);
}

function compareVersions(left, right) {
  const a = parseVersion(left);
  const b = parseVersion(right);
  if (!a || !b) return 0;
  const length = Math.max(a.length, b.length);
  for (let i = 0; i < length; i += 1) {
    const diff = (a[i] ?? 0) - (b[i] ?? 0);
    if (diff !== 0) return diff < 0 ? -1 : 1;
  }
  return 0;
}

function updateStatusResult(version, latestVersion) {
  if (!parseVersion(latestVersion)) {
    return { version, status: 'unknown', latestVersion: null };
  }
  return {
    version,
    status: compareVersions(version, latestVersion) < 0 ? 'update-available' : 'up-to-date',
    latestVersion,
  };
}

async function fetchLatestVersion(updateUrl, geckoId) {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), UPDATE_TIMEOUT_MS);
  try {
    const response = await fetch(updateUrl, { cache: 'no-cache', signal: controller.signal });
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    const data = await response.json();
    const updates = data?.addons?.[geckoId]?.updates;
    if (!Array.isArray(updates)) throw new Error('Malformed update manifest');

    let latestVersion = null;
    for (const entry of updates) {
      const ver = entry?.version;
      if (!parseVersion(ver)) continue;
      if (!latestVersion || compareVersions(ver, latestVersion) > 0) latestVersion = ver;
    }
    if (!latestVersion) throw new Error('No valid update versions');
    return latestVersion;
  } finally {
    clearTimeout(timeout);
  }
}

async function getUpdateStatus() {
  const manifest = browser.runtime.getManifest();
  const version = manifest.version;
  const gecko = manifest.browser_specific_settings?.gecko ?? {};
  const now = Date.now();

  try {
    const data = await browser.storage.session.get([UPDATE_CACHE_KEY]);
    const cache = data[UPDATE_CACHE_KEY];
    if (cache && typeof cache.checkedAt === 'number') {
      const ttl = cache.failed ? UPDATE_FAILURE_TTL_MS : UPDATE_SUCCESS_TTL_MS;
      if (now - cache.checkedAt < ttl) {
        return updateStatusResult(version, cache.failed ? null : cache.latestVersion);
      }
    }
  } catch {
    // Ignore session cache read failure.
  }

  updateCheckPromise ??= (async () => {
    try {
      if (!gecko.update_url || !gecko.id) throw new Error('Missing update metadata');
      const latestVersion = await fetchLatestVersion(gecko.update_url, gecko.id);
      await browser.storage.session
        .set({ [UPDATE_CACHE_KEY]: { checkedAt: Date.now(), latestVersion, failed: false } })
        .catch(() => {});
      return latestVersion;
    } catch {
      await browser.storage.session
        .set({ [UPDATE_CACHE_KEY]: { checkedAt: Date.now(), latestVersion: null, failed: true } })
        .catch(() => {});
      return null;
    }
  })().finally(() => {
    updateCheckPromise = null;
  });

  return updateStatusResult(version, await updateCheckPromise);
}

if (typeof browser !== 'undefined' && browser.runtime && browser.runtime.onMessage) {
  browser.runtime.onMessage.addListener(async (message, sender) => {
    if (!message || typeof message !== 'object') return undefined;
    await ensureLoaded();

    switch (message.type) {
      case 'get-public-state': {
        if (sender.tab && typeof sender.tab.id === 'number') {
          updateTabBadge(sender.tab.id, sender.tab.url || sender.url);
        }
        return publicState();
      }

      case 'get-popup-config': {
        if (sender.tab) {
          throw new Error('Forbidden from content script.');
        }
        return {
          guildId: config.guildId,
          enabled: config.enabled,
          configured: Boolean(config.guildId && cryptoKey),
          hasCdnPermission: await hasCdnPermissions(),
        };
      }

      case 'save-config': {
        if (sender.tab) {
          throw new Error('Forbidden from content script.');
        }
        const guildId = typeof message.guildId === 'string' ? message.guildId.trim() : '';
        const enabled = message.enabled !== false;

        if (guildId && !GUILD_ID_REGEX.test(guildId)) {
          return { ok: false, error: 'Server Guild ID must be 17-22 digits.' };
        }

        config = { guildId, enabled };
        await browser.storage.local.set({ [CONFIG_STORAGE_KEY]: config });
        await broadcastConfigChanged();
        return { ok: true, state: publicState() };
      }

      case 'decrypt': {
        if (!config.enabled || !cryptoKey || !config.guildId) {
          return { ok: false, error: 'not-configured' };
        }
        const senderGuildId = extractGuildIdFromUrl(sender.url || sender.tab?.url || '');
        if (!senderGuildId || senderGuildId !== config.guildId || message.guildId !== config.guildId) {
          return { ok: false, error: 'guild-mismatch' };
        }
        try {
          const payload = await decryptTokenWithKey(message.token, config.guildId, cryptoKey);
          return { ok: true, payload };
        } catch {
          return { ok: false, error: 'decrypt-failed' };
        }
      }

      case 'encrypt': {
        if (!config.enabled || !cryptoKey || !config.guildId) {
          return { ok: false, error: 'not-configured' };
        }
        const senderGuildId = extractGuildIdFromUrl(sender.url || sender.tab?.url || '');
        if (!senderGuildId || senderGuildId !== config.guildId || message.guildId !== config.guildId) {
          return { ok: false, error: 'guild-mismatch' };
        }
        try {
          const envelopes = await encryptBodyWithKey(
            message.body,
            config.guildId,
            cryptoKey,
            message.attachments
          );
          return { ok: true, envelopes };
        } catch (err) {
          return { ok: false, error: err.message || 'encrypt-failed' };
        }
      }

      case 'decrypt-attachment': {
        if (!config.enabled || !cryptoKey || !config.guildId) {
          return { ok: false, error: 'not-configured' };
        }
        const senderGuildId = extractGuildIdFromUrl(sender.url || sender.tab?.url || '');
        if (!senderGuildId || senderGuildId !== config.guildId || message.guildId !== config.guildId) {
          return { ok: false, error: 'guild-mismatch' };
        }
        if (!isAllowedAttachmentUrl(message.url)) {
          return { ok: false, error: 'invalid-attachment-url' };
        }
        if (!(await hasCdnPermissions())) {
          return { ok: false, error: 'missing-cdn-permission' };
        }
        const controller = new AbortController();
        const timeout = setTimeout(() => controller.abort(), ATTACHMENT_TIMEOUT_MS);
        let response;
        try {
          response = await fetch(message.url, { credentials: 'omit', signal: controller.signal });
        } catch (err) {
          clearTimeout(timeout);
          return { ok: false, error: `fetch-failed: ${err?.message || 'network'}`.slice(0, 120) };
        }
        try {
          if (!response.ok) {
            return { ok: false, error: `HTTP ${response.status}` };
          }
          const lenHeader = Number(response.headers.get('content-length') || 0);
          if (lenHeader > MAX_ATTACHMENT_BYTES + 1024) {
            return { ok: false, error: 'attachment-too-large' };
          }
          const packed = new Uint8Array(await response.arrayBuffer());
          if (packed.length > MAX_ATTACHMENT_BYTES + 1024) {
            return { ok: false, error: 'attachment-too-large' };
          }
          const bytes = await decryptAttachmentBytes(packed, config.guildId, cryptoKey);
          return { ok: true, b64: bytesToBase64(bytes) };
        } catch (err) {
          return { ok: false, error: `decrypt-failed: ${err?.name || 'error'}` };
        } finally {
          clearTimeout(timeout);
        }
      }

      case 'encrypt-attachment': {
        if (!config.enabled || !cryptoKey || !config.guildId) {
          return { ok: false, error: 'not-configured' };
        }
        const senderGuildId = extractGuildIdFromUrl(sender.url || sender.tab?.url || '');
        if (!senderGuildId || senderGuildId !== config.guildId || message.guildId !== config.guildId) {
          return { ok: false, error: 'guild-mismatch' };
        }
        try {
          const plain = message.bytes instanceof Uint8Array
            ? message.bytes
            : new Uint8Array(message.bytes || []);
          const encryptedBytes = await encryptAttachmentBytes(plain, config.guildId, cryptoKey);
          const safeName = sanitizeFilename(message.name);
          const safeMime = typeof message.mime === 'string' && message.mime.trim()
            ? message.mime.trim().toLowerCase().slice(0, 100)
            : 'application/octet-stream';
          return {
            ok: true,
            encryptedBytes,
            meta: {
              f: 'att-0.sb1',
              n: safeName,
              m: safeMime,
              z: plain.length,
            },
          };
        } catch (err) {
          return { ok: false, error: err.message || 'encrypt-attachment-failed' };
        }
      }

      case 'get-update-status':
        return getUpdateStatus();

      default:
        return undefined;
    }
  });

  browser.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
    if (changeInfo.url || changeInfo.status === 'complete') {
      ensureLoaded().then(() => updateTabBadge(tabId, changeInfo.url || tab.url));
    }
  });
}

if (typeof module !== 'undefined' && module.exports) {
  module.exports = {
    MAX_ATTACHMENT_BYTES,
    SHARED_KEY_B64,
    base64UrlToBytes,
    bytesToBase64Url,
    compareVersions,
    decryptAttachmentBytes,
    decryptTokenWithKey,
    encryptAttachmentBytes,
    encryptBodyWithKey,
    extractGuildIdFromUrl,
    importAesKey,
    sanitizeDecryptedPayload,
  };
}
