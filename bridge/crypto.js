'use strict';

const crypto = require('node:crypto');

const ENVELOPE_PREFIX = '[SB1:';
const ENVELOPE_SUFFIX = ']';
const ENVELOPE_REGEX = /\[SB1:([A-Za-z0-9_-]{40,2600})\]/g;
const EXACT_TOKEN_REGEX = /^[A-Za-z0-9_-]{40,2600}$/;
const GUILD_ID_REGEX = /^\d{17,22}$/;
const IV_BYTES = 12;
const TAG_BYTES = 16;
const KEY_BYTES = 32;
const DISCORD_MAX_CHARS = 2000;
const MAX_SENDER_CHARS = 128;
const MAX_QUOTE_CHARS = 300;
const MAX_BODY_CHARS = 4000;
const SHARED_ENCRYPTION_KEY = 'y5cw7H3IDIXi-ylMRngWAhV53s1N1fr2Dv5yyxkkLM4';

function parseKey(keyB64) {
  if (typeof keyB64 !== 'string' || !/^[A-Za-z0-9_-]{43}=?$/.test(keyB64.trim())) {
    throw new Error('BRIDGE_ENCRYPTION_KEY must be a 32-byte base64url key (43 chars).');
  }
  const buf = Buffer.from(keyB64.trim(), 'base64url');
  if (buf.length !== KEY_BYTES) {
    throw new Error(`BRIDGE_ENCRYPTION_KEY decoded to ${buf.length} bytes; expected ${KEY_BYTES}.`);
  }
  return buf;
}

const SHARED_KEY_BUFFER = parseKey(SHARED_ENCRYPTION_KEY);

function validateGuildId(guildId) {
  if (typeof guildId !== 'string' || !GUILD_ID_REGEX.test(guildId)) {
    throw new Error('DISCORD_GUILD_ID must be a 17-22 digit Discord snowflake.');
  }
  return guildId;
}

function makeAad(guildId) {
  return Buffer.from(`signal-bridge:v1:${validateGuildId(guildId)}`, 'utf8');
}

function normalizePayload(input) {
  if (!input || typeof input !== 'object') {
    throw new Error('Payload must be an object.');
  }
  const d = input.d === 'd2s' ? 'd2s' : 's2d';
  const s = typeof input.s === 'string' ? input.s.trim().slice(0, MAX_SENDER_CHARS) : '';
  const t = Number.isSafeInteger(input.t) && input.t > 0 ? input.t : Date.now();
  if (typeof input.b !== 'string' || input.b.length === 0) {
    throw new Error('Payload body must be a non-empty string.');
  }
  const b = input.b.slice(0, MAX_BODY_CHARS);

  const out = Object.create(null);
  out.v = 1;
  out.d = d;
  out.s = s;
  out.t = t;
  out.b = b;

  if (input.q && typeof input.q === 'object' && typeof input.q.b === 'string' && input.q.b.trim()) {
    const q = Object.create(null);
    q.s = typeof input.q.s === 'string' ? input.q.s.trim().slice(0, MAX_SENDER_CHARS) : '';
    q.b = input.q.b.trim().slice(0, MAX_QUOTE_CHARS);
    out.q = q;
  }

  if (
    Array.isArray(input.p) &&
    input.p.length === 2 &&
    Number.isInteger(input.p[0]) &&
    Number.isInteger(input.p[1]) &&
    input.p[0] >= 1 &&
    input.p[0] <= input.p[1] &&
    input.p[1] <= 20
  ) {
    out.p = [input.p[0], input.p[1]];
  }

  return out;
}

function encryptEnvelope(payload, keyBuf, guildId) {
  const normalized = normalizePayload(payload);
  const plaintext = Buffer.from(JSON.stringify(normalized), 'utf8');
  const iv = crypto.randomBytes(IV_BYTES);
  const cipher = crypto.createCipheriv('aes-256-gcm', keyBuf, iv, { authTagLength: TAG_BYTES });
  cipher.setAAD(makeAad(guildId));
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = cipher.getAuthTag();
  const token = Buffer.concat([iv, ciphertext, tag]).toString('base64url');
  return `${ENVELOPE_PREFIX}${token}${ENVELOPE_SUFFIX}`;
}

function decryptToken(token, keyBuf, guildId) {
  if (typeof token !== 'string' || !EXACT_TOKEN_REGEX.test(token)) {
    throw new Error('Invalid envelope token format.');
  }
  const packed = Buffer.from(token, 'base64url');
  if (packed.length <= IV_BYTES + TAG_BYTES) {
    throw new Error('Encrypted payload too short.');
  }
  const iv = packed.subarray(0, IV_BYTES);
  const tag = packed.subarray(packed.length - TAG_BYTES);
  const ciphertext = packed.subarray(IV_BYTES, packed.length - TAG_BYTES);

  const decipher = crypto.createDecipheriv('aes-256-gcm', keyBuf, iv, { authTagLength: TAG_BYTES });
  decipher.setAAD(makeAad(guildId));
  decipher.setAuthTag(tag);
  const plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString('utf8');

  const parsed = JSON.parse(plaintext);
  if (!parsed || typeof parsed !== 'object' || parsed.v !== 1) {
    throw new Error('Unsupported payload version.');
  }
  return normalizePayload(parsed);
}

function extractTokens(text) {
  if (typeof text !== 'string' || !text.includes(ENVELOPE_PREFIX)) {
    return [];
  }
  const tokens = [];
  ENVELOPE_REGEX.lastIndex = 0;
  let match;
  while ((match = ENVELOPE_REGEX.exec(text)) !== null) {
    tokens.push(match[1]);
  }
  return tokens;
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

function encryptChunked(payload, keyBuf, guildId) {
  const single = encryptEnvelope(payload, keyBuf, guildId);
  if (single.length <= DISCORD_MAX_CHARS) {
    return [single];
  }

  let chunkChars = 700;
  while (chunkChars >= 120) {
    const bodyParts = splitByCodePoints(payload.b, chunkChars);
    if (bodyParts.length > 20) {
      throw new Error('Message too long to chunk safely into Discord messages.');
    }
    const envelopes = bodyParts.map((part, idx) =>
      encryptEnvelope(
        {
          ...payload,
          b: part,
          q: idx === 0 ? payload.q : undefined,
          p: [idx + 1, bodyParts.length],
        },
        keyBuf,
        guildId
      )
    );
    if (envelopes.every((env) => env.length <= DISCORD_MAX_CHARS)) {
      return envelopes;
    }
    chunkChars = Math.floor(chunkChars * 0.75);
  }
  throw new Error('Failed to fit encrypted message within Discord character limit.');
}

module.exports = {
  DISCORD_MAX_CHARS,
  ENVELOPE_PREFIX,
  ENVELOPE_SUFFIX,
  SHARED_ENCRYPTION_KEY,
  SHARED_KEY_BUFFER,
  decryptToken,
  encryptChunked,
  encryptEnvelope,
  extractTokens,
  normalizePayload,
  parseKey,
  validateGuildId,
};
