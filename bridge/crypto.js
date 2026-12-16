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
const ATTACHMENT_MAGIC = Buffer.from('SB1A', 'ascii');
const MAX_ATTACHMENT_BYTES = 8 * 1024 * 1024;
const MAX_ATTACHMENTS = 10;
const ATT_FILENAME_REGEX = /^att-\d+\.sb1$/;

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

function makeAttachmentAad(guildId) {
  return Buffer.from(`signal-bridge:v1:att:${validateGuildId(guildId)}`, 'utf8');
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

function encryptAttachment(plainBuf, keyBuf, guildId) {
  if (!Buffer.isBuffer(plainBuf) || plainBuf.length === 0 || plainBuf.length > MAX_ATTACHMENT_BYTES) {
    throw new Error(`Attachment size must be between 1 and ${MAX_ATTACHMENT_BYTES} bytes.`);
  }
  const iv = crypto.randomBytes(IV_BYTES);
  const cipher = crypto.createCipheriv('aes-256-gcm', keyBuf, iv, { authTagLength: TAG_BYTES });
  cipher.setAAD(makeAttachmentAad(guildId));
  const ciphertext = Buffer.concat([cipher.update(plainBuf), cipher.final()]);
  const tag = cipher.getAuthTag();
  return Buffer.concat([ATTACHMENT_MAGIC, iv, ciphertext, tag]);
}

function decryptAttachment(packedBuf, keyBuf, guildId) {
  if (!Buffer.isBuffer(packedBuf) || packedBuf.length <= ATTACHMENT_MAGIC.length + IV_BYTES + TAG_BYTES) {
    throw new Error('Encrypted attachment too short.');
  }
  if (!packedBuf.subarray(0, ATTACHMENT_MAGIC.length).equals(ATTACHMENT_MAGIC)) {
    throw new Error('Invalid encrypted attachment header.');
  }
  const offset = ATTACHMENT_MAGIC.length;
  const iv = packedBuf.subarray(offset, offset + IV_BYTES);
  const tag = packedBuf.subarray(packedBuf.length - TAG_BYTES);
  const ciphertext = packedBuf.subarray(offset + IV_BYTES, packedBuf.length - TAG_BYTES);

  const decipher = crypto.createDecipheriv('aes-256-gcm', keyBuf, iv, { authTagLength: TAG_BYTES });
  decipher.setAAD(makeAttachmentAad(guildId));
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
}

function normalizePayload(input) {
  if (!input || typeof input !== 'object') {
    throw new Error('Payload must be an object.');
  }
  const d = input.d === 'd2s' ? 'd2s' : 's2d';
  const s = typeof input.s === 'string' ? input.s.trim().slice(0, MAX_SENDER_CHARS) : '';
  const t = Number.isSafeInteger(input.t) && input.t > 0 ? input.t : Date.now();
  const b = typeof input.b === 'string' ? input.b.slice(0, MAX_BODY_CHARS) : '';

  const attachments = [];
  if (Array.isArray(input.a)) {
    for (const rawAtt of input.a.slice(0, MAX_ATTACHMENTS)) {
      if (!rawAtt || typeof rawAtt !== 'object' || typeof rawAtt.f !== 'string' || !ATT_FILENAME_REGEX.test(rawAtt.f)) {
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

  if (b.length === 0 && attachments.length === 0) {
    throw new Error('Payload body or attachments must be non-empty.');
  }

  const out = Object.create(null);
  out.v = 1;
  out.d = d;
  out.s = s;
  out.t = t;
  out.b = b;

  if (attachments.length > 0) {
    out.a = attachments;
  }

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
  return `\`${ENVELOPE_PREFIX}${token}${ENVELOPE_SUFFIX}\``;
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
    const rawParts = splitByCodePoints(payload.b || '', chunkChars);
    const bodyParts = rawParts.length > 0 ? rawParts : [''];
    if (bodyParts.length > 20) {
      throw new Error('Message too long to chunk safely into Discord messages.');
    }
    const envelopes = bodyParts.map((part, idx) =>
      encryptEnvelope(
        {
          ...payload,
          b: part,
          q: idx === 0 ? payload.q : undefined,
          a: idx === 0 ? payload.a : undefined,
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
  ATTACHMENT_MAGIC,
  DISCORD_MAX_CHARS,
  ENVELOPE_PREFIX,
  ENVELOPE_SUFFIX,
  MAX_ATTACHMENT_BYTES,
  MAX_ATTACHMENTS,
  SHARED_ENCRYPTION_KEY,
  SHARED_KEY_BUFFER,
  decryptAttachment,
  decryptToken,
  encryptAttachment,
  encryptChunked,
  encryptEnvelope,
  extractTokens,
  normalizePayload,
  parseKey,
  sanitizeFilename,
  validateGuildId,
};
