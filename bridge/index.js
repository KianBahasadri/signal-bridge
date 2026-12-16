'use strict';

const crypto = require('node:crypto');
const fs = require('node:fs');
const http = require('node:http');
const path = require('node:path');
const {
  ATTACHMENT_MAGIC,
  MAX_ATTACHMENT_BYTES,
  MAX_ATTACHMENTS,
  SHARED_KEY_BUFFER,
  decryptAttachment,
  decryptToken,
  encryptAttachment,
  encryptChunked,
  extractTokens,
  sanitizeFilename,
  validateGuildId,
} = require('./crypto');
const { DiscordClient } = require('./discord');
const { SignalClient } = require('./signal');

const DEDUP_TTL_MS = 120_000;

function loadDotEnvIfPresent(envPath) {
  if (!fs.existsSync(envPath)) {
    return;
  }
  const lines = fs.readFileSync(envPath, 'utf8').split(/\r?\n/);
  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) {
      continue;
    }
    const eq = line.indexOf('=');
    if (eq <= 0) {
      continue;
    }
    const key = line.slice(0, eq).trim();
    if (process.env[key] !== undefined) {
      continue;
    }
    let val = line.slice(eq + 1).trim();
    if (
      (val.startsWith('"') && val.endsWith('"')) ||
      (val.startsWith("'") && val.endsWith("'"))
    ) {
      val = val.slice(1, -1);
    }
    process.env[key] = val;
  }
}

class EchoTracker {
  constructor(ttlMs = DEDUP_TTL_MS) {
    this.ttlMs = ttlMs;
    this.byTimestamp = new Map();
  }

  remember(timestamp, body) {
    const now = Date.now();
    this.prune(now);
    this.byTimestamp.set(timestamp, { body, expiresAt: now + this.ttlMs });
  }

  consumeIfBridgeEcho(timestamp, body) {
    const now = Date.now();
    this.prune(now);
    const exact = this.byTimestamp.get(timestamp);
    if (exact) {
      this.byTimestamp.delete(timestamp);
      return true;
    }
    for (const [ts, entry] of this.byTimestamp.entries()) {
      if (Math.abs(ts - timestamp) <= 10_000 && entry.body === body) {
        this.byTimestamp.delete(ts);
        return true;
      }
    }
    return false;
  }

  prune(now = Date.now()) {
    for (const [ts, entry] of this.byTimestamp.entries()) {
      if (entry.expiresAt <= now) {
        this.byTimestamp.delete(ts);
      }
    }
  }
}

function isAllowedDiscordCdnUrl(rawUrl) {
  try {
    const parsed = new URL(rawUrl);
    return (
      parsed.protocol === 'https:' &&
      (parsed.hostname === 'cdn.discordapp.com' || parsed.hostname === 'media.discordapp.net')
    );
  } catch {
    return false;
  }
}

function createBridgeRouter({
  keyBuf,
  guildId,
  allowedDiscordUserIds = null,
  signalConfigDir = '/var/lib/signal-cli',
  tmpDir = '/tmp',
  fetchFn = globalThis.fetch,
  sendToDiscord,
  sendToSignal,
  echoTracker = new EchoTracker(),
  logger = console,
}) {
  return {
    async handleSignalMessage(sigMsg) {
      if (sigMsg.isSyncSent && echoTracker.consumeIfBridgeEcho(sigMsg.timestamp, sigMsg.body)) {
        return { forwarded: false, reason: 'bridge-echo' };
      }

      const files = [];
      const attMetas = [];
      const cleanupPaths = [];
      const notes = [];

      for (const att of (sigMsg.attachments || []).slice(0, MAX_ATTACHMENTS)) {
        if (!att.id || path.basename(att.id) !== att.id) continue;
        const srcPath = path.join(signalConfigDir, 'attachments', att.id);
        let raw;
        try {
          raw = await fs.promises.readFile(srcPath);
        } catch (err) {
          logger.warn(`[bridge] Could not read Signal attachment ${att.id}:`, err.message);
          notes.push(`[Attachment unavailable: ${sanitizeFilename(att.filename || att.id)}]`);
          continue;
        }
        if (raw.length === 0 || raw.length > MAX_ATTACHMENT_BYTES) {
          notes.push(`[Attachment omitted: ${sanitizeFilename(att.filename || att.id)} (>8 MiB)]`);
          await fs.promises.unlink(srcPath).catch(() => {});
          continue;
        }
        const encName = `att-${files.length}.sb1`;
        const encBytes = encryptAttachment(raw, keyBuf, guildId);
        files.push({ name: encName, data: encBytes });
        attMetas.push({
          f: encName,
          n: sanitizeFilename(att.filename || att.id),
          m: att.contentType || 'application/octet-stream',
          z: raw.length,
        });
        cleanupPaths.push(srcPath);
      }

      const bodyParts = [];
      if (sigMsg.body) bodyParts.push(sigMsg.body);
      if (notes.length > 0) bodyParts.push(notes.join('\n'));
      const finalBody = bodyParts.join('\n');

      if (!finalBody && attMetas.length === 0) {
        return { forwarded: false, reason: 'empty' };
      }

      const envelopes = encryptChunked(
        {
          v: 1,
          d: 's2d',
          s: sigMsg.sender,
          t: sigMsg.timestamp,
          b: finalBody,
          q: sigMsg.quote || undefined,
          a: attMetas.length > 0 ? attMetas : undefined,
        },
        keyBuf,
        guildId
      );
      for (let i = 0; i < envelopes.length; i += 1) {
        await sendToDiscord(envelopes[i], i === 0 ? files : []);
      }
      for (const p of cleanupPaths) {
        await fs.promises.unlink(p).catch(() => {});
      }
      return { forwarded: true, chunks: envelopes.length, attachments: files.length };
    },

    async handleDiscordMessage(dcMsg) {
      if (allowedDiscordUserIds && !allowedDiscordUserIds.has(dcMsg.authorId)) {
        logger.warn(`[bridge] Ignoring Discord message from unauthorized user ${dcMsg.authorId}.`);
        return { forwarded: false, reason: 'unauthorized-user' };
      }

      const content = (dcMsg.content || '').trim();
      const dcAttachments = Array.isArray(dcMsg.attachments) ? dcMsg.attachments : [];
      if (!content && dcAttachments.length === 0) {
        return { forwarded: false, reason: 'empty' };
      }

      const tokens = extractTokens(content);
      let plaintext = '';
      const attMetas = [];
      if (tokens.length > 0) {
        const parts = [];
        for (const token of tokens) {
          let decrypted;
          try {
            decrypted = decryptToken(token, keyBuf, guildId);
          } catch (err) {
            logger.warn('[bridge] Rejected undecryptable [SB1:...] message:', err.message);
            return { forwarded: false, reason: 'decrypt-failed' };
          }
          if (decrypted.b) parts.push(decrypted.b);
          if (Array.isArray(decrypted.a)) {
            attMetas.push(...decrypted.a);
          }
        }
        plaintext = parts.join('\n').trim();
      } else {
        plaintext = content;
      }

      const tempPaths = [];
      try {
        for (let i = 0; i < Math.min(dcAttachments.length, MAX_ATTACHMENTS); i += 1) {
          const dcAtt = dcAttachments[i];
          if (!dcAtt || !isAllowedDiscordCdnUrl(dcAtt.url)) continue;
          const filename = String(dcAtt.filename || '');
          const meta = attMetas.find((m) => m.f === filename) || attMetas[i] || null;
          if (Number.isFinite(dcAtt.size) && dcAtt.size > MAX_ATTACHMENT_BYTES + 1024) {
            logger.warn(`[bridge] Skipping oversized Discord attachment ${filename}`);
            continue;
          }

          const res = await fetchFn(dcAtt.url, { signal: AbortSignal.timeout(15_000) });
          if (!res.ok) {
            throw new Error(`Failed downloading Discord attachment (${res.status})`);
          }
          const packed = Buffer.from(await res.arrayBuffer());
          if (packed.length === 0 || packed.length > MAX_ATTACHMENT_BYTES + 1024) {
            throw new Error('Attachment exceeds size limit.');
          }
          const isEncryptedAtt =
            (packed.length > ATTACHMENT_MAGIC.length + 28 &&
              packed.subarray(0, ATTACHMENT_MAGIC.length).equals(ATTACHMENT_MAGIC)) ||
            filename.endsWith('.sb1');
          const plainBytes = isEncryptedAtt
            ? decryptAttachment(packed, keyBuf, guildId)
            : packed;
          const safeName = sanitizeFilename(meta?.n || filename.replace(/\.sb1$/, '') || 'attachment');
          const tempPath = path.join(
            tmpDir,
            `sb-${crypto.randomBytes(6).toString('hex')}-${safeName}`
          );
          await fs.promises.writeFile(tempPath, plainBytes, { mode: 0o600 });
          tempPaths.push(tempPath);
        }

        if (!plaintext && tempPaths.length === 0) {
          return { forwarded: false, reason: 'empty-plaintext' };
        }

        const author = (dcMsg.authorName || dcMsg.authorId || 'Discord').trim();
        const signalText = plaintext ? `[Discord] ${author}: ${plaintext}` : `[Discord] ${author}:`;

        const sent = await sendToSignal(signalText, tempPaths);
        echoTracker.remember(sent.timestamp, signalText);
        return { forwarded: true, timestamp: sent.timestamp, attachments: tempPaths.length };
      } finally {
        for (const p of tempPaths) {
          await fs.promises.unlink(p).catch(() => {});
        }
      }
    },
  };
}

function parseConfig(env) {
  const guildId = validateGuildId(env.DISCORD_GUILD_ID || '');
  const keyBuf = SHARED_KEY_BUFFER;
  const discordToken = (env.DISCORD_BOT_TOKEN || '').trim();
  if (!discordToken) {
    throw new Error('DISCORD_BOT_TOKEN is required.');
  }
  const signalAccount = (env.SIGNAL_ACCOUNT || '').trim();
  if (!signalAccount) {
    throw new Error('SIGNAL_ACCOUNT is required.');
  }
  const allowedRaw = (env.DISCORD_ALLOWED_USER_IDS || '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);

  return {
    guildId,
    keyBuf,
    discordToken,
    discordChannelId: (env.DISCORD_CHANNEL_ID || '').trim(),
    discordChannelName: (env.DISCORD_CHANNEL_NAME || 'tech-bros-2').trim(),
    allowedDiscordUserIds: allowedRaw.length > 0 ? new Set(allowedRaw) : null,
    signalAccount,
    signalGroupName: (env.SIGNAL_GROUP_NAME || 'Tech Bros 2').trim(),
    signalGroupId: (env.SIGNAL_GROUP_ID || '').trim(),
    signalConfigDir: (env.SIGNAL_CLI_CONFIG_DIR || '/var/lib/signal-cli').trim(),
    signalBinary: (env.SIGNAL_CLI_BIN || 'signal-cli').trim(),
    healthPort: Number(env.HEALTH_PORT || 8080),
  };
}

async function main() {
  loadDotEnvIfPresent(path.resolve(__dirname, '..', '.env'));
  const cfg = parseConfig(process.env);

  let healthy = false;
  let ready = false;
  let signalGroupId = null;

  const healthServer = http.createServer((req, res) => {
    if (req.url === '/healthz') {
      res.writeHead(healthy ? 200 : 503, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: healthy, ready }));
      return;
    }
    res.writeHead(404);
    res.end();
  });
  healthServer.listen(cfg.healthPort, '0.0.0.0');

  let router;
  const discord = new DiscordClient({
    token: cfg.discordToken,
    guildId: cfg.guildId,
    channelId: cfg.discordChannelId,
    channelName: cfg.discordChannelName,
    onMessage: (dcMsg) => router.handleDiscordMessage(dcMsg),
  });

  const signal = new SignalClient({
    binary: cfg.signalBinary,
    configDir: cfg.signalConfigDir,
    account: cfg.signalAccount,
    onMessage: (sigMsg) => router.handleSignalMessage(sigMsg),
    onExit: (err) => {
      console.error('[bridge] signal-cli daemon stopped unexpectedly:', err.message);
      healthy = false;
      ready = false;
      shutdown(1);
    },
  });

  router = createBridgeRouter({
    keyBuf: cfg.keyBuf,
    guildId: cfg.guildId,
    allowedDiscordUserIds: cfg.allowedDiscordUserIds,
    signalConfigDir: cfg.signalConfigDir,
    sendToDiscord: (content, files) => discord.sendMessage(content, files),
    sendToSignal: (text, attachments) => signal.sendGroupMessage(signalGroupId, text, attachments),
  });

  function shutdown(code = 0) {
    healthy = false;
    ready = false;
    discord.stop();
    signal.stop();
    healthServer.close(() => {
      process.exit(code);
    });
    const forceTimer = setTimeout(() => process.exit(code), 3000);
    forceTimer.unref();
  }

  process.on('SIGTERM', () => shutdown(0));
  process.on('SIGINT', () => shutdown(0));

  const channelId = await discord.resolveChannel();
  console.log(`[bridge] Resolved Discord channel ${channelId} in guild ${cfg.guildId}.`);

  signal.start();
  signalGroupId = await signal.resolveGroupId({
    groupId: cfg.signalGroupId,
    groupName: cfg.signalGroupName,
  });
  console.log(`[bridge] Resolved Signal group "${cfg.signalGroupName}" -> ${signalGroupId}.`);

  discord.connectGateway();
  healthy = true;
  ready = true;
  console.log('[bridge] Signal <-> Discord encrypted bridge running.');
}

if (require.main === module) {
  main().catch((err) => {
    console.error('[bridge] Startup failed:', err.message);
    process.exit(1);
  });
}

module.exports = {
  EchoTracker,
  createBridgeRouter,
  loadDotEnvIfPresent,
  parseConfig,
};
