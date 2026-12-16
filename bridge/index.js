'use strict';

const fs = require('node:fs');
const http = require('node:http');
const path = require('node:path');
const {
  SHARED_KEY_BUFFER,
  decryptToken,
  encryptChunked,
  extractTokens,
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

function createBridgeRouter({
  keyBuf,
  guildId,
  allowedDiscordUserIds = null,
  allowPlaintextDiscordToSignal = false,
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
      const envelopes = encryptChunked(
        {
          v: 1,
          d: 's2d',
          s: sigMsg.sender,
          t: sigMsg.timestamp,
          b: sigMsg.body,
          q: sigMsg.quote || undefined,
        },
        keyBuf,
        guildId
      );
      for (const envelope of envelopes) {
        await sendToDiscord(envelope);
      }
      return { forwarded: true, chunks: envelopes.length };
    },

    async handleDiscordMessage(dcMsg) {
      if (allowedDiscordUserIds && !allowedDiscordUserIds.has(dcMsg.authorId)) {
        logger.warn(`[bridge] Ignoring Discord message from unauthorized user ${dcMsg.authorId}.`);
        return { forwarded: false, reason: 'unauthorized-user' };
      }

      const content = (dcMsg.content || '').trim();
      if (!content) {
        return { forwarded: false, reason: 'empty' };
      }

      const tokens = extractTokens(content);
      let plaintext;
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
          parts.push(decrypted.b);
        }
        plaintext = parts.join('\n').trim();
      } else if (allowPlaintextDiscordToSignal) {
        plaintext = content;
      } else {
        logger.info('[bridge] Ignored unencrypted Discord message (use extension encrypted reply).');
        return { forwarded: false, reason: 'unencrypted-ignored' };
      }

      if (!plaintext) {
        return { forwarded: false, reason: 'empty-plaintext' };
      }

      const sent = await sendToSignal(plaintext);
      echoTracker.remember(sent.timestamp, plaintext);
      return { forwarded: true, timestamp: sent.timestamp };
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
    allowPlaintextDiscordToSignal: env.ALLOW_PLAINTEXT_DISCORD_TO_SIGNAL === 'true',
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
    allowPlaintextDiscordToSignal: cfg.allowPlaintextDiscordToSignal,
    sendToDiscord: (content) => discord.sendMessage(content),
    sendToSignal: (text) => signal.sendGroupMessage(signalGroupId, text),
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
