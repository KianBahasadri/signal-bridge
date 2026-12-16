'use strict';

const { validateGuildId } = require('./crypto');

const DISCORD_API_BASE = 'https://discord.com/api/v10';
const DISCORD_GATEWAY_URL = 'wss://gateway.discord.gg/?v=10&encoding=json';
const INTENTS = (1 << 0) | (1 << 9) | (1 << 15); // GUILDS | GUILD_MESSAGES | MESSAGE_CONTENT
const HTTP_TIMEOUT_MS = 10_000;
const USER_AGENT = 'SignalBridge (https://github.com/KianBahasadri/signal-bridge, 1.0.0)';
const EXTENSION_INSTALL_URL = 'https://github.com/KianBahasadri/signal-bridge/releases/latest';
const DEFAULT_CHANNEL_TOPIC = `Encrypted Signal bridge — Install Firefox extension: ${EXTENSION_INSTALL_URL}`;

function slugifyChannelName(name) {
  return String(name || 'tech-bros-2')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 100) || 'tech-bros-2';
}

class DiscordClient {
  constructor({
    token,
    guildId,
    channelId = '',
    channelName = 'tech-bros-2',
    onMessage,
    logger = console,
    fetchFn = globalThis.fetch,
    WebSocketClass = globalThis.WebSocket,
  }) {
    if (!token) {
      throw new Error('DISCORD_BOT_TOKEN is required.');
    }
    this.token = token;
    this.guildId = validateGuildId(guildId);
    this.configuredChannelId = channelId ? String(channelId).trim() : '';
    this.channelName = slugifyChannelName(channelName);
    this.onMessage = onMessage;
    this.logger = logger;
    this.fetchFn = fetchFn;
    this.WebSocketClass = WebSocketClass;

    this.botUserId = null;
    this.channelId = null;
    this.ws = null;
    this.heartbeatTimer = null;
    this.reconnectTimer = null;
    this.lastSeq = null;
    this.sessionId = null;
    this.resumeGatewayUrl = null;
    this.awaitingAck = false;
    this.reconnectAttempts = 0;
    this.closed = false;
    this.ready = false;
  }

  async apiRequest(method, path, body = undefined) {
    const headers = {
      Authorization: `Bot ${this.token}`,
      'User-Agent': USER_AGENT,
    };
    const isForm = typeof FormData !== 'undefined' && body instanceof FormData;
    const init = {
      method,
      headers,
      signal: AbortSignal.timeout(isForm ? 30_000 : HTTP_TIMEOUT_MS),
    };
    if (body !== undefined) {
      if (isForm) {
        init.body = body;
      } else {
        headers['Content-Type'] = 'application/json';
        init.body = JSON.stringify(body);
      }
    }

    const res = await this.fetchFn(`${DISCORD_API_BASE}${path}`, init);
    if (res.status === 429) {
      const data = await res.json().catch(() => ({}));
      const retryMs = Math.min(Math.ceil((Number(data.retry_after) || 1) * 1000), 10_000);
      await new Promise((r) => {
        const t = setTimeout(r, retryMs);
        t.unref();
      });
      return this.apiRequest(method, path, body);
    }

    if (!res.ok) {
      const text = await res.text().catch(() => '');
      throw new Error(`Discord API ${method} ${path} failed (${res.status}): ${text.slice(0, 200)}`);
    }
    if (res.status === 204) {
      return null;
    }
    return res.json();
  }

  async ensureChannelTopic(channel) {
    if (!channel || !channel.id) {
      return;
    }
    const current = typeof channel.topic === 'string' ? channel.topic : '';
    if (current.includes(EXTENSION_INSTALL_URL)) {
      return;
    }
    const trimmed = current.trim();
    const suffix = `Install Firefox extension: ${EXTENSION_INSTALL_URL}`;
    let nextTopic;
    if (!trimmed) {
      nextTopic = DEFAULT_CHANNEL_TOPIC;
    } else if (trimmed.length + 1 + suffix.length <= 1024) {
      nextTopic = `${trimmed}\n${suffix}`;
    } else {
      nextTopic = `${trimmed.slice(0, 1024 - suffix.length - 2).trimEnd()}\n${suffix}`;
    }
    try {
      await this.apiRequest('PATCH', `/channels/${channel.id}`, { topic: nextTopic });
      this.logger.info(`[discord] Updated channel ${channel.id} description with extension install link.`);
    } catch (err) {
      this.logger.warn(`[discord] Could not update channel ${channel.id} description:`, err.message);
    }
  }

  async resolveChannel() {
    if (this.configuredChannelId) {
      const channel = await this.apiRequest('GET', `/channels/${this.configuredChannelId}`);
      if (!channel || channel.guild_id !== this.guildId) {
        throw new Error(
          `DISCORD_CHANNEL_ID ${this.configuredChannelId} does not belong to DISCORD_GUILD_ID ${this.guildId}.`
        );
      }
      await this.ensureChannelTopic(channel);
      this.channelId = channel.id;
      return this.channelId;
    }

    const channels = await this.apiRequest('GET', `/guilds/${this.guildId}/channels`);
    if (!Array.isArray(channels)) {
      throw new Error('Unexpected Discord guild channels response.');
    }
    const existing = channels.find(
      (c) => c && c.type === 0 && typeof c.name === 'string' && c.name.toLowerCase() === this.channelName
    );
    if (existing) {
      await this.ensureChannelTopic(existing);
      this.channelId = existing.id;
      return this.channelId;
    }

    const created = await this.apiRequest('POST', `/guilds/${this.guildId}/channels`, {
      name: this.channelName,
      type: 0,
      topic: DEFAULT_CHANNEL_TOPIC,
    });
    this.channelId = created.id;
    return this.channelId;
  }

  async sendMessage(content, files = []) {
    if (!this.channelId) {
      throw new Error('Discord target channel has not been resolved.');
    }
    if (Array.isArray(files) && files.length > 0) {
      const form = new FormData();
      form.append(
        'payload_json',
        JSON.stringify({ content, allowed_mentions: { parse: [] } })
      );
      files.forEach((file, idx) => {
        const blob = new Blob([file.data], { type: 'application/octet-stream' });
        form.append(`files[${idx}]`, blob, file.name);
      });
      return this.apiRequest('POST', `/channels/${this.channelId}/messages`, form);
    }
    return this.apiRequest('POST', `/channels/${this.channelId}/messages`, {
      content,
      allowed_mentions: { parse: [] },
    });
  }

  connectGateway() {
    if (this.closed) {
      return;
    }
    this.#clearTimers();

    const url = this.resumeGatewayUrl
      ? `${this.resumeGatewayUrl.replace(/\/$/, '')}/?v=10&encoding=json`
      : DISCORD_GATEWAY_URL;

    const ws = new this.WebSocketClass(url);
    this.ws = ws;
    this.awaitingAck = false;

    ws.addEventListener('message', (event) => {
      this.#handleGatewayPayload(event.data);
    });

    ws.addEventListener('close', (event) => {
      this.#clearHeartbeat();
      this.ready = false;
      if (this.closed) {
        return;
      }
      const code = event.code;
      if (code === 4004 || code === 4010 || code === 4011 || code === 4013 || code === 4014) {
        this.logger.error(
          `[discord] Fatal gateway close code ${code} (${event.reason || 'check bot token & MESSAGE CONTENT intent'}).`
        );
        process.exitCode = 1;
        this.stop();
        return;
      }
      this.logger.warn(`[discord] Gateway closed (code=${code}); scheduling reconnect.`);
      this.#scheduleReconnect();
    });

    ws.addEventListener('error', () => {
      this.logger.warn('[discord] Gateway socket error.');
    });
  }

  stop() {
    this.closed = true;
    this.ready = false;
    this.#clearTimers();
    if (this.ws) {
      try {
        this.ws.close(1000, 'shutdown');
      } catch {}
      this.ws = null;
    }
  }

  #sendGateway(payload) {
    if (this.ws && this.ws.readyState === 1) {
      this.ws.send(JSON.stringify(payload));
    }
  }

  #handleGatewayPayload(raw) {
    let data;
    try {
      data = JSON.parse(typeof raw === 'string' ? raw : Buffer.from(raw).toString('utf8'));
    } catch {
      return;
    }

    if (data.s !== null && data.s !== undefined) {
      this.lastSeq = data.s;
    }

    switch (data.op) {
      case 10: {
        // HELLO
        const intervalMs = data.d && data.d.heartbeat_interval ? data.d.heartbeat_interval : 41250;
        this.#startHeartbeat(intervalMs);
        if (this.sessionId && this.lastSeq !== null) {
          this.#sendGateway({
            op: 6,
            d: { token: this.token, session_id: this.sessionId, seq: this.lastSeq },
          });
        } else {
          this.#sendGateway({
            op: 2,
            d: {
              token: this.token,
              intents: INTENTS,
              properties: { os: 'linux', browser: 'signal-bridge', device: 'signal-bridge' },
            },
          });
        }
        break;
      }
      case 1: {
        // Immediate heartbeat request
        this.#sendGateway({ op: 1, d: this.lastSeq });
        break;
      }
      case 11: {
        // HEARTBEAT_ACK
        this.awaitingAck = false;
        break;
      }
      case 7: {
        // RECONNECT
        this.logger.info('[discord] Gateway requested reconnect.');
        try {
          this.ws.close(4000, 'reconnect');
        } catch {}
        break;
      }
      case 9: {
        // INVALID_SESSION
        if (!data.d) {
          this.sessionId = null;
          this.resumeGatewayUrl = null;
          this.lastSeq = null;
        }
        try {
          this.ws.close(4000, 'invalid_session');
        } catch {}
        break;
      }
      case 0: {
        // DISPATCH
        this.#handleDispatch(data.t, data.d);
        break;
      }
      default:
        break;
    }
  }

  #handleDispatch(type, d) {
    if (type === 'READY') {
      this.botUserId = d.user && d.user.id ? d.user.id : this.botUserId;
      this.sessionId = d.session_id || null;
      this.resumeGatewayUrl = d.resume_gateway_url || null;
      this.reconnectAttempts = 0;
      this.ready = true;
      this.logger.info(`[discord] Gateway ready as bot ${this.botUserId} on guild ${this.guildId}.`);
      return;
    }

    if (type === 'RESUMED') {
      this.reconnectAttempts = 0;
      this.ready = true;
      this.logger.info('[discord] Gateway session resumed.');
      return;
    }

    if (type === 'MESSAGE_CREATE' && d) {
      if (d.guild_id !== this.guildId || d.channel_id !== this.channelId) {
        return;
      }
      if (!d.author || d.author.bot || (this.botUserId && d.author.id === this.botUserId)) {
        return;
      }
      if (this.onMessage) {
        Promise.resolve(
          this.onMessage({
            id: d.id,
            guildId: d.guild_id,
            channelId: d.channel_id,
            authorId: d.author.id,
            authorName: d.author.global_name || d.author.username || d.author.id,
            content: typeof d.content === 'string' ? d.content : '',
            attachments: Array.isArray(d.attachments) ? d.attachments : [],
          })
        ).catch((err) => {
          this.logger.error('[discord] onMessage handler failed:', err.message);
        });
      }
    }
  }

  #startHeartbeat(intervalMs) {
    this.#clearHeartbeat();
    const jitterMs = Math.floor(Math.random() * Math.min(intervalMs, 5000));
    const tick = () => {
      if (this.awaitingAck) {
        this.logger.warn('[discord] Missed heartbeat ACK; reconnecting.');
        try {
          this.ws.close(4000, 'zombie');
        } catch {}
        return;
      }
      this.awaitingAck = true;
      this.#sendGateway({ op: 1, d: this.lastSeq });
      this.heartbeatTimer = setTimeout(tick, intervalMs);
      this.heartbeatTimer.unref();
    };
    this.heartbeatTimer = setTimeout(tick, jitterMs);
    this.heartbeatTimer.unref();
  }

  #scheduleReconnect() {
    this.#clearTimers();
    const delayMs = Math.min(1000 * 2 ** this.reconnectAttempts, 30_000);
    this.reconnectAttempts += 1;
    this.reconnectTimer = setTimeout(() => {
      this.connectGateway();
    }, delayMs);
    this.reconnectTimer.unref();
  }

  #clearHeartbeat() {
    if (this.heartbeatTimer) {
      clearTimeout(this.heartbeatTimer);
      this.heartbeatTimer = null;
    }
  }

  #clearTimers() {
    this.#clearHeartbeat();
    if (this.reconnectTimer) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
  }
}

module.exports = {
  DiscordClient,
  EXTENSION_INSTALL_URL,
  slugifyChannelName,
};
