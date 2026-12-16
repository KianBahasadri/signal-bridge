'use strict';

(() => {
  const SHARED_KEY_B64 = 'y5cw7H3IDIXi-ylMRngWAhV53s1N1fr2Dv5yyxkkLM4';
  const GUILD_ID_REGEX = /^\d{17,22}$/;
  const MSG_POST_PATH_REGEX = /^\/api\/v\d+\/channels\/\d{17,22}\/messages\/?$/;
  const IV_BYTES = 12;
  const DISCORD_MAX_CHARS = 2000;
  const textEncoder = new TextEncoder();

  const state = { enabled: false, guildId: '' };
  let cachedKeyPromise = null;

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

  function getAesKey() {
    cachedKeyPromise ??= crypto.subtle.importKey(
      'raw',
      base64UrlToBytes(SHARED_KEY_B64),
      { name: 'AES-GCM' },
      false,
      ['encrypt']
    );
    return cachedKeyPromise;
  }

  function isActiveOnGuild() {
    return Boolean(
      state.enabled &&
      GUILD_ID_REGEX.test(state.guildId) &&
      location.pathname.startsWith(`/channels/${state.guildId}/`)
    );
  }

  function isDiscordMessagePost(method, rawUrl) {
    if (String(method || 'GET').toUpperCase() !== 'POST') return false;
    try {
      const parsed = new URL(String(rawUrl || ''), location.origin);
      return parsed.origin === location.origin && MSG_POST_PATH_REGEX.test(parsed.pathname);
    } catch {
      return false;
    }
  }

  async function encryptSingle(text, guildId, key) {
    const payload = { v: 1, d: 'd2s', s: 'You', t: Date.now(), b: text };
    const plaintext = textEncoder.encode(JSON.stringify(payload));
    const iv = crypto.getRandomValues(new Uint8Array(IV_BYTES));
    const cipherBuf = await crypto.subtle.encrypt(
      {
        name: 'AES-GCM',
        iv,
        additionalData: textEncoder.encode(`signal-bridge:v1:${guildId}`),
        tagLength: 128,
      },
      key,
      plaintext
    );
    const cipherBytes = new Uint8Array(cipherBuf);
    const packed = new Uint8Array(IV_BYTES + cipherBytes.length);
    packed.set(iv, 0);
    packed.set(cipherBytes, IV_BYTES);
    return `[SB1:${bytesToBase64Url(packed)}]`;
  }

  async function encryptOutgoingContent(text, guildId) {
    const trimmed = typeof text === 'string' ? text.trim() : '';
    if (!trimmed || trimmed.startsWith('[SB1:')) {
      return null;
    }
    const key = await getAesKey();
    let candidate = trimmed;
    let envelope = await encryptSingle(candidate, guildId, key);
    if (envelope.length <= DISCORD_MAX_CHARS) {
      return envelope;
    }
    const chars = Array.from(candidate);
    let len = Math.min(chars.length, 1300);
    while (len > 0) {
      candidate = chars.slice(0, len).join('');
      envelope = await encryptSingle(candidate, guildId, key);
      if (envelope.length <= DISCORD_MAX_CHARS) {
        return envelope;
      }
      len = Math.floor(len * 0.8);
    }
    return null;
  }

  window.addEventListener('message', (event) => {
    if (event.source !== window || event.origin !== location.origin) return;
    const data = event.data;
    if (data && data.__sbConfig === true) {
      state.enabled = Boolean(data.enabled);
      state.guildId = typeof data.guildId === 'string' && GUILD_ID_REGEX.test(data.guildId)
        ? data.guildId
        : '';
    }
  });
  window.postMessage({ __sbReady: true }, location.origin);

  const xhrMeta = new WeakMap();
  const origOpen = XMLHttpRequest.prototype.open;
  const origSend = XMLHttpRequest.prototype.send;

  XMLHttpRequest.prototype.open = function open(method, url, ...rest) {
    xhrMeta.set(this, { method, url });
    return origOpen.call(this, method, url, ...rest);
  };

  XMLHttpRequest.prototype.send = function send(body) {
    const meta = xhrMeta.get(this);
    if (!meta || !isActiveOnGuild() || !isDiscordMessagePost(meta.method, meta.url)) {
      return origSend.call(this, body);
    }

    const activeGuild = state.guildId;
    if (typeof body === 'string') {
      let parsed;
      try {
        parsed = JSON.parse(body);
      } catch {
        return origSend.call(this, body);
      }
      if (!parsed || typeof parsed.content !== 'string' || !parsed.content.trim() || parsed.content.trim().startsWith('[SB1:')) {
        return origSend.call(this, body);
      }
      encryptOutgoingContent(parsed.content, activeGuild)
        .then((envelope) => {
          if (envelope) parsed.content = envelope;
          origSend.call(this, JSON.stringify(parsed));
        })
        .catch(() => {
          origSend.call(this, body);
        });
      return undefined;
    }

    if (typeof FormData !== 'undefined' && body instanceof FormData) {
      const payloadRaw = body.get('payload_json');
      if (typeof payloadRaw === 'string') {
        let parsed;
        try {
          parsed = JSON.parse(payloadRaw);
        } catch {
          return origSend.call(this, body);
        }
        if (parsed && typeof parsed.content === 'string' && parsed.content.trim() && !parsed.content.trim().startsWith('[SB1:')) {
          encryptOutgoingContent(parsed.content, activeGuild)
            .then((envelope) => {
              if (envelope) {
                parsed.content = envelope;
                body.set('payload_json', JSON.stringify(parsed));
              }
              origSend.call(this, body);
            })
            .catch(() => {
              origSend.call(this, body);
            });
          return undefined;
        }
      }
    }

    return origSend.call(this, body);
  };

  if (typeof window.fetch === 'function') {
    const origFetch = window.fetch;
    window.fetch = async function fetch(input, init) {
      const rawUrl = typeof input === 'string' ? input : (input && input.url) || '';
      const method = (init && init.method) || (input && typeof input === 'object' && input.method) || 'GET';

      if (isActiveOnGuild() && isDiscordMessagePost(method, rawUrl) && init) {
        const activeGuild = state.guildId;
        if (typeof init.body === 'string') {
          try {
            const parsed = JSON.parse(init.body);
            if (parsed && typeof parsed.content === 'string') {
              const envelope = await encryptOutgoingContent(parsed.content, activeGuild);
              if (envelope) {
                parsed.content = envelope;
                return origFetch.call(this, input, { ...init, body: JSON.stringify(parsed) });
              }
            }
          } catch {
            // Fall through to original fetch.
          }
        } else if (typeof FormData !== 'undefined' && init.body instanceof FormData) {
          const payloadRaw = init.body.get('payload_json');
          if (typeof payloadRaw === 'string') {
            try {
              const parsed = JSON.parse(payloadRaw);
              if (parsed && typeof parsed.content === 'string') {
                const envelope = await encryptOutgoingContent(parsed.content, activeGuild);
                if (envelope) {
                  parsed.content = envelope;
                  init.body.set('payload_json', JSON.stringify(parsed));
                }
              }
            } catch {
              // Fall through to original fetch.
            }
          }
        }
      }

      return origFetch.call(this, input, init);
    };
  }
})();
