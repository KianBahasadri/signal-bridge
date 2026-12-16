'use strict';

(() => {
  const SHARED_KEY_B64 = 'y5cw7H3IDIXi-ylMRngWAhV53s1N1fr2Dv5yyxkkLM4';
  const GUILD_ID_REGEX = /^\d{17,22}$/;
  const MSG_POST_PATH_REGEX = /^\/api\/v\d+\/channels\/\d{17,22}\/messages\/?$/;
  const ATT_INIT_PATH_REGEX = /^\/api\/v\d+\/channels\/\d{17,22}\/attachments\/?$/;
  const ATTACHMENT_MAGIC = new Uint8Array([0x53, 0x42, 0x31, 0x41]); // "SB1A"
  const IV_BYTES = 12;
  const TAG_BYTES = 16;
  const ATTACHMENT_OVERHEAD = ATTACHMENT_MAGIC.length + IV_BYTES + TAG_BYTES; // 32
  const MAX_ATTACHMENT_BYTES = 8 * 1024 * 1024;
  const MAX_TRACKED_UPLOADS = 64;
  const DISCORD_MAX_CHARS = 2000;
  const textEncoder = new TextEncoder();

  const state = { enabled: false, guildId: '' };
  const pendingUploadsByUrl = new Map();
  const completedUploadsByFilename = new Map();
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

  function sanitizeFilename(name, fallback = 'attachment') {
    if (typeof name !== 'string') return fallback;
    const cleaned = name
      .replace(/[\x00-\x1f\x7f/\\]/g, '_')
      .replace(/^\.+/, '')
      .trim()
      .slice(0, 120);
    return cleaned || fallback;
  }

  function trimMap(map) {
    while (map.size > MAX_TRACKED_UPLOADS) {
      const oldest = map.keys().next().value;
      map.delete(oldest);
    }
  }

  function isActiveOnGuild() {
    return Boolean(
      state.enabled &&
      GUILD_ID_REGEX.test(state.guildId) &&
      location.pathname.startsWith(`/channels/${state.guildId}/`)
    );
  }

  function matchApiPath(method, rawUrl, regex) {
    if (String(method || 'GET').toUpperCase() !== 'POST') return false;
    try {
      const parsed = new URL(String(rawUrl || ''), location.origin);
      return parsed.origin === location.origin && regex.test(parsed.pathname);
    } catch {
      return false;
    }
  }

  function isDiscordMessagePost(method, rawUrl) {
    return matchApiPath(method, rawUrl, MSG_POST_PATH_REGEX);
  }

  function isAttachmentsInitPost(method, rawUrl) {
    return matchApiPath(method, rawUrl, ATT_INIT_PATH_REGEX);
  }

  async function encryptSingle(text, guildId, key, attachmentsMeta = []) {
    const payload = { v: 1, d: 'd2s', s: '', t: Date.now(), b: text };
    if (attachmentsMeta.length > 0) {
      payload.a = attachmentsMeta;
    }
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
    return `\`[SB1:${bytesToBase64Url(packed)}]\``;
  }

  async function encryptOutgoingContent(text, guildId, attachmentsMeta = []) {
    const trimmed = typeof text === 'string' ? text.trim() : '';
    const hasAtts = Array.isArray(attachmentsMeta) && attachmentsMeta.length > 0;
    if ((!trimmed && !hasAtts) || trimmed.startsWith('[SB1:') || trimmed.startsWith('`[SB1:')) {
      return null;
    }
    const key = await getAesKey();
    let candidate = trimmed;
    let envelope = await encryptSingle(candidate, guildId, key, attachmentsMeta);
    if (envelope.length <= DISCORD_MAX_CHARS) {
      return envelope;
    }
    const chars = Array.from(candidate);
    let len = Math.min(chars.length, 1300);
    while (len >= 0) {
      candidate = chars.slice(0, len).join('');
      envelope = await encryptSingle(candidate, guildId, key, attachmentsMeta);
      if (envelope.length <= DISCORD_MAX_CHARS) {
        return envelope;
      }
      if (len === 0) break;
      len = Math.floor(len * 0.8);
    }
    return null;
  }

  async function encryptAttachmentBytes(plainBytes, guildId) {
    const key = await getAesKey();
    const iv = crypto.getRandomValues(new Uint8Array(IV_BYTES));
    const cipherBuf = await crypto.subtle.encrypt(
      {
        name: 'AES-GCM',
        iv,
        additionalData: textEncoder.encode(`signal-bridge:v1:att:${guildId}`),
        tagLength: 128,
      },
      key,
      plainBytes
    );
    const cipherBytes = new Uint8Array(cipherBuf);
    const packed = new Uint8Array(ATTACHMENT_MAGIC.length + IV_BYTES + cipherBytes.length);
    packed.set(ATTACHMENT_MAGIC, 0);
    packed.set(iv, ATTACHMENT_MAGIC.length);
    packed.set(cipherBytes, ATTACHMENT_MAGIC.length + IV_BYTES);
    return packed;
  }

  async function readBinaryBody(body) {
    if (!body) return null;
    if (typeof Blob !== 'undefined' && body instanceof Blob) {
      return {
        bytes: new Uint8Array(await body.arrayBuffer()),
        mime: typeof body.type === 'string' && body.type ? body.type.toLowerCase().slice(0, 100) : 'application/octet-stream',
      };
    }
    if (body instanceof ArrayBuffer) {
      return { bytes: new Uint8Array(body), mime: 'application/octet-stream' };
    }
    if (ArrayBuffer.isView(body)) {
      return {
        bytes: new Uint8Array(body.buffer, body.byteOffset, body.byteLength),
        mime: 'application/octet-stream',
      };
    }
    return null;
  }

  function rewriteAttachmentsInit(rawBody, guildId) {
    let parsed;
    try {
      parsed = JSON.parse(rawBody);
    } catch {
      return null;
    }
    if (!parsed || !Array.isArray(parsed.files) || parsed.files.length === 0) {
      return null;
    }
    const byId = new Map();
    let changed = false;
    parsed.files.forEach((file, idx) => {
      if (!file || typeof file.file_size !== 'number' || file.file_size <= 0 || file.file_size > MAX_ATTACHMENT_BYTES) {
        return;
      }
      const encName = `att-${idx}.sb1`;
      const origName = sanitizeFilename(file.filename);
      byId.set(String(file.id ?? idx), { guildId, origName, encName });
      file.filename = encName;
      file.file_size += ATTACHMENT_OVERHEAD;
      changed = true;
    });
    if (!changed) return null;
    return { body: JSON.stringify(parsed), byId };
  }

  function recordAttachmentSlots(respJson, byId) {
    if (!respJson || !Array.isArray(respJson.attachments)) return;
    respJson.attachments.forEach((slot, idx) => {
      if (!slot || typeof slot.upload_url !== 'string' || typeof slot.upload_filename !== 'string') return;
      const meta = byId.get(String(slot.id ?? idx));
      if (!meta) return;
      pendingUploadsByUrl.set(slot.upload_url, {
        guildId: meta.guildId,
        origName: meta.origName,
        encName: meta.encName,
        uploadFilename: slot.upload_filename,
      });
      trimMap(pendingUploadsByUrl);
    });
  }

  async function transformMessagePayload(parsed, guildId, extraMetas = []) {
    if (!parsed || typeof parsed !== 'object') return false;
    const matchedMetas = [...extraMetas];
    if (Array.isArray(parsed.attachments)) {
      for (const att of parsed.attachments) {
        if (!att || typeof att.uploaded_filename !== 'string') continue;
        const meta = completedUploadsByFilename.get(att.uploaded_filename);
        if (!meta) continue;
        completedUploadsByFilename.delete(att.uploaded_filename);
        att.filename = meta.f;
        matchedMetas.push(meta);
      }
    }
    const content = typeof parsed.content === 'string' ? parsed.content : '';
    const envelope = await encryptOutgoingContent(content, guildId, matchedMetas);
    if (!envelope) return matchedMetas.length > 0;
    parsed.content = envelope;
    return true;
  }

  async function transformFormData(formData, guildId) {
    const extraMetas = [];
    for (const [field, value] of Array.from(formData.entries())) {
      if (field === 'payload_json' || typeof Blob === 'undefined' || !(value instanceof Blob)) continue;
      if (value.size <= 0 || value.size > MAX_ATTACHMENT_BYTES) continue;
      const idx = extraMetas.length;
      const encName = `att-${idx}.sb1`;
      const origName = sanitizeFilename(typeof value.name === 'string' ? value.name : encName);
      const mime = typeof value.type === 'string' && value.type ? value.type.toLowerCase().slice(0, 100) : 'application/octet-stream';
      const plain = new Uint8Array(await value.arrayBuffer());
      const packed = await encryptAttachmentBytes(plain, guildId);
      const encBlob = new Blob([packed], { type: 'application/octet-stream' });
      formData.set(field, encBlob, encName);
      extraMetas.push({ f: encName, n: origName, m: mime, z: plain.length });
    }
    const payloadRaw = formData.get('payload_json');
    if (typeof payloadRaw === 'string') {
      try {
        const parsed = JSON.parse(payloadRaw);
        if (await transformMessagePayload(parsed, guildId, extraMetas)) {
          formData.set('payload_json', JSON.stringify(parsed));
        }
      } catch {
        // Leave payload_json untouched on parse error.
      }
    }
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
    xhrMeta.set(this, { method: String(method || 'GET').toUpperCase(), url: String(url || '') });
    return origOpen.call(this, method, url, ...rest);
  };

  XMLHttpRequest.prototype.send = function send(body) {
    const meta = xhrMeta.get(this);
    if (!meta) return origSend.call(this, body);

    if (meta.method === 'PUT' && pendingUploadsByUrl.has(meta.url)) {
      const info = pendingUploadsByUrl.get(meta.url);
      pendingUploadsByUrl.delete(meta.url);
      readBinaryBody(body)
        .then(async (bin) => {
          if (!bin) {
            origSend.call(this, body);
            return;
          }
          const packed = await encryptAttachmentBytes(bin.bytes, info.guildId);
          completedUploadsByFilename.set(info.uploadFilename, {
            f: info.encName,
            n: info.origName,
            m: bin.mime,
            z: bin.bytes.length,
          });
          trimMap(completedUploadsByFilename);
          origSend.call(this, new Blob([packed], { type: 'application/octet-stream' }));
        })
        .catch(() => {
          origSend.call(this, body);
        });
      return undefined;
    }

    if (!isActiveOnGuild()) {
      return origSend.call(this, body);
    }

    const activeGuild = state.guildId;
    if (isAttachmentsInitPost(meta.method, meta.url) && typeof body === 'string') {
      const rewritten = rewriteAttachmentsInit(body, activeGuild);
      if (!rewritten) return origSend.call(this, body);
      this.addEventListener('load', () => {
        try {
          if (this.status >= 200 && this.status < 300 && typeof this.responseText === 'string') {
            recordAttachmentSlots(JSON.parse(this.responseText), rewritten.byId);
          }
        } catch {}
      });
      return origSend.call(this, rewritten.body);
    }

    if (isDiscordMessagePost(meta.method, meta.url)) {
      if (typeof body === 'string') {
        let parsed;
        try {
          parsed = JSON.parse(body);
        } catch {
          return origSend.call(this, body);
        }
        transformMessagePayload(parsed, activeGuild)
          .then((changed) => {
            origSend.call(this, changed ? JSON.stringify(parsed) : body);
          })
          .catch(() => {
            origSend.call(this, body);
          });
        return undefined;
      }

      if (typeof FormData !== 'undefined' && body instanceof FormData) {
        transformFormData(body, activeGuild)
          .then(() => origSend.call(this, body))
          .catch(() => origSend.call(this, body));
        return undefined;
      }
    }

    return origSend.call(this, body);
  };

  if (typeof window.fetch === 'function') {
    const origFetch = window.fetch;
    window.fetch = async function fetch(input, init) {
      const rawUrl = typeof input === 'string' ? input : (input && input.url) || '';
      const method = String((init && init.method) || (input && typeof input === 'object' && input.method) || 'GET').toUpperCase();

      if (method === 'PUT' && pendingUploadsByUrl.has(rawUrl) && init && init.body) {
        const info = pendingUploadsByUrl.get(rawUrl);
        pendingUploadsByUrl.delete(rawUrl);
        try {
          const bin = await readBinaryBody(init.body);
          if (bin) {
            const packed = await encryptAttachmentBytes(bin.bytes, info.guildId);
            completedUploadsByFilename.set(info.uploadFilename, {
              f: info.encName,
              n: info.origName,
              m: bin.mime,
              z: bin.bytes.length,
            });
            trimMap(completedUploadsByFilename);
            return origFetch.call(this, input, {
              ...init,
              body: new Blob([packed], { type: 'application/octet-stream' }),
            });
          }
        } catch {
          // Fall through to original fetch.
        }
      }

      if (isActiveOnGuild() && init) {
        const activeGuild = state.guildId;
        if (isAttachmentsInitPost(method, rawUrl) && typeof init.body === 'string') {
          const rewritten = rewriteAttachmentsInit(init.body, activeGuild);
          if (rewritten) {
            const response = await origFetch.call(this, input, { ...init, body: rewritten.body });
            if (response && response.ok && typeof response.clone === 'function') {
              response.clone().json().then((j) => recordAttachmentSlots(j, rewritten.byId)).catch(() => {});
            }
            return response;
          }
        }

        if (isDiscordMessagePost(method, rawUrl)) {
          if (typeof init.body === 'string') {
            try {
              const parsed = JSON.parse(init.body);
              if (await transformMessagePayload(parsed, activeGuild)) {
                return origFetch.call(this, input, { ...init, body: JSON.stringify(parsed) });
              }
            } catch {
              // Fall through to original fetch.
            }
          } else if (typeof FormData !== 'undefined' && init.body instanceof FormData) {
            await transformFormData(init.body, activeGuild).catch(() => {});
            return origFetch.call(this, input, init);
          }
        }
      }

      return origFetch.call(this, input, init);
    };
  }
})();
