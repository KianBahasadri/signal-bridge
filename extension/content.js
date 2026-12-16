'use strict';

(() => {
  const ENVELOPE_REGEX = /\[SB1:([A-Za-z0-9_-]{40,2600})\]/g;
  const GUILD_PATH_REGEX = /^\/channels\/(\d{17,22})(?:\/|$)/;
  const SVG_NS = 'http://www.w3.org/2000/svg';
  const HIDDEN_STYLE_ID = 'signal-bridge-host-style';
  const SAFE_IMAGE_MIMES = new Set([
    'image/jpeg',
    'image/png',
    'image/gif',
    'image/webp',
    'image/avif',
  ]);
  const SAFE_VIDEO_MIMES = new Set(['video/mp4', 'video/webm', 'video/quicktime']);
  const SAFE_AUDIO_MIMES = new Set([
    'audio/mpeg',
    'audio/ogg',
    'audio/mp4',
    'audio/wav',
    'audio/webm',
    'audio/aac',
  ]);
  const ATTACHMENT_CDN_HOSTS = new Set(['cdn.discordapp.com', 'media.discordapp.net']);

  let state = { guildId: '', enabled: false, configured: false };
  let activeGuildId = '';
  let lastPathname = '';
  let scanScheduled = false;
  let decryptedCount = 0;
  let observer = null;

  const processedMap = new WeakMap();
  const activeBlobUrls = new Set();

  function getCurrentGuildId() {
    const match = location.pathname.match(GUILD_PATH_REGEX);
    return match ? match[1] : '';
  }

  function isActiveOnCurrentPage() {
    return Boolean(
      state.enabled &&
      state.configured &&
      state.guildId &&
      activeGuildId &&
      activeGuildId === state.guildId
    );
  }

  function isLightDiscordTheme() {
    return Boolean(document.documentElement?.classList?.contains('theme-light'));
  }

  function ensureHostStylesheet() {
    if (document.getElementById(HIDDEN_STYLE_ID)) return;
    const style = document.createElement('style');
    style.id = HIDDEN_STYLE_ID;
    style.textContent = '.sb-cipher-hidden { display: none !important; }';
    (document.head || document.documentElement).appendChild(style);
  }

  function createLockSvg() {
    const svg = document.createElementNS(SVG_NS, 'svg');
    svg.setAttribute('viewBox', '0 0 24 24');
    svg.setAttribute('width', '13');
    svg.setAttribute('height', '13');
    svg.setAttribute('fill', 'none');
    svg.setAttribute('stroke', 'currentColor');
    svg.setAttribute('stroke-width', '2.2');
    svg.setAttribute('stroke-linecap', 'round');
    svg.setAttribute('stroke-linejoin', 'round');
    svg.setAttribute('aria-hidden', 'true');

    const rect = document.createElementNS(SVG_NS, 'rect');
    rect.setAttribute('x', '5');
    rect.setAttribute('y', '11');
    rect.setAttribute('width', '14');
    rect.setAttribute('height', '10');
    rect.setAttribute('rx', '2');

    const path = document.createElementNS(SVG_NS, 'path');
    path.setAttribute('d', 'M8 11V7a4 4 0 0 1 8 0v4');

    svg.appendChild(rect);
    svg.appendChild(path);
    return svg;
  }

  function createTextEl(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (typeof text === 'string') node.textContent = text;
    return node;
  }

  function formatTimestamp(ms) {
    if (!Number.isSafeInteger(ms) || ms <= 0) return '';
    try {
      return new Date(ms).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
    } catch {
      return '';
    }
  }

  function formatSize(bytes) {
    if (!Number.isFinite(bytes) || bytes <= 0) return '';
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
    return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  }

  function makeTrackedBlobUrl(bytes, mime) {
    const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    const url = URL.createObjectURL(new Blob([arr], { type: mime }));
    activeBlobUrls.add(url);
    return url;
  }

  function base64ToBytes(b64) {
    const binary = atob(b64);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i += 1) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes;
  }

  function triggerSafeDownload(bytes, filename) {
    const url = makeTrackedBlobUrl(bytes, 'application/octet-stream');
    const a = document.createElement('a');
    a.href = url;
    a.download = filename || 'attachment';
    a.style.display = 'none';
    (document.body || document.documentElement).appendChild(a);
    a.click();
    a.remove();
  }

  function isDiscordCdnSb1Url(rawUrl) {
    if (typeof rawUrl !== 'string' || !rawUrl) return false;
    try {
      const parsed = new URL(rawUrl);
      return (
        parsed.protocol === 'https:' &&
        ATTACHMENT_CDN_HOSTS.has(parsed.hostname) &&
        parsed.pathname.toLowerCase().endsWith('.sb1')
      );
    } catch {
      return false;
    }
  }

  function findMessageContainer(node) {
    if (typeof node.closest === 'function') {
      const li = node.closest('li[id^="chat-messages-"]');
      if (li) return li;
    }
    return node.parentElement?.parentElement || node.parentElement || null;
  }

  function findRawAttachmentLinks(container) {
    if (!container || typeof container.querySelectorAll !== 'function') return [];
    const links = Array.from(container.querySelectorAll('a[href]'));
    const seenUrls = new Set();
    const results = [];

    for (const link of links) {
      const href = link.getAttribute('href') || '';
      if (!isDiscordCdnSb1Url(href) || seenUrls.has(href)) continue;
      seenUrls.add(href);

      let wrapper = link;
      let cur = link;
      for (let depth = 0; depth < 6 && cur && cur.parentElement && cur.parentElement !== container; depth += 1) {
        const cls = String(cur.className || '');
        if (/attachment|mosaic|container|wrapper|embed/i.test(cls)) {
          wrapper = cur;
        }
        cur = cur.parentElement;
      }
      results.push({ url: href, wrapper });
    }
    return results;
  }

  function renderAttachmentItem(attMeta, url) {
    const wrap = createTextEl('div', 'att-item');
    const statusLine = createTextEl('div', 'att-status', `Decrypting ${attMeta.n}…`);
    wrap.appendChild(statusLine);

    if (!url) {
      statusLine.textContent = `Attachment missing on Discord: ${attMeta.n}`;
      return wrap;
    }

    browser.runtime
      .sendMessage({ type: 'decrypt-attachment', guildId: activeGuildId, url })
      .then((res) => {
        if (!wrap.isConnected) return;
        if (!res || !res.ok || (!res.b64 && !res.bytes)) {
          if (res?.error === 'missing-cdn-permission') {
            statusLine.textContent = `Click Signal Bridge icon → Grant Attachment Access to view ${attMeta.n}`;
          } else {
            statusLine.textContent = `Failed to decrypt ${attMeta.n} (${res?.error || 'unknown'})`;
          }
          return;
        }
        const bytes = typeof res.b64 === 'string'
          ? base64ToBytes(res.b64)
          : res.bytes instanceof Uint8Array
            ? res.bytes
            : new Uint8Array(res.bytes);
        const mime = String(attMeta.m || '').toLowerCase().split(';')[0].trim();

        statusLine.remove();

        if (SAFE_IMAGE_MIMES.has(mime)) {
          const img = document.createElement('img');
          img.className = 'att-img';
          img.alt = attMeta.n;
          img.src = makeTrackedBlobUrl(bytes, mime);
          wrap.appendChild(img);
        } else if (SAFE_VIDEO_MIMES.has(mime)) {
          const video = document.createElement('video');
          video.className = 'att-video';
          video.controls = true;
          video.playsInline = true;
          video.src = makeTrackedBlobUrl(bytes, mime);
          wrap.appendChild(video);
        } else if (SAFE_AUDIO_MIMES.has(mime)) {
          const audio = document.createElement('audio');
          audio.className = 'att-audio';
          audio.controls = true;
          audio.src = makeTrackedBlobUrl(bytes, mime);
          wrap.appendChild(audio);
        }

        const metaRow = createTextEl('div', 'att-meta');
        metaRow.appendChild(createTextEl('span', 'att-name', attMeta.n));
        const sizeLabel = formatSize(bytes.length || attMeta.z);
        if (sizeLabel) {
          metaRow.appendChild(createTextEl('span', 'att-size', sizeLabel));
        }
        const dlBtn = createTextEl('button', 'att-dl', 'Download');
        dlBtn.type = 'button';
        dlBtn.addEventListener('click', () => triggerSafeDownload(bytes, attMeta.n));
        metaRow.appendChild(dlBtn);
        wrap.appendChild(metaRow);
      })
      .catch(() => {
        if (wrap.isConnected) {
          statusLine.textContent = `Failed to decrypt ${attMeta.n}`;
        }
      });

    return wrap;
  }

  // Builds a closed Shadow DOM card strictly via DOM nodes + textContent (zero HTML sinks).
  function buildDecryptedCardHost(payloads, rawAttachments, onToggleCipher) {
    const host = document.createElement('div');
    host.setAttribute('data-sb-card', '1');
    const shadow = host.attachShadow({ mode: 'closed' });

    const light = isLightDiscordTheme();
    const style = document.createElement('style');
    style.textContent = [
      ':host {',
      '  display: block;',
      '  margin: 4px 0;',
      '  font-family: var(--font-primary, "gg sans", system-ui, -apple-system, sans-serif);',
      `  --sb-fg: var(--text-normal, ${light ? '#1e1f22' : '#f2f3f5'});`,
      `  --sb-header: var(--header-primary, ${light ? '#060607' : '#ffffff'});`,
      `  --sb-muted: var(--text-muted, ${light ? '#4e5058' : '#b5bac1'});`,
      `  --sb-bg: ${light ? 'rgba(58, 118, 240, 0.08)' : 'rgba(58, 118, 240, 0.14)'};`,
      `  --sb-bg-d2s: ${light ? 'rgba(46, 204, 113, 0.09)' : 'rgba(46, 204, 113, 0.14)'};`,
      `  --sb-badge-bg: ${light ? 'rgba(0, 0, 0, 0.08)' : 'rgba(255, 255, 255, 0.12)'};`,
      '}',
      '.card { box-sizing: border-box; width: fit-content; min-width: 220px; max-width: min(640px, 100%); border-left: 3px solid #3a76f0; background: var(--sb-bg); border-radius: 0 8px 8px 0; padding: 7px 11px; color: var(--sb-fg); }',
      '.card.d2s { border-left-color: #2ecc71; background: var(--sb-bg-d2s); }',
      '.header { display: flex; align-items: center; gap: 6px; font-size: 12px; margin-bottom: 4px; flex-wrap: wrap; color: var(--sb-muted); }',
      '.lock { display: inline-flex; color: #5b92ff; }',
      '.card.d2s .lock { color: #3dd68c; }',
      '.sender { font-weight: 700; color: var(--sb-header); }',
      '.badge { font-size: 10px; font-weight: 600; padding: 1px 6px; border-radius: 999px; background: var(--sb-badge-bg); color: var(--sb-fg); }',
      '.time { color: var(--sb-muted); font-variant-numeric: tabular-nums; }',
      '.toggle { margin-left: auto; background: none; border: none; color: var(--sb-muted); font: inherit; font-size: 11px; cursor: pointer; padding: 0 2px 0 8px; }',
      '.toggle:hover { color: var(--sb-header); text-decoration: underline; }',
      '.quote { border-left: 2px solid var(--sb-muted); padding: 2px 8px; margin: 4px 0 6px; font-size: 12px; color: var(--sb-muted); white-space: pre-wrap; overflow-wrap: anywhere; }',
      '.quote-author { font-weight: 600; margin-right: 4px; color: var(--sb-fg); }',
      '.body { font-size: 15px; line-height: 1.375; color: var(--sb-fg); white-space: pre-wrap; overflow-wrap: anywhere; user-select: text; }',
      '.atts { display: flex; flex-direction: column; gap: 8px; margin-top: 6px; }',
      '.att-item { display: flex; flex-direction: column; gap: 4px; }',
      '.att-status { font-size: 12px; color: var(--sb-muted); }',
      '.att-img, .att-video { max-width: min(460px, 100%); max-height: 360px; border-radius: 6px; display: block; background: rgba(0,0,0,0.18); }',
      '.att-audio { width: min(340px, 100%); }',
      '.att-meta { display: flex; align-items: center; gap: 8px; font-size: 12px; color: var(--sb-muted); flex-wrap: wrap; }',
      '.att-name { color: var(--sb-fg); font-weight: 600; overflow-wrap: anywhere; }',
      '.att-dl { border: 1px solid var(--sb-badge-bg); border-radius: 5px; background: var(--sb-badge-bg); color: var(--sb-fg); padding: 2px 8px; font: inherit; font-size: 11px; cursor: pointer; }',
      '.att-dl:hover { border-color: #5b92ff; }',
      '.sep { height: 6px; }',
    ].join('\n');
    shadow.appendChild(style);

    payloads.forEach((payload, index) => {
      if (index > 0) {
        shadow.appendChild(createTextEl('div', 'sep'));
      }
      const card = createTextEl('div', payload.d === 'd2s' ? 'card d2s' : 'card');
      const header = createTextEl('div', 'header');

      const lockWrap = createTextEl('span', 'lock');
      lockWrap.appendChild(createLockSvg());
      header.appendChild(lockWrap);

      const senderLabel = payload.s || (payload.d === 'd2s' ? 'Discord' : 'Signal');
      header.appendChild(createTextEl('span', 'sender', senderLabel));
      header.appendChild(
        createTextEl('span', 'badge', payload.d === 'd2s' ? 'Discord → Signal' : 'Signal')
      );

      if (payload.p) {
        header.appendChild(createTextEl('span', 'badge', `Part ${payload.p[0]}/${payload.p[1]}`));
      }

      const timeStr = formatTimestamp(payload.t);
      if (timeStr) {
        header.appendChild(createTextEl('span', 'time', timeStr));
      }

      if (index === 0 && typeof onToggleCipher === 'function') {
        let showingCipher = false;
        const toggleBtn = createTextEl('button', 'toggle', 'Raw');
        toggleBtn.type = 'button';
        toggleBtn.addEventListener('click', () => {
          showingCipher = !showingCipher;
          toggleBtn.textContent = showingCipher ? 'Hide raw' : 'Raw';
          onToggleCipher(showingCipher);
        });
        header.appendChild(toggleBtn);
      }

      card.appendChild(header);

      if (payload.q && payload.q.b) {
        const quote = createTextEl('div', 'quote');
        if (payload.q.s) {
          quote.appendChild(createTextEl('span', 'quote-author', `${payload.q.s}:`));
        }
        quote.appendChild(createTextEl('span', '', payload.q.b));
        card.appendChild(quote);
      }

      if (payload.b) {
        card.appendChild(createTextEl('div', 'body', payload.b));
      }

      if (Array.isArray(payload.a) && payload.a.length > 0) {
        const attsBox = createTextEl('div', 'atts');
        payload.a.forEach((attMeta, attIdx) => {
          const matched =
            rawAttachments.find((raw) => {
              try {
                return new URL(raw.url).pathname.endsWith(`/${attMeta.f}`);
              } catch {
                return false;
              }
            }) || rawAttachments[attIdx];
          attsBox.appendChild(renderAttachmentItem(attMeta, matched ? matched.url : ''));
        });
        card.appendChild(attsBox);
      }

      shadow.appendChild(card);
    });

    return host;
  }

  function extractRawMessageText(node) {
    if (!node) return '';
    if (node.nodeType === 3) {
      return node.nodeValue || '';
    }
    const list = node.childNodes && node.childNodes.length > 0 ? node.childNodes : node.children;
    if (!list || list.length === 0) {
      return node.textContent || '';
    }
    let out = '';
    for (const child of list) {
      out += extractRawMessageText(child);
    }
    const tag = String(node.tagName || '').toUpperCase();
    if (tag === 'EM') return `_${out}_`;
    if (tag === 'U') return `__${out}__`;
    if (tag === 'STRONG') return `**${out}**`;
    return out;
  }

  function extractTokensFromText(text) {
    if (typeof text !== 'string' || !text.includes('[SB1:')) return [];
    const tokens = [];
    ENVELOPE_REGEX.lastIndex = 0;
    let match;
    while ((match = ENVELOPE_REGEX.exec(text)) !== null) {
      tokens.push(match[1]);
    }
    return tokens;
  }

  function cleanupOrphanedCards() {
    const cards = document.querySelectorAll('div[data-sb-card="1"]');
    for (const card of cards) {
      const prev = card.previousElementSibling;
      if (!prev || !prev.classList.contains('sb-cipher-target')) {
        card.remove();
      }
    }
  }

  function clearAllRenderedUi() {
    decryptedCount = 0;
    for (const url of activeBlobUrls) {
      try {
        URL.revokeObjectURL(url);
      } catch {}
    }
    activeBlobUrls.clear();

    const cards = document.querySelectorAll('div[data-sb-card="1"]');
    for (const card of cards) {
      card.remove();
    }
    const hiddenNodes = document.querySelectorAll('.sb-cipher-target');
    for (const node of hiddenNodes) {
      node.classList.remove('sb-cipher-target', 'sb-cipher-hidden');
      processedMap.delete(node);
    }
  }

  async function processMessageNode(node) {
    if (!isActiveOnCurrentPage() || !node.isConnected) return;

    const rawText = extractRawMessageText(node);
    const tokens = extractTokensFromText(rawText);
    if (tokens.length === 0) return;

    const container = findMessageContainer(node);
    const rawAttachments = findRawAttachmentLinks(container);
    const signature = `${activeGuildId}:${tokens.join(',')}:${rawAttachments.map((a) => a.url).join('|')}`;
    if (processedMap.get(node) === signature) return;
    processedMap.set(node, signature);

    const payloads = [];
    for (const token of tokens) {
      const res = await browser.runtime
        .sendMessage({ type: 'decrypt', guildId: activeGuildId, token })
        .catch(() => null);
      if (res && res.ok && res.payload) {
        payloads.push(res.payload);
      }
    }

    if (payloads.length === 0 || !node.isConnected || !isActiveOnCurrentPage()) {
      return;
    }

    // Remove any previous card for this node.
    if (node.nextElementSibling && node.nextElementSibling.getAttribute('data-sb-card') === '1') {
      node.nextElementSibling.remove();
    }

    ensureHostStylesheet();
    node.classList.add('sb-cipher-target', 'sb-cipher-hidden');
    for (const rawAtt of rawAttachments) {
      if (rawAtt.wrapper && rawAtt.wrapper !== node) {
        rawAtt.wrapper.classList.add('sb-cipher-target', 'sb-cipher-hidden');
      }
    }

    const cardHost = buildDecryptedCardHost(payloads, rawAttachments, (showRaw) => {
      node.classList.toggle('sb-cipher-hidden', !showRaw);
      for (const rawAtt of rawAttachments) {
        if (rawAtt.wrapper && rawAtt.wrapper !== node) {
          rawAtt.wrapper.classList.toggle('sb-cipher-hidden', !showRaw);
        }
      }
    });
    node.insertAdjacentElement('afterend', cardHost);
    decryptedCount += 1;
  }

  function scanMessages() {
    scanScheduled = false;
    const currentGuild = getCurrentGuildId();
    if (location.pathname !== lastPathname) {
      lastPathname = location.pathname;
      if (currentGuild !== activeGuildId) {
        activeGuildId = currentGuild;
        clearAllRenderedUi();
      }
    }

    if (!isActiveOnCurrentPage()) {
      clearAllRenderedUi();
      return;
    }

    cleanupOrphanedCards();

    const nodes = document.querySelectorAll('[id^="message-content-"]');
    for (const node of nodes) {
      if (node.textContent && node.textContent.includes('[SB1:')) {
        processMessageNode(node);
      }
    }
  }

  function scheduleScan() {
    if (scanScheduled) return;
    scanScheduled = true;
    requestAnimationFrame(scanMessages);
  }

  function syncPageEncryptState() {
    if (typeof window.postMessage !== 'function') return;
    window.postMessage(
      {
        __sbConfig: true,
        enabled: Boolean(state.enabled && state.configured),
        guildId: state.guildId || '',
      },
      location.origin || '*'
    );
  }

  async function refreshConfig() {
    const next = await browser.runtime.sendMessage({ type: 'get-public-state' }).catch(() => null);
    if (next && typeof next === 'object') {
      state = next;
    }
    activeGuildId = getCurrentGuildId();
    lastPathname = location.pathname;
    syncPageEncryptState();
    if (!isActiveOnCurrentPage()) {
      clearAllRenderedUi();
    } else {
      scheduleScan();
    }
  }

  browser.runtime.onMessage.addListener((message) => {
    if (!message || typeof message !== 'object') return undefined;
    if (message.type === 'config-changed' && message.state) {
      state = message.state;
      syncPageEncryptState();
      clearAllRenderedUi();
      scheduleScan();
      return undefined;
    }
    if (message.type === 'query-tab-status') {
      return Promise.resolve({
        currentGuildId: getCurrentGuildId(),
        active: isActiveOnCurrentPage(),
        decryptedCount,
      });
    }
    return undefined;
  });

  window.addEventListener('message', (event) => {
    if (
      event.source === window &&
      event.origin === (location.origin || event.origin) &&
      event.data?.__sbReady === true
    ) {
      syncPageEncryptState();
    }
  });
  window.addEventListener('popstate', scheduleScan);

  observer = new MutationObserver(() => {
    scheduleScan();
  });
  observer.observe(document.documentElement, {
    childList: true,
    subtree: true,
    characterData: true,
  });

  refreshConfig();
})();
