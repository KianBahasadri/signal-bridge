'use strict';

(() => {
  const ENVELOPE_REGEX = /\[SB1:([A-Za-z0-9_-]{40,2600})\]/g;
  const GUILD_PATH_REGEX = /^\/channels\/(\d{17,22})(?:\/|$)/;
  const SVG_NS = 'http://www.w3.org/2000/svg';
  const HIDDEN_STYLE_ID = 'signal-bridge-host-style';
  const MAX_ATTACHMENT_BYTES = 8 * 1024 * 1024;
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
  let composerHost = null;
  let observer = null;
  let bypassNextEnter = false;
  let encryptingComposer = false;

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
        if (!res || !res.ok || !res.bytes) {
          statusLine.textContent = `Failed to decrypt ${attMeta.n}`;
          return;
        }
        const bytes = res.bytes instanceof Uint8Array ? res.bytes : new Uint8Array(res.bytes);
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
    if (composerHost) {
      composerHost.remove();
      composerHost = null;
    }
  }

  async function processMessageNode(node) {
    if (!isActiveOnCurrentPage() || !node.isConnected) return;

    const rawText = node.textContent || '';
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

    ensureComposerBar();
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

  function insertIntoDiscordComposer(text, file = null) {
    const textbox =
      document.querySelector('div[role="textbox"][data-slate-editor="true"]') ||
      document.querySelector('div[role="textbox"][contenteditable="true"]');
    if (!textbox) return { textInserted: false, fileInserted: false };

    textbox.focus();
    let fileInserted = false;
    try {
      const dt = new DataTransfer();
      if (text) dt.setData('text/plain', text);
      if (file) dt.items.add(file);
      const pasteEvent = new ClipboardEvent('paste', {
        clipboardData: dt,
        bubbles: true,
        cancelable: true,
      });
      textbox.dispatchEvent(pasteEvent);
      fileInserted = Boolean(file);
    } catch {
      // Fallback below.
    }

    let textInserted = text ? (textbox.textContent || '').includes('[SB1:') : true;
    if (!textInserted && text) {
      try {
        const dtText = new DataTransfer();
        dtText.setData('text/plain', text);
        textbox.dispatchEvent(
          new ClipboardEvent('paste', { clipboardData: dtText, bubbles: true, cancelable: true })
        );
        textInserted = (textbox.textContent || '').includes('[SB1:');
      } catch {}
    }

    if (file && !fileInserted) {
      try {
        const dtFile = new DataTransfer();
        dtFile.items.add(file);
        textbox.dispatchEvent(new DragEvent('drop', { dataTransfer: dtFile, bubbles: true, cancelable: true }));
        fileInserted = true;
      } catch {}
    }

    return { textInserted, fileInserted };
  }

  function ensureComposerBar() {
    if (composerHost && composerHost.isConnected) return;

    const host = document.createElement('div');
    host.setAttribute('data-sb-composer', '1');
    const shadow = host.attachShadow({ mode: 'closed' });

    const light = isLightDiscordTheme();
    const surfaceBg = light ? '#ffffff' : '#1e1f22';
    const surfaceFg = light ? '#1e1f22' : '#f2f3f5';
    const inputBg = light ? '#f2f3f5' : '#2b2d31';
    const borderCol = light ? 'rgba(0,0,0,0.18)' : 'rgba(255,255,255,0.18)';

    const style = document.createElement('style');
    style.textContent = [
      ':host { position: fixed; right: 18px; bottom: 72px; z-index: 999999; font-family: system-ui, -apple-system, sans-serif; }',
      `.pill { display: inline-flex; align-items: center; gap: 6px; border: 1px solid rgba(91, 146, 255, 0.55); border-radius: 999px; background: ${surfaceBg}; color: ${surfaceFg}; padding: 7px 12px; font-size: 12px; font-weight: 600; cursor: pointer; box-shadow: 0 4px 16px rgba(0, 0, 0, 0.28); }`,
      '.pill:hover { border-color: #5b92ff; }',
      `.panel { width: 350px; border: 1px solid rgba(91, 146, 255, 0.55); border-radius: 10px; background: ${surfaceBg}; color: ${surfaceFg}; padding: 10px; box-shadow: 0 8px 28px rgba(0, 0, 0, 0.36); }`,
      '.panel[hidden], .pill[hidden], [hidden] { display: none; }',
      '.top { display: flex; align-items: center; gap: 6px; margin-bottom: 8px; font-size: 12px; font-weight: 700; }',
      '.close { margin-left: auto; background: none; border: none; color: inherit; opacity: 0.7; cursor: pointer; font-size: 14px; line-height: 1; padding: 2px 6px; }',
      '.close:hover { opacity: 1; }',
      `textarea { width: 100%; box-sizing: border-box; min-height: 64px; max-height: 180px; resize: vertical; border: 1px solid ${borderCol}; border-radius: 6px; padding: 7px 8px; background: ${inputBg}; color: ${surfaceFg}; font: 13px/1.4 system-ui, sans-serif; }`,
      `.file-chip { display: flex; align-items: center; gap: 6px; margin-top: 6px; padding: 4px 8px; border-radius: 6px; background: ${inputBg}; font-size: 11px; }`,
      '.file-name { flex: 1; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }',
      '.file-clear { background: none; border: none; color: inherit; cursor: pointer; font-size: 13px; padding: 0 4px; opacity: 0.75; }',
      '.actions { display: flex; align-items: center; gap: 6px; margin-top: 8px; flex-wrap: wrap; }',
      '.send { border: 1px solid #3a76f0; border-radius: 6px; background: #3a76f0; color: #ffffff; padding: 5px 10px; font: 12px/1.2 system-ui, sans-serif; font-weight: 600; cursor: pointer; }',
      `.attach { border: 1px solid ${borderCol}; border-radius: 6px; background: ${inputBg}; color: ${surfaceFg}; padding: 5px 9px; font: 12px/1.2 system-ui, sans-serif; cursor: pointer; }`,
      '.send:disabled, .attach:disabled { opacity: 0.55; cursor: default; }',
      '.fallback-dl { border: 1px solid #5b92ff; border-radius: 5px; background: none; color: #5b92ff; padding: 3px 8px; font: 11px/1.2 system-ui, sans-serif; cursor: pointer; }',
      '.status { flex: 1 1 100%; font-size: 11px; opacity: 0.85; overflow-wrap: anywhere; }',
    ].join('\n');
    shadow.appendChild(style);

    const pill = createTextEl('button', 'pill');
    pill.type = 'button';
    pill.appendChild(createLockSvg());
    pill.appendChild(createTextEl('span', '', 'Attach Encrypted File'));

    const panel = createTextEl('div', 'panel');
    panel.hidden = true;

    const top = createTextEl('div', 'top');
    top.appendChild(createLockSvg());
    top.appendChild(createTextEl('span', '', 'Encrypted Reply → Signal'));
    const closeBtn = createTextEl('button', 'close', '×');
    closeBtn.type = 'button';
    closeBtn.setAttribute('aria-label', 'Minimize encrypted reply');
    top.appendChild(closeBtn);
    panel.appendChild(top);

    const input = document.createElement('textarea');
    input.placeholder = 'Type message to encrypt (Enter to encrypt & insert)…';
    input.maxLength = 4000;
    panel.appendChild(input);

    const fileInput = document.createElement('input');
    fileInput.type = 'file';
    fileInput.hidden = true;
    panel.appendChild(fileInput);

    const fileChip = createTextEl('div', 'file-chip');
    fileChip.hidden = true;
    const fileNameEl = createTextEl('span', 'file-name', '');
    const fileClearBtn = createTextEl('button', 'file-clear', '×');
    fileClearBtn.type = 'button';
    fileClearBtn.setAttribute('aria-label', 'Remove attachment');
    fileChip.appendChild(fileNameEl);
    fileChip.appendChild(fileClearBtn);
    panel.appendChild(fileChip);

    const actions = createTextEl('div', 'actions');
    const attachBtn = createTextEl('button', 'attach', 'Attach');
    attachBtn.type = 'button';
    const sendBtn = createTextEl('button', 'send', 'Encrypt & Insert');
    sendBtn.type = 'button';
    const fallbackDlBtn = createTextEl('button', 'fallback-dl', 'Save att-0.sb1');
    fallbackDlBtn.type = 'button';
    fallbackDlBtn.hidden = true;
    const status = createTextEl('div', 'status', '');
    actions.appendChild(attachBtn);
    actions.appendChild(sendBtn);
    actions.appendChild(fallbackDlBtn);
    actions.appendChild(status);
    panel.appendChild(actions);

    let selectedFile = null;
    let lastEncryptedRaw = null;
    let lastEncryptedName = 'att-0.sb1';

    fallbackDlBtn.addEventListener('click', () => {
      if (lastEncryptedRaw) {
        triggerSafeDownload(lastEncryptedRaw, lastEncryptedName);
      }
    });

    function clearSelectedFile() {
      selectedFile = null;
      fileInput.value = '';
      fileChip.hidden = true;
      fileNameEl.textContent = '';
    }

    attachBtn.addEventListener('click', () => fileInput.click());
    fileClearBtn.addEventListener('click', clearSelectedFile);
    fileInput.addEventListener('change', () => {
      const f = fileInput.files && fileInput.files[0];
      if (!f) {
        clearSelectedFile();
        return;
      }
      if (f.size <= 0 || f.size > MAX_ATTACHMENT_BYTES) {
        clearSelectedFile();
        status.textContent = 'File must be between 1 byte and 8 MiB.';
        return;
      }
      selectedFile = f;
      fileNameEl.textContent = `${f.name} (${formatSize(f.size)})`;
      fileChip.hidden = false;
      status.textContent = '';
    });

    async function handleEncrypt() {
      const body = input.value.trim();
      if (!body && !selectedFile) return;

      sendBtn.disabled = true;
      attachBtn.disabled = true;
      fallbackDlBtn.hidden = true;
      lastEncryptedRaw = null;
      status.textContent = selectedFile ? 'Encrypting file & message…' : 'Encrypting…';

      try {
        let encryptedFile = null;
        const attachmentsMeta = [];
        if (selectedFile) {
          const buf = new Uint8Array(await selectedFile.arrayBuffer());
          const encAtt = await browser.runtime.sendMessage({
            type: 'encrypt-attachment',
            guildId: activeGuildId,
            name: selectedFile.name,
            mime: selectedFile.type || 'application/octet-stream',
            bytes: buf,
          });
          if (!encAtt || !encAtt.ok || !encAtt.encryptedBytes || !encAtt.meta) {
            status.textContent = `Error: ${encAtt?.error || 'file encryption failed'}`;
            return;
          }
          const encArr = encAtt.encryptedBytes instanceof Uint8Array
            ? encAtt.encryptedBytes
            : new Uint8Array(encAtt.encryptedBytes);
          lastEncryptedRaw = encArr;
          lastEncryptedName = encAtt.meta.f;
          encryptedFile = new File([encArr], encAtt.meta.f, { type: 'application/octet-stream' });
          attachmentsMeta.push(encAtt.meta);
        }

        const res = await browser.runtime.sendMessage({
          type: 'encrypt',
          guildId: activeGuildId,
          body,
          attachments: attachmentsMeta,
        });
        if (!res || !res.ok || !Array.isArray(res.envelopes) || res.envelopes.length === 0) {
          status.textContent = `Error: ${res?.error || 'encryption failed'}`;
          return;
        }
        const combined = res.envelopes.join('\n');
        const { textInserted } = insertIntoDiscordComposer(
          res.envelopes.length === 1 ? combined : '',
          encryptedFile
        );
        input.value = '';
        clearSelectedFile();

        if (encryptedFile) {
          fallbackDlBtn.hidden = false;
        }
        if (textInserted && res.envelopes.length === 1) {
          status.textContent = encryptedFile
            ? 'Inserted encrypted message + att-0.sb1 (or click Save att-0.sb1 if Discord ignored the file).'
            : 'Encrypted ciphertext inserted into Discord — press Enter to send.';
        } else {
          await navigator.clipboard.writeText(combined).catch(() => {});
          status.textContent = encryptedFile
            ? 'Copied text & attempted file paste — upload att-0.sb1 if missing.'
            : res.envelopes.length > 1
              ? `Copied ${res.envelopes.length} encrypted parts — paste & send in Discord.`
              : 'Copied ciphertext — paste (Ctrl+V) & send in Discord.';
        }
      } catch {
        status.textContent = 'Encryption failed.';
      } finally {
        sendBtn.disabled = false;
        attachBtn.disabled = false;
      }
    }

    pill.addEventListener('click', () => {
      pill.hidden = true;
      panel.hidden = false;
      input.focus();
    });

    closeBtn.addEventListener('click', () => {
      panel.hidden = true;
      pill.hidden = false;
    });

    sendBtn.addEventListener('click', handleEncrypt);
    input.addEventListener('keydown', (e) => {
      if (e.key === 'Enter' && !e.shiftKey) {
        e.preventDefault();
        handleEncrypt();
      }
    });

    shadow.appendChild(pill);
    shadow.appendChild(panel);
    document.body.appendChild(host);
    composerHost = host;
  }

  async function refreshConfig() {
    const next = await browser.runtime.sendMessage({ type: 'get-public-state' }).catch(() => null);
    if (next && typeof next === 'object') {
      state = next;
    }
    activeGuildId = getCurrentGuildId();
    lastPathname = location.pathname;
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

  function readSlateTextboxText(textbox) {
    const raw = typeof textbox.innerText === 'string' ? textbox.innerText : (textbox.textContent || '');
    return raw.replace(/\uFEFF/g, '').trim();
  }

  function replaceSlateTextboxText(textbox, text) {
    textbox.focus();
    try {
      const sel = window.getSelection?.();
      if (sel && typeof document.createRange === 'function') {
        const range = document.createRange();
        range.selectNodeContents(textbox);
        sel.removeAllRanges();
        sel.addRange(range);
      }
      const dt = new DataTransfer();
      dt.setData('text/plain', text);
      textbox.dispatchEvent(
        new ClipboardEvent('paste', {
          clipboardData: dt,
          bubbles: true,
          cancelable: true,
        })
      );
    } catch {
      return false;
    }
    return Boolean((textbox.textContent || '').includes('[SB1:'));
  }

  async function handleChatBarKeyDown(e) {
    if (!isActiveOnCurrentPage()) return;
    if (bypassNextEnter) {
      bypassNextEnter = false;
      return;
    }
    if (e.key !== 'Enter' || e.shiftKey || e.ctrlKey || e.altKey || e.metaKey || e.isComposing) {
      return;
    }
    const target = e.target;
    const textbox = target && typeof target.closest === 'function'
      ? target.closest('div[role="textbox"][data-slate-editor="true"]')
      : null;
    if (!textbox) return;
    if (typeof textbox.closest === 'function' && textbox.closest('li[id^="chat-messages-"]')) {
      return;
    }
    if (typeof textbox.getAttribute === 'function' && textbox.getAttribute('aria-activedescendant')) {
      return;
    }
    const text = readSlateTextboxText(textbox);
    if (!text || text.startsWith('[SB1:') || text.startsWith('/')) {
      return;
    }

    e.preventDefault();
    if (typeof e.stopImmediatePropagation === 'function') {
      e.stopImmediatePropagation();
    }

    if (encryptingComposer) return;
    encryptingComposer = true;
    try {
      const res = await browser.runtime.sendMessage({
        type: 'encrypt',
        guildId: activeGuildId,
        body: text,
      });
      if (!res || !res.ok || !Array.isArray(res.envelopes) || res.envelopes.length === 0) {
        return;
      }
      for (let i = 0; i < res.envelopes.length; i += 1) {
        const ok = replaceSlateTextboxText(textbox, res.envelopes[i]);
        await new Promise((resolve) => requestAnimationFrame(resolve));
        if (ok && (textbox.textContent || '').includes('[SB1:')) {
          bypassNextEnter = true;
          try {
            textbox.dispatchEvent(
              new KeyboardEvent('keydown', {
                key: 'Enter',
                code: 'Enter',
                keyCode: 13,
                which: 13,
                bubbles: true,
                cancelable: true,
                composed: true,
              })
            );
          } finally {
            bypassNextEnter = false;
          }
        }
        if (i < res.envelopes.length - 1) {
          await new Promise((resolve) => setTimeout(resolve, 80));
        }
      }
    } catch {
      // Leave original message intact in Discord composer on error.
    } finally {
      encryptingComposer = false;
    }
  }

  window.addEventListener('popstate', scheduleScan);
  window.addEventListener('keydown', handleChatBarKeyDown, true);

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
