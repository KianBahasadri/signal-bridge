'use strict';

(() => {
  const ENVELOPE_REGEX = /\[SB1:([A-Za-z0-9_-]{40,2600})\]/g;
  const GUILD_PATH_REGEX = /^\/channels\/(\d{17,22})(?:\/|$)/;
  const SVG_NS = 'http://www.w3.org/2000/svg';
  const HIDDEN_STYLE_ID = 'signal-bridge-host-style';

  let state = { guildId: '', enabled: false, configured: false };
  let activeGuildId = '';
  let lastPathname = '';
  let scanScheduled = false;
  let decryptedCount = 0;
  let composerHost = null;
  let observer = null;

  const processedMap = new WeakMap();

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

  // Builds a closed Shadow DOM card strictly via DOM nodes + textContent (zero HTML sinks).
  function buildDecryptedCardHost(payloads, onToggleCipher) {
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

      card.appendChild(createTextEl('div', 'body', payload.b));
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

    const signature = `${activeGuildId}:${tokens.join(',')}`;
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

    const cardHost = buildDecryptedCardHost(payloads, (showRaw) => {
      node.classList.toggle('sb-cipher-hidden', !showRaw);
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

  function insertIntoDiscordComposer(text) {
    const textbox =
      document.querySelector('div[role="textbox"][data-slate-editor="true"]') ||
      document.querySelector('div[role="textbox"][contenteditable="true"]');
    if (!textbox) return false;

    textbox.focus();
    try {
      const dt = new DataTransfer();
      dt.setData('text/plain', text);
      const pasteEvent = new ClipboardEvent('paste', {
        clipboardData: dt,
        bubbles: true,
        cancelable: true,
      });
      textbox.dispatchEvent(pasteEvent);
    } catch {
      // Fallback below.
    }

    if ((textbox.textContent || '').includes('[SB1:')) {
      return true;
    }
    return false;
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

    const style = document.createElement('style');
    style.textContent = [
      ':host { position: fixed; right: 18px; bottom: 72px; z-index: 999999; font-family: system-ui, -apple-system, sans-serif; }',
      `.pill { display: inline-flex; align-items: center; gap: 6px; border: 1px solid rgba(91, 146, 255, 0.55); border-radius: 999px; background: ${surfaceBg}; color: ${surfaceFg}; padding: 7px 12px; font-size: 12px; font-weight: 600; cursor: pointer; box-shadow: 0 4px 16px rgba(0, 0, 0, 0.28); }`,
      '.pill:hover { border-color: #5b92ff; }',
      `.panel { width: 340px; border: 1px solid rgba(91, 146, 255, 0.55); border-radius: 10px; background: ${surfaceBg}; color: ${surfaceFg}; padding: 10px; box-shadow: 0 8px 28px rgba(0, 0, 0, 0.36); }`,
      '.panel[hidden], .pill[hidden] { display: none; }',
      '.top { display: flex; align-items: center; gap: 6px; margin-bottom: 8px; font-size: 12px; font-weight: 700; }',
      '.close { margin-left: auto; background: none; border: none; color: inherit; opacity: 0.7; cursor: pointer; font-size: 14px; line-height: 1; padding: 2px 6px; }',
      '.close:hover { opacity: 1; }',
      `textarea { width: 100%; box-sizing: border-box; min-height: 64px; max-height: 180px; resize: vertical; border: 1px solid rgba(128, 128, 128, 0.4); border-radius: 6px; padding: 7px 8px; background: ${inputBg}; color: ${surfaceFg}; font: 13px/1.4 system-ui, sans-serif; }`,
      '.actions { display: flex; align-items: center; gap: 8px; margin-top: 8px; }',
      '.send { border: 1px solid #3a76f0; border-radius: 6px; background: #3a76f0; color: #ffffff; padding: 5px 10px; font: 12px/1.2 system-ui, sans-serif; font-weight: 600; cursor: pointer; }',
      '.send:disabled { opacity: 0.55; cursor: default; }',
      '.status { flex: 1; font-size: 11px; opacity: 0.85; overflow-wrap: anywhere; }',
    ].join('\n');
    shadow.appendChild(style);

    const pill = createTextEl('button', 'pill');
    pill.type = 'button';
    pill.appendChild(createLockSvg());
    pill.appendChild(createTextEl('span', '', 'Encrypted Signal Reply'));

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

    const actions = createTextEl('div', 'actions');
    const sendBtn = createTextEl('button', 'send', 'Encrypt & Insert');
    sendBtn.type = 'button';
    const status = createTextEl('div', 'status', '');
    actions.appendChild(sendBtn);
    actions.appendChild(status);
    panel.appendChild(actions);

    async function handleEncrypt() {
      const body = input.value.trim();
      if (!body) return;
      sendBtn.disabled = true;
      status.textContent = 'Encrypting…';
      try {
        const res = await browser.runtime.sendMessage({
          type: 'encrypt',
          guildId: activeGuildId,
          body,
        });
        if (!res || !res.ok || !Array.isArray(res.envelopes) || res.envelopes.length === 0) {
          status.textContent = `Error: ${res?.error || 'encryption failed'}`;
          return;
        }
        const combined = res.envelopes.join('\n');
        const inserted = res.envelopes.length === 1 && insertIntoDiscordComposer(combined);
        if (inserted) {
          input.value = '';
          status.textContent = 'Encrypted ciphertext inserted into Discord — press Enter to send.';
        } else {
          await navigator.clipboard.writeText(combined).catch(() => {});
          input.value = '';
          status.textContent =
            res.envelopes.length > 1
              ? `Copied ${res.envelopes.length} encrypted parts — paste & send in Discord.`
              : 'Copied ciphertext — paste (Ctrl+V) & send in Discord.';
        }
      } catch {
        status.textContent = 'Encryption failed.';
      } finally {
        sendBtn.disabled = false;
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
