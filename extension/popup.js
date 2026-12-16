'use strict';

const inSidebar = browser.extension?.getViews?.({ type: 'sidebar' })?.includes(window) === true;

const form = document.getElementById('configForm');
const guildInput = document.getElementById('guildId');
const enabledBtn = document.getElementById('enabled');
const grantCdnBtn = document.getElementById('grantCdn');
const pinBtn = document.getElementById('pin');
const statusEl = document.getElementById('status');
const tabStatusEl = document.getElementById('tabStatus');
const versionStatus = document.getElementById('versionStatus');
const versionLabel = document.getElementById('versionLabel');
const repoLink = document.getElementById('repoLink');
const statusIconOk = document.getElementById('statusIconOk');
const statusIconUpdate = document.getElementById('statusIconUpdate');
const statusIconUnknown = document.getElementById('statusIconUnknown');

const manifest = browser.runtime.getManifest();
const homepageUrl = typeof manifest.homepage_url === 'string' ? manifest.homepage_url : '';

let isEnabled = true;

if (inSidebar) document.body.classList.add('sidebar');
pinBtn.textContent = inSidebar ? 'Unpin' : 'Pin';
pinBtn.title = inSidebar ? 'Close the sidebar' : 'Open in the sidebar';
versionLabel.textContent = `v${manifest.version}`;
if (homepageUrl) repoLink.setAttribute('href', homepageUrl);

function setStatus(text, kind = '') {
  statusEl.textContent = text;
  statusEl.className = kind;
}

function renderEnabledButton() {
  enabledBtn.setAttribute('aria-pressed', String(isEnabled));
  enabledBtn.textContent = isEnabled ? 'Enabled' : 'Paused';
}

function renderUpdateStatus(status, latestVersion) {
  const latest = typeof latestVersion === 'string' ? latestVersion : '';
  let message = 'Could not check for updates';
  let activeIcon = statusIconUnknown;
  let href = '';

  if (status === 'checking') {
    message = 'Checking for updates…';
  } else if (status === 'up-to-date') {
    message = latest ? `Up to date (v${latest})` : 'Up to date';
    activeIcon = statusIconOk;
  } else if (status === 'update-available') {
    message = latest ? `Update available: v${latest}` : 'Update available';
    activeIcon = statusIconUpdate;
    if (homepageUrl) href = `${homepageUrl}/releases/latest`;
  }

  for (const icon of [statusIconOk, statusIconUpdate, statusIconUnknown]) {
    icon.hidden = icon !== activeIcon;
    icon.title = icon === activeIcon ? message : '';
  }
  versionStatus.title = message;
  if (href) versionStatus.setAttribute('href', href);
  else versionStatus.removeAttribute('href');
}

async function refreshTabStatus() {
  try {
    const [tab] = await browser.tabs.query({ active: true, currentWindow: true });
    if (!tab || typeof tab.id !== 'number') {
      tabStatusEl.textContent = '';
      return;
    }
    const info = await browser.tabs.sendMessage(tab.id, { type: 'query-tab-status' }).catch(() => null);
    if (!info) {
      tabStatusEl.textContent = 'Open Discord in this tab to decrypt bridged messages.';
      return;
    }
    if (info.active) {
      const n = Number(info.decryptedCount) || 0;
      tabStatusEl.textContent = `Active on server ${info.currentGuildId} · ${n} message${n === 1 ? '' : 's'} decrypted.`;
    } else if (!isEnabled && info.currentGuildId && info.currentGuildId === guildInput.value.trim()) {
      tabStatusEl.textContent = `Paused on server ${info.currentGuildId} — click Paused to re-enable.`;
    } else if (info.currentGuildId) {
      tabStatusEl.textContent = `Current Discord server (${info.currentGuildId}) does not match configured server.`;
    } else {
      tabStatusEl.textContent = 'Open a channel in your configured Discord server to activate.';
    }
  } catch {
    tabStatusEl.textContent = '';
  }
}

async function loadConfig() {
  const cfg = await browser.runtime.sendMessage({ type: 'get-popup-config' }).catch(() => null);
  if (!cfg) {
    setStatus('Unable to reach extension background.', 'error');
    return;
  }
  guildInput.value = cfg.guildId || '';
  isEnabled = cfg.enabled !== false;
  grantCdnBtn.hidden = cfg.hasCdnPermission !== false;
  renderEnabledButton();
  if (cfg.hasCdnPermission === false) {
    setStatus('Click Grant Attachment Access to decrypt Signal images.');
  } else if (cfg.configured) {
    setStatus(isEnabled ? 'Ready to decrypt.' : 'Decryption paused.', isEnabled ? 'ok' : '');
  } else {
    setStatus('Enter your Discord Server Guild ID.');
  }
  refreshTabStatus();
}

grantCdnBtn.addEventListener('click', async () => {
  try {
    const granted = await browser.permissions.request({
      origins: ['https://cdn.discordapp.com/*', 'https://media.discordapp.net/*'],
    });
    if (granted) {
      grantCdnBtn.hidden = true;
      await browser.runtime.sendMessage({
        type: 'save-config',
        guildId: guildInput.value.trim(),
        enabled: isEnabled,
      });
      setStatus('Attachment access granted — reload Discord tab if images were open.', 'ok');
    } else {
      setStatus('Attachment permission declined.', 'error');
    }
  } catch {
    setStatus('Could not request attachment permission.', 'error');
  }
});

form.addEventListener('submit', async (event) => {
  event.preventDefault();
  const res = await browser.runtime.sendMessage({
    type: 'save-config',
    guildId: guildInput.value.trim(),
    enabled: isEnabled,
  });
  if (!res || !res.ok) {
    setStatus(res?.error || 'Failed to save configuration.', 'error');
    return;
  }
  await loadConfig();
  setStatus('Settings saved.', 'ok');
});

enabledBtn.addEventListener('click', async () => {
  isEnabled = !isEnabled;
  renderEnabledButton();
  const res = await browser.runtime.sendMessage({
    type: 'save-config',
    guildId: guildInput.value.trim(),
    enabled: isEnabled,
  });
  if (res && res.ok) {
    setStatus(isEnabled ? 'Decryption enabled.' : 'Decryption paused.', isEnabled ? 'ok' : '');
    refreshTabStatus();
  }
});

pinBtn.addEventListener('click', () => {
  if (inSidebar) {
    browser.sidebarAction.close();
  } else {
    browser.sidebarAction.open();
    window.close();
  }
});

renderUpdateStatus('checking');
browser.runtime
  .sendMessage({ type: 'get-update-status' })
  .then((response) => {
    if (response?.status === 'up-to-date' || response?.status === 'update-available') {
      renderUpdateStatus(response.status, response.latestVersion);
    } else {
      renderUpdateStatus('unknown');
    }
  })
  .catch(() => renderUpdateStatus('unknown'));

loadConfig();
