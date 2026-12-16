'use strict';

const { spawn } = require('node:child_process');
const path = require('node:path');
const readline = require('node:readline');

const DEFAULT_RPC_TIMEOUT_MS = 15_000;

function extractSignalGroupMessage(envelope, targetGroupId, ownAccount) {
  if (!envelope || typeof envelope !== 'object') {
    return null;
  }

  let msg = envelope.dataMessage;
  let isSyncSent = false;

  if (!msg && envelope.syncMessage && envelope.syncMessage.sentMessage) {
    msg = envelope.syncMessage.sentMessage;
    isSyncSent = true;
  }

  if (!msg || typeof msg !== 'object') {
    return null;
  }

  const groupId =
    (msg.groupInfo && (msg.groupInfo.groupId || msg.groupInfo.id)) ||
    msg.groupId ||
    null;

  if (!groupId || groupId !== targetGroupId) {
    return null;
  }

  const body = typeof msg.message === 'string' ? msg.message.trim() : '';
  const attachments = [];
  if (Array.isArray(msg.attachments)) {
    for (const att of msg.attachments) {
      if (!att || typeof att !== 'object') continue;
      const id = typeof att.id === 'string' ? att.id.trim() : '';
      if (!id || path.basename(id) !== id) continue;
      attachments.push({
        id,
        contentType: typeof att.contentType === 'string' ? att.contentType : 'application/octet-stream',
        filename: typeof att.filename === 'string' && att.filename ? att.filename : id,
        size: Number.isSafeInteger(att.size) ? att.size : 0,
      });
    }
  }

  if (!body && attachments.length === 0) {
    return null;
  }

  const timestamp = Number.isSafeInteger(msg.timestamp)
    ? msg.timestamp
    : Number.isSafeInteger(envelope.timestamp)
      ? envelope.timestamp
      : Date.now();

  let sender;
  if (isSyncSent) {
    sender = 'You';
  } else {
    sender =
      envelope.sourceName ||
      envelope.sourceNumber ||
      envelope.source ||
      envelope.sourceUuid ||
      'Unknown';
    if (ownAccount && sender === ownAccount) {
      sender = 'You';
    }
  }

  let quote = null;
  if (msg.quote && typeof msg.quote === 'object' && typeof msg.quote.text === 'string' && msg.quote.text.trim()) {
    quote = {
      s: msg.quote.author || msg.quote.authorNumber || msg.quote.authorUuid || 'Someone',
      b: msg.quote.text.trim(),
    };
  }

  return {
    groupId,
    sender: String(sender),
    body,
    timestamp,
    quote,
    attachments,
    isSyncSent,
  };
}

class SignalClient {
  constructor({
    binary = 'signal-cli',
    configDir,
    account,
    rpcTimeoutMs = DEFAULT_RPC_TIMEOUT_MS,
    onMessage,
    onExit,
    logger = console,
    spawnFn = spawn,
  }) {
    if (!account) {
      throw new Error('SIGNAL_ACCOUNT is required (E.164 phone number, e.g. +15551234567).');
    }
    this.binary = binary;
    this.configDir = configDir;
    this.account = account;
    this.rpcTimeoutMs = rpcTimeoutMs;
    this.onMessage = onMessage;
    this.onExit = onExit;
    this.logger = logger;
    this.spawnFn = spawnFn;

    this.proc = null;
    this.rl = null;
    this.nextId = 1;
    this.pending = new Map();
    this.targetGroupId = null;
    this.closed = false;
  }

  start() {
    const args = [];
    if (this.configDir) {
      args.push('--config', this.configDir);
    }
    args.push('-a', this.account, 'jsonRpc');

    this.proc = this.spawnFn(this.binary, args, {
      stdio: ['pipe', 'pipe', 'pipe'],
    });

    this.rl = readline.createInterface({
      input: this.proc.stdout,
      crlfDelay: Infinity,
    });

    this.rl.on('line', (line) => this.#handleLine(line));

    this.proc.stderr.setEncoding('utf8');
    this.proc.stderr.on('data', (chunk) => {
      const trimmed = chunk.trim();
      if (trimmed) {
        this.logger.warn('[signal-cli]', trimmed);
      }
    });

    this.proc.on('error', (err) => {
      this.#rejectAllPending(err);
      if (!this.closed && this.onExit) {
        this.onExit(err);
      }
    });

    this.proc.on('close', (code, signal) => {
      const err = new Error(`signal-cli exited (code=${code}, signal=${signal})`);
      this.#rejectAllPending(err);
      if (!this.closed && this.onExit) {
        this.onExit(err);
      }
    });
  }

  setTargetGroupId(groupId) {
    this.targetGroupId = groupId;
  }

  call(method, params = {}, timeoutMs = this.rpcTimeoutMs) {
    if (!this.proc || !this.proc.stdin.writable) {
      return Promise.reject(new Error('signal-cli process is not running.'));
    }
    const id = this.nextId++;
    const payload = JSON.stringify({ jsonrpc: '2.0', id, method, params });

    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error(`signal-cli RPC "${method}" timed out after ${timeoutMs}ms.`));
      }, timeoutMs);
      timer.unref();

      this.pending.set(id, { resolve, reject, timer });
      this.proc.stdin.write(`${payload}\n`, 'utf8', (err) => {
        if (err) {
          clearTimeout(timer);
          this.pending.delete(id);
          reject(err);
        }
      });
    });
  }

  async resolveGroupId({ groupId, groupName }) {
    if (groupId) {
      this.targetGroupId = groupId;
      return groupId;
    }
    const groups = await this.call('listGroups', {});
    if (!Array.isArray(groups)) {
      throw new Error('Unexpected listGroups response from signal-cli.');
    }
    const matches = groups.filter((g) => g && g.name === groupName && g.isMember !== false);
    if (matches.length === 0) {
      const names = groups.map((g) => g && g.name).filter(Boolean).join(', ');
      throw new Error(`Signal group "${groupName}" not found. Available groups: ${names || '(none)'}`);
    }
    if (matches.length > 1) {
      throw new Error(
        `Multiple Signal groups named "${groupName}" found. Set SIGNAL_GROUP_ID explicitly.`
      );
    }
    const resolved = matches[0].id || matches[0].groupId;
    if (!resolved) {
      throw new Error(`Matched Signal group "${groupName}" has no id field.`);
    }
    this.targetGroupId = resolved;
    return resolved;
  }

  async sendGroupMessage(groupId, message, attachments = []) {
    const params = { groupId };
    if (typeof message === 'string' && message.length > 0) {
      params.message = message;
    }
    if (Array.isArray(attachments) && attachments.length > 0) {
      params.attachments = attachments;
    }
    const result = await this.call('send', params);
    const timestamp =
      result && Number.isSafeInteger(result.timestamp) ? result.timestamp : Date.now();
    return { timestamp, result };
  }

  stop() {
    this.closed = true;
    this.#rejectAllPending(new Error('SignalClient stopped.'));
    if (this.rl) {
      this.rl.close();
      this.rl = null;
    }
    if (this.proc) {
      try {
        this.proc.stdin.end();
      } catch {}
      this.proc.kill('SIGTERM');
      const procRef = this.proc;
      const killTimer = setTimeout(() => {
        try {
          procRef.kill('SIGKILL');
        } catch {}
      }, 3000);
      killTimer.unref();
      this.proc = null;
    }
  }

  #handleLine(line) {
    const trimmed = line.trim();
    if (!trimmed) {
      return;
    }
    let msg;
    try {
      msg = JSON.parse(trimmed);
    } catch {
      this.logger.warn('[signal-cli] non-JSON stdout:', trimmed.slice(0, 200));
      return;
    }

    if (msg.id !== undefined && this.pending.has(msg.id)) {
      const entry = this.pending.get(msg.id);
      this.pending.delete(msg.id);
      clearTimeout(entry.timer);
      if (msg.error) {
        entry.reject(
          new Error(`signal-cli RPC error ${msg.error.code}: ${msg.error.message || 'unknown'}`)
        );
      } else {
        entry.resolve(msg.result);
      }
      return;
    }

    if (msg.method === 'receive' && msg.params && msg.params.envelope && this.targetGroupId) {
      const extracted = extractSignalGroupMessage(
        msg.params.envelope,
        this.targetGroupId,
        this.account
      );
      if (extracted && this.onMessage) {
        Promise.resolve(this.onMessage(extracted)).catch((err) => {
          this.logger.error('[signal-cli] onMessage handler failed:', err.message);
        });
      }
    }
  }

  #rejectAllPending(err) {
    for (const [id, entry] of this.pending.entries()) {
      clearTimeout(entry.timer);
      entry.reject(err);
      this.pending.delete(id);
    }
  }
}

module.exports = {
  SignalClient,
  extractSignalGroupMessage,
};
