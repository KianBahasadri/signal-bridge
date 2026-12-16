'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { EventEmitter } = require('node:events');
const { PassThrough } = require('node:stream');
const { SHARED_KEY_BUFFER, decryptToken, encryptEnvelope, extractTokens } = require('../bridge/crypto');
const { SignalClient, extractSignalGroupMessage } = require('../bridge/signal');
const { DiscordClient, EXTENSION_INSTALL_URL } = require('../bridge/discord');
const { EchoTracker, createBridgeRouter, parseConfig } = require('../bridge/index');

const GUILD_ID = '123456789012345678';
const GROUP_ID = 'YVs2/HSkS8viSYndY2hw3dHIFfWAR2Wl88/VNU/PreY=';

function makeFakeProc() {
  const proc = new EventEmitter();
  proc.stdin = new PassThrough();
  proc.stdout = new PassThrough();
  proc.stderr = new PassThrough();
  proc.killed = false;
  proc.kill = () => {
    proc.killed = true;
  };
  return proc;
}

test('extractSignalGroupMessage parses incoming dataMessage, quote, and syncMessage', () => {
  const incoming = extractSignalGroupMessage(
    {
      sourceName: 'Alice',
      timestamp: 1734316000000,
      dataMessage: {
        timestamp: 1734316000123,
        message: 'yo check this out',
        groupInfo: { groupId: GROUP_ID },
        quote: { author: 'Bob', text: 'earlier msg' },
      },
    },
    GROUP_ID,
    '+15551234567'
  );
  assert.equal(incoming.sender, 'Alice');
  assert.equal(incoming.body, 'yo check this out');
  assert.equal(incoming.isSyncSent, false);
  assert.deepEqual(incoming.quote, { s: 'Bob', b: 'earlier msg' });

  const sync = extractSignalGroupMessage(
    {
      timestamp: 1734316001000,
      syncMessage: {
        sentMessage: {
          timestamp: 1734316001500,
          message: 'sent from my phone',
          groupInfo: { groupId: GROUP_ID },
        },
      },
    },
    GROUP_ID,
    '+15551234567'
  );
  assert.equal(sync.sender, 'You');
  assert.equal(sync.isSyncSent, true);
  assert.equal(sync.body, 'sent from my phone');

  // Different group is ignored.
  const otherGroup = extractSignalGroupMessage(
    {
      sourceName: 'Alice',
      dataMessage: { message: 'wrong chat', groupInfo: { groupId: 'OTHER' } },
    },
    GROUP_ID,
    '+15551234567'
  );
  assert.equal(otherGroup, null);
});

test('SignalClient resolves Tech Bros 2 over JSON-RPC and enforces RPC timeout', async () => {
  const proc = makeFakeProc();
  const received = [];
  const client = new SignalClient({
    account: '+15551234567',
    configDir: '/tmp/test-signal',
    rpcTimeoutMs: 200,
    onMessage: (m) => received.push(m),
    spawnFn: () => proc,
    logger: { warn() {}, error() {}, info() {} },
  });

  proc.stdin.on('data', (chunk) => {
    const req = JSON.parse(chunk.toString('utf8').trim());
    if (req.method === 'listGroups') {
      proc.stdout.write(
        `${JSON.stringify({
          jsonrpc: '2.0',
          id: req.id,
          result: [
            { id: 'OTHER', name: 'Family', isMember: true },
            { id: GROUP_ID, name: 'Tech Bros 2', isMember: true },
          ],
        })}\n`
      );
    }
    // Intentionally leave 'hangMethod' unanswered to test fast timeout.
  });

  client.start();
  const resolved = await client.resolveGroupId({ groupName: 'Tech Bros 2' });
  assert.equal(resolved, GROUP_ID);

  // Push incoming notification
  proc.stdout.write(
    `${JSON.stringify({
      jsonrpc: '2.0',
      method: 'receive',
      params: {
        envelope: {
          sourceName: 'Bob',
          dataMessage: { timestamp: 1734316002000, message: 'ping', groupInfo: { groupId: GROUP_ID } },
        },
      },
    })}\n`
  );
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(received.length, 1);
  assert.equal(received[0].sender, 'Bob');
  assert.equal(received[0].body, 'ping');

  await assert.rejects(() => client.call('hangMethod', {}, 60), /timed out/);
  client.stop();
});

test('DiscordClient verifies guild ownership of channel and creates channel when absent', async () => {
  // Mismatched channel guild fails fast.
  const mismatchClient = new DiscordClient({
    token: 'fake-token',
    guildId: GUILD_ID,
    channelId: '555555555555555555',
    fetchFn: async () => ({
      ok: true,
      status: 200,
      json: async () => ({ id: '555555555555555555', guild_id: '999999999999999999' }),
    }),
  });
  await assert.rejects(() => mismatchClient.resolveChannel(), /does not belong to DISCORD_GUILD_ID/);

  // Creates #tech-bros-2 when not found in guild.
  const calls = [];
  const createClient = new DiscordClient({
    token: 'fake-token',
    guildId: GUILD_ID,
    channelName: 'Tech Bros 2',
    fetchFn: async (url, init) => {
      calls.push({ url, method: init.method, body: init.body ? JSON.parse(init.body) : null });
      if (init.method === 'GET') {
        return { ok: true, status: 200, json: async () => [{ id: '1', type: 0, name: 'general' }] };
      }
      return { ok: true, status: 201, json: async () => ({ id: '777777777777777777', name: 'tech-bros-2' }) };
    },
  });
  const chId = await createClient.resolveChannel();
  assert.equal(chId, '777777777777777777');
  assert.equal(calls.length, 2);
  assert.equal(calls[1].method, 'POST');
  assert.equal(calls[1].body.name, 'tech-bros-2');
  assert.ok(calls[1].body.topic.includes(EXTENSION_INSTALL_URL));
});

test('DiscordClient ensures channel description includes extension install link', async () => {
  const patchCalls = [];
  const clientMissingTopic = new DiscordClient({
    token: 'fake-token',
    guildId: GUILD_ID,
    channelId: '555555555555555555',
    logger: { info() {}, warn() {}, error() {} },
    fetchFn: async (_url, init) => {
      if (init.method === 'PATCH') {
        patchCalls.push(JSON.parse(init.body));
        return { ok: true, status: 200, json: async () => ({ id: '555555555555555555' }) };
      }
      return {
        ok: true,
        status: 200,
        json: async () => ({ id: '555555555555555555', guild_id: GUILD_ID, topic: 'Tech Bros chat' }),
      };
    },
  });
  await clientMissingTopic.resolveChannel();
  assert.equal(patchCalls.length, 1);
  assert.ok(patchCalls[0].topic.startsWith('Tech Bros chat\n'));
  assert.ok(patchCalls[0].topic.includes(EXTENSION_INSTALL_URL));

  // Already has the link -> no PATCH
  const skippedPatches = [];
  const clientAlreadySet = new DiscordClient({
    token: 'fake-token',
    guildId: GUILD_ID,
    channelId: '555555555555555555',
    logger: { info() {}, warn() {}, error() {} },
    fetchFn: async (_url, init) => {
      if (init.method === 'PATCH') skippedPatches.push(init);
      return {
        ok: true,
        status: 200,
        json: async () => ({
          id: '555555555555555555',
          guild_id: GUILD_ID,
          topic: `Encrypted bridge: ${EXTENSION_INSTALL_URL}`,
        }),
      };
    },
  });
  await clientAlreadySet.resolveChannel();
  assert.equal(skippedPatches.length, 0);
});

test('parseConfig uses hard-coded shared key without BRIDGE_ENCRYPTION_KEY', () => {
  const cfg = parseConfig({
    DISCORD_GUILD_ID: GUILD_ID,
    DISCORD_BOT_TOKEN: 'bot-token',
    SIGNAL_ACCOUNT: '+15551234567',
  });
  assert.equal(cfg.guildId, GUILD_ID);
  assert.equal(cfg.keyBuf, SHARED_KEY_BUFFER);
});

test('two-way router encrypts Signal->Discord, decrypts Discord->Signal, and blocks echo loops', async () => {
  const keyBuf = SHARED_KEY_BUFFER;
  const postedToDiscord = [];
  const sentToSignal = [];

  const router = createBridgeRouter({
    keyBuf,
    guildId: GUILD_ID,
    allowedDiscordUserIds: new Set(['424242424242424242']),
    sendToDiscord: async (content) => postedToDiscord.push(content),
    sendToSignal: async (text) => {
      sentToSignal.push(text);
      return { timestamp: 1734316555000 };
    },
    echoTracker: new EchoTracker(),
    logger: { warn() {}, info() {}, error() {} },
  });

  // 1. Signal -> Discord
  const res1 = await router.handleSignalMessage({
    sender: 'Alice',
    body: 'hello from signal',
    timestamp: 1734316100000,
    isSyncSent: false,
  });
  assert.equal(res1.forwarded, true);
  assert.equal(postedToDiscord.length, 1);
  assert.ok(postedToDiscord[0].startsWith('`[SB1:') && postedToDiscord[0].endsWith(']`'));
  const [token] = extractTokens(postedToDiscord[0]);
  assert.equal(decryptToken(token, keyBuf, GUILD_ID).b, 'hello from signal');

  // 2. Unauthorized Discord user is blocked.
  const unauth = await router.handleDiscordMessage({
    authorId: '111111111111111111',
    authorName: 'Stranger',
    content: encryptEnvelope({ v: 1, d: 'd2s', s: '', t: Date.now(), b: 'nope' }, keyBuf, GUILD_ID),
  });
  assert.equal(unauth.forwarded, false);
  assert.equal(unauth.reason, 'unauthorized-user');

  // 3. Unencrypted Discord message forwards with Discord username attribution.
  const plain = await router.handleDiscordMessage({
    authorId: '424242424242424242',
    authorName: 'YortJort',
    content: 'hello plain',
  });
  assert.equal(plain.forwarded, true);
  assert.equal(sentToSignal[0], '[Discord] YortJort: hello plain');

  // 4. Encrypted Discord -> Signal formats with username AND suppresses the resulting Signal sync echo.
  const encReply = encryptEnvelope(
    { v: 1, d: 'd2s', s: '', t: Date.now(), b: 'secret discord reply' },
    keyBuf,
    GUILD_ID
  );
  const res2 = await router.handleDiscordMessage({
    authorId: '424242424242424242',
    authorName: 'YortJort',
    content: encReply,
  });
  assert.equal(res2.forwarded, true);
  assert.equal(sentToSignal[1], '[Discord] YortJort: secret discord reply');

  const echoRes = await router.handleSignalMessage({
    sender: 'You',
    body: '[Discord] YortJort: secret discord reply',
    timestamp: 1734316555000,
    isSyncSent: true,
  });
  assert.equal(echoRes.forwarded, false);
  assert.equal(echoRes.reason, 'bridge-echo');
  assert.equal(postedToDiscord.length, 1);
});

test('two-way attachment routing encrypts Signal files, decrypts Discord .sb1 files, and cleans temp files', async () => {
  const fs = require('node:fs');
  const os = require('node:os');
  const path = require('node:path');
  const { decryptAttachment, encryptAttachment } = require('../bridge/crypto');

  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'sb-att-test-'));
  try {
    const signalConfigDir = path.join(tmpRoot, 'signal-cli');
    const attDir = path.join(signalConfigDir, 'attachments');
    fs.mkdirSync(attDir, { recursive: true });
    const srcAttPath = path.join(attDir, 'abc123.jpg');
    const rawImage = Buffer.from('fake-jpeg-bytes-1234');
    fs.writeFileSync(srcAttPath, rawImage);

    const posted = [];
    const sentSignal = [];

    const router = createBridgeRouter({
      keyBuf: SHARED_KEY_BUFFER,
      guildId: GUILD_ID,
      signalConfigDir,
      tmpDir: tmpRoot,
      fetchFn: async () => ({
        ok: true,
        status: 200,
        arrayBuffer: async () => encryptAttachment(Buffer.from('reply-png-bytes'), SHARED_KEY_BUFFER, GUILD_ID),
      }),
      sendToDiscord: async (content, files) => posted.push({ content, files }),
      sendToSignal: async (text, attachments) => {
        const copies = attachments.map((p) => ({ path: p, data: fs.readFileSync(p) }));
        sentSignal.push({ text, attachments, copies });
        return { timestamp: 1734317000000 };
      },
      echoTracker: new EchoTracker(),
      logger: { warn() {}, info() {}, error() {} },
    });

    // Signal -> Discord with attachment
    const s2d = await router.handleSignalMessage({
      sender: 'Alice',
      body: 'check this photo',
      timestamp: 1734316900000,
      attachments: [{ id: 'abc123.jpg', contentType: 'image/jpeg', filename: 'photo.jpg', size: rawImage.length }],
      isSyncSent: false,
    });
    assert.equal(s2d.forwarded, true);
    assert.equal(s2d.attachments, 1);
    assert.equal(posted.length, 1);
    assert.equal(posted[0].files.length, 1);
    assert.equal(posted[0].files[0].name, 'att-0.sb1');
    assert.deepEqual(decryptAttachment(posted[0].files[0].data, SHARED_KEY_BUFFER, GUILD_ID), rawImage);
    assert.equal(fs.existsSync(srcAttPath), false, 'Signal source attachment cleaned up after forwarding');

    // Discord -> Signal with .sb1 attachment
    const encEnv = encryptEnvelope(
      {
        v: 1,
        d: 'd2s',
        s: 'You',
        t: Date.now(),
        b: '',
        a: [{ f: 'att-0.sb1', n: 'pic.png', m: 'image/png', z: 15 }],
      },
      SHARED_KEY_BUFFER,
      GUILD_ID
    );
    const d2s = await router.handleDiscordMessage({
      authorId: '424242424242424242',
      authorName: 'YortJort',
      content: encEnv,
      attachments: [
        { filename: 'att-0.sb1', url: 'https://cdn.discordapp.com/attachments/1/2/att-0.sb1', size: 64 },
      ],
    });
    assert.equal(d2s.forwarded, true);
    assert.equal(d2s.attachments, 1);
    assert.equal(sentSignal.length, 1);
    assert.equal(sentSignal[0].text, '[Discord] YortJort:');
    assert.deepEqual(sentSignal[0].copies[0].data, Buffer.from('reply-png-bytes'));
    assert.equal(fs.existsSync(sentSignal[0].attachments[0]), false, 'Temp decrypted file cleaned up');

    // Plain (unencrypted) Discord image attachment also forwards with username attribution
    const plainImgBytes = Buffer.from('plain-discord-image-bytes');
    const plainRouter = createBridgeRouter({
      keyBuf: SHARED_KEY_BUFFER,
      guildId: GUILD_ID,
      signalConfigDir,
      tmpDir: tmpRoot,
      fetchFn: async () => ({
        ok: true,
        status: 200,
        arrayBuffer: async () => plainImgBytes,
      }),
      sendToDiscord: async () => {},
      sendToSignal: async (text, attachments) => {
        const copies = attachments.map((p) => ({ path: p, data: fs.readFileSync(p) }));
        sentSignal.push({ text, attachments, copies });
        return { timestamp: 1734317000001 };
      },
      echoTracker: new EchoTracker(),
      logger: { warn() {}, info() {}, error() {} },
    });
    const d2sPlain = await plainRouter.handleDiscordMessage({
      authorId: '999999999999999999',
      authorName: 'the_cleverest',
      content: '',
      attachments: [
        { filename: 'meme.png', url: 'https://cdn.discordapp.com/attachments/1/2/meme.png', size: plainImgBytes.length },
      ],
    });
    assert.equal(d2sPlain.forwarded, true);
    assert.equal(d2sPlain.attachments, 1);
    assert.equal(sentSignal[1].text, '[Discord] the_cleverest:');
    assert.deepEqual(sentSignal[1].copies[0].data, plainImgBytes);
    assert.equal(fs.existsSync(sentSignal[1].attachments[0]), false, 'Temp plain file cleaned up');
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});
