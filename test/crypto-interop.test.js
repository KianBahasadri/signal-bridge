'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const bridgeCrypto = require('../bridge/crypto');
const extBg = require('../extension/background');

const GUILD_A = '123456789012345678';
const GUILD_B = '987654321098765432';

test('bridge and extension share the exact same hard-coded AES-256 key', () => {
  assert.equal(extBg.SHARED_KEY_B64, bridgeCrypto.SHARED_ENCRYPTION_KEY);
});

test('bridge encrypts -> extension Web Crypto decrypts identically', async () => {
  const keyBuf = bridgeCrypto.SHARED_KEY_BUFFER;
  const webKey = await extBg.importAesKey(extBg.SHARED_KEY_B64);
  assert.ok(webKey);

  const envelope = bridgeCrypto.encryptEnvelope(
    {
      v: 1,
      d: 's2d',
      s: 'Alice',
      t: 1734316322000,
      b: 'Hello Tech Bros 2! 🚀',
      q: { s: 'Bob', b: 'Are we bridging?' },
    },
    keyBuf,
    GUILD_A
  );

  assert.ok(envelope.startsWith('`[SB1:') && envelope.endsWith(']`'));
  const tokens = bridgeCrypto.extractTokens(envelope);
  assert.equal(tokens.length, 1);

  const decrypted = await extBg.decryptTokenWithKey(tokens[0], GUILD_A, webKey);
  assert.equal(decrypted.v, 1);
  assert.equal(decrypted.d, 's2d');
  assert.equal(decrypted.s, 'Alice');
  assert.equal(decrypted.t, 1734316322000);
  assert.equal(decrypted.b, 'Hello Tech Bros 2! 🚀');
  assert.equal(decrypted.q.s, 'Bob');
  assert.equal(decrypted.q.b, 'Are we bridging?');
  assert.equal(Object.getPrototypeOf(decrypted), null);
});

test('extension Web Crypto encrypts -> bridge Node crypto decrypts identically', async () => {
  const keyBuf = bridgeCrypto.SHARED_KEY_BUFFER;
  const webKey = await extBg.importAesKey(extBg.SHARED_KEY_B64);

  const envelopes = await extBg.encryptBodyWithKey('Reply from Discord 🔐', GUILD_A, webKey);
  assert.equal(envelopes.length, 1);
  assert.ok(envelopes[0].startsWith('`[SB1:') && envelopes[0].endsWith(']`'));
  assert.ok(envelopes[0].length <= bridgeCrypto.DISCORD_MAX_CHARS);

  const [token] = bridgeCrypto.extractTokens(envelopes[0]);
  const decrypted = bridgeCrypto.decryptToken(token, keyBuf, GUILD_A);
  assert.equal(decrypted.d, 'd2s');
  assert.equal(decrypted.b, 'Reply from Discord 🔐');
});

test('AAD guild binding rejects cross-server replay and bit-flip tampering', async () => {
  const keyBuf = bridgeCrypto.SHARED_KEY_BUFFER;
  const webKey = await extBg.importAesKey(extBg.SHARED_KEY_B64);

  const envelope = bridgeCrypto.encryptEnvelope(
    { v: 1, d: 's2d', s: 'Alice', t: 1734316322000, b: 'Secret message' },
    keyBuf,
    GUILD_A
  );
  const [token] = bridgeCrypto.extractTokens(envelope);

  // Wrong guild ID must fail in both Node and Web Crypto.
  assert.throws(() => bridgeCrypto.decryptToken(token, keyBuf, GUILD_B));
  await assert.rejects(() => extBg.decryptTokenWithKey(token, GUILD_B, webKey));

  // Flipping a single byte in ciphertext must fail GCM authentication.
  const tamperedBytes = Buffer.from(token, 'base64url');
  tamperedBytes[tamperedBytes.length - 5] ^= 0x01;
  const tamperedToken = tamperedBytes.toString('base64url');

  assert.throws(() => bridgeCrypto.decryptToken(tamperedToken, keyBuf, GUILD_A));
  await assert.rejects(() => extBg.decryptTokenWithKey(tamperedToken, GUILD_A, webKey));
});

test('chunking fits long UTF-8 / emoji messages under Discord 2000-char limit', async () => {
  const keyBuf = bridgeCrypto.SHARED_KEY_BUFFER;
  const webKey = await extBg.importAesKey(extBg.SHARED_KEY_B64);

  const longBody = '🔥 Tech Bros 2 update — '.repeat(120);
  const envelopes = bridgeCrypto.encryptChunked(
    {
      v: 1,
      d: 's2d',
      s: 'Kian',
      t: 1734316322000,
      b: longBody,
      q: { s: 'Alice', b: 'Long summary please' },
    },
    keyBuf,
    GUILD_A
  );

  assert.ok(envelopes.length >= 2);
  let reconstructed = '';
  for (let i = 0; i < envelopes.length; i += 1) {
    assert.ok(envelopes[i].length <= bridgeCrypto.DISCORD_MAX_CHARS);
    const [token] = bridgeCrypto.extractTokens(envelopes[i]);
    const part = await extBg.decryptTokenWithKey(token, GUILD_A, webKey);
    assert.deepEqual(part.p, [i + 1, envelopes.length]);
    if (i === 0) {
      assert.equal(part.q.s, 'Alice');
    } else {
      assert.equal(part.q, undefined);
    }
    reconstructed += part.b;
  }
  assert.equal(reconstructed, longBody);
});

test('prototype pollution payload cannot pollute Object.prototype', () => {
  const malicious = JSON.parse('{"v":1,"d":"s2d","s":"Evil","t":1234,"b":"hi","__proto__":{"polluted":true}}');
  const sanitized = extBg.sanitizeDecryptedPayload(malicious);
  assert.equal(({}).polluted, undefined);
  assert.equal(Object.getPrototypeOf(sanitized), null);
  assert.equal(sanitized.b, 'hi');
});

test('binary attachment crypto round-trips between Node and Web Crypto with guild AAD binding', async () => {
  const keyBuf = bridgeCrypto.SHARED_KEY_BUFFER;
  const webKey = await extBg.importAesKey(extBg.SHARED_KEY_B64);
  const sample = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 1, 2, 3, 4]);

  // Node -> Web Crypto
  const packedNode = bridgeCrypto.encryptAttachment(sample, keyBuf, GUILD_A);
  assert.equal(packedNode.subarray(0, 4).toString('ascii'), 'SB1A');
  const decWeb = await extBg.decryptAttachmentBytes(packedNode, GUILD_A, webKey);
  assert.deepEqual(Buffer.from(decWeb), sample);

  // Web Crypto -> Node
  const packedWeb = await extBg.encryptAttachmentBytes(sample, GUILD_A, webKey);
  const decNode = bridgeCrypto.decryptAttachment(Buffer.from(packedWeb), keyBuf, GUILD_A);
  assert.deepEqual(decNode, sample);

  // Wrong guild fails
  assert.throws(() => bridgeCrypto.decryptAttachment(packedNode, keyBuf, GUILD_B));
  await assert.rejects(() => extBg.decryptAttachmentBytes(packedNode, GUILD_B, webKey));

  // Tampered byte fails
  const tampered = Buffer.from(packedNode);
  tampered[tampered.length - 1] ^= 0x01;
  assert.throws(() => bridgeCrypto.decryptAttachment(tampered, keyBuf, GUILD_A));
  await assert.rejects(() => extBg.decryptAttachmentBytes(tampered, GUILD_A, webKey));

  // Invalid magic fails
  const badMagic = Buffer.from(packedNode);
  badMagic[0] = 0x58;
  assert.throws(() => bridgeCrypto.decryptAttachment(badMagic, keyBuf, GUILD_A));
  await assert.rejects(() => extBg.decryptAttachmentBytes(badMagic, GUILD_A, webKey));
});

test('attachment-only envelope with empty body round-trips cleanly', async () => {
  const keyBuf = bridgeCrypto.SHARED_KEY_BUFFER;
  const webKey = await extBg.importAesKey(extBg.SHARED_KEY_B64);
  const env = bridgeCrypto.encryptEnvelope(
    {
      v: 1,
      d: 's2d',
      s: 'Alice',
      t: 1734316322000,
      b: '',
      a: [{ f: 'att-0.sb1', n: '../photo.jpg', m: 'image/jpeg', z: 1234 }],
    },
    keyBuf,
    GUILD_A
  );
  const [token] = bridgeCrypto.extractTokens(env);
  const dec = await extBg.decryptTokenWithKey(token, GUILD_A, webKey);
  assert.equal(dec.b, '');
  assert.equal(dec.a.length, 1);
  assert.equal(dec.a[0].f, 'att-0.sb1');
  assert.equal(dec.a[0].n, '_photo.jpg');
});
