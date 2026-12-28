'use strict';

const crypto = require('crypto');
const {
  HKDF_LABELS,
  USAGE_POLICY,
  generateEphemeralX25519,
  computeX25519SharedSecret,
  hkdfExtract,
  hkdfExpand,
  deriveEpochSecrets,
  computeConfirmTag,
  verifyConfirmTag,
  computeNonce,
  computeGcmBlockUsage,
  aes256GcmEncrypt,
  aes256GcmDecrypt,
  DirectionalSenderState,
} = require('../../../scripts/lib/endpointCrypto');
const {
  WINDOW_SIZE,
  ReplayWindow,
  RateLimitedAuthFailureTracker,
} = require('../../../scripts/lib/replayWindow');
const { buildCanonicalAad } = require('../../src/crypto/classicProtocol');

describe('B-1.2 / B-1.3 / B-1.6 Endpoint-only endpointCrypto.js', () => {
  test('RFC 5869 Appendix A Test Case 1 (HKDF-SHA-256 Extract & Expand KAT)', () => {
    const ikm = Buffer.from('0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b', 'hex');
    const salt = Buffer.from('000102030405060708090a0b0c', 'hex');
    const info = Buffer.from('f0f1f2f3f4f5f6f7f8f9', 'hex');

    const expectedPrk = Buffer.from(
      '077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5',
      'hex'
    );
    const expectedOkm = Buffer.from(
      '3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865',
      'hex'
    );

    const prk = hkdfExtract(salt, ikm);
    expect(prk).toEqual(expectedPrk);
    const okm = hkdfExpand(prk, info, 42);
    expect(okm).toEqual(expectedOkm);
  });

  test('RFC 5869 Appendix A Test Case 2 (HKDF-SHA-256 longer inputs/outputs KAT)', () => {
    const ikm = Buffer.from(
      '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f' +
      '202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f' +
      '404142434445464748494a4b4c4d4e4f',
      'hex'
    );
    const salt = Buffer.from(
      '606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f' +
      '808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f' +
      'a0a1a2a3a4a5a6a7a8a9aaabacadaeaf',
      'hex'
    );
    const info = Buffer.from(
      'b0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecf' +
      'd0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeef' +
      'f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff',
      'hex'
    );
    const expectedPrk = Buffer.from(
      '06a6b88c5853361a06104c9ceb35b45cef760014904671014a193f40c15fc244',
      'hex'
    );
    const expectedOkm = Buffer.from(
      'b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c' +
      '59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71' +
      'cc30c58179ec3e87c14c01d5c1f3434f1d87',
      'hex'
    );

    const prk = hkdfExtract(salt, ikm);
    expect(prk).toEqual(expectedPrk);
    const okm = hkdfExpand(prk, info, 82);
    expect(okm.length).toBe(82);
    expect(okm).toEqual(expectedOkm);
  });

  test('RFC 5869 Appendix A Test Case 3 (HKDF-SHA-256 zero-length salt/info KAT)', () => {
    const ikm = Buffer.alloc(22, 0x0b);
    const expectedPrk = Buffer.from(
      '19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04',
      'hex'
    );
    const expectedOkm = Buffer.from(
      '8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d' +
      '9d201395faa4b61a96c8',
      'hex'
    );

    const prk = hkdfExtract(Buffer.alloc(0), ikm);
    expect(prk).toEqual(expectedPrk);
    const okm = hkdfExpand(prk, Buffer.alloc(0), 42);
    expect(okm.length).toBe(42);
    expect(okm).toEqual(expectedOkm);
  });

  test('RFC 7748 Section 6.1 X25519 known-answer test vector', () => {
    const x25519Pkcs8Prefix = Buffer.from('302e020100300506032b656e04220420', 'hex');
    const alicePrivRaw = Buffer.from('77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a', 'hex');
    const expectedAlicePub = Buffer.from('8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a', 'hex');
    const bobPubRaw = Buffer.from('de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f', 'hex');
    const expectedShared = Buffer.from('4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742', 'hex');

    const alicePrivObj = crypto.createPrivateKey({
      key: Buffer.concat([x25519Pkcs8Prefix, alicePrivRaw]),
      format: 'der',
      type: 'pkcs8',
    });
    const alicePubDer = crypto.createPublicKey(alicePrivObj).export({ type: 'spki', format: 'der' });
    expect(alicePubDer.subarray(alicePubDer.length - 32)).toEqual(expectedAlicePub);

    const shared = computeX25519SharedSecret(alicePrivObj, bobPubRaw);
    expect(shared).toEqual(expectedShared);
  });

  test('NIST SP 800-38D Test Case 16 (AES-256-GCM 96-bit IV, 64B PT, 20B AAD KAT)', () => {
    const key = Buffer.from('feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308', 'hex');
    const ivBase = Buffer.from('cafebabefacedbaddecaf888', 'hex');
    const pt = Buffer.from(
      'd9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72' +
      '1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39',
      'hex'
    );
    const aad = Buffer.from('feedfacedeadbeeffeedfacedeadbeefabaddad2', 'hex');
    const expectedCt = Buffer.from(
      '522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa' +
      '8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662',
      'hex'
    );
    const expectedTag = Buffer.from('76fc6ece0f4e1768cddf8853bb2d551b', 'hex');

    // seq=0 yields nonce === ivBase via RFC 8446 §5.3 XOR
    const enc = aes256GcmEncrypt({ key, ivBase, seq: 0n, plaintext: pt, aad });
    expect(enc.ciphertext).toEqual(expectedCt);
    expect(enc.tag).toEqual(expectedTag);

    const dec = aes256GcmDecrypt({
      key, ivBase, seq: 0n, ciphertext: expectedCt, tag: expectedTag, aad,
    });
    expect(dec).toEqual(pt);
  });

  test('X25519 agreement produces matching secrets and rejects all-zero shared secret (RFC 7748 §6.1)', () => {
    const a = generateEphemeralX25519();
    const b = generateEphemeralX25519();
    const ssA = computeX25519SharedSecret(a.privateKey, b.rawPublicKey);
    const ssB = computeX25519SharedSecret(b.privateKey, a.rawPublicKey);
    expect(ssA).toEqual(ssB);

    // All-zero X25519 peer public key yields all-zero shared secret (Node may throw or return 0^32)
    expect(() => computeX25519SharedSecret(a.privateKey, Buffer.alloc(32, 0))).toThrow();
  });

  test('deriveEpochSecrets() produces independent directional keys, IV bases, confirm keys & 8-byte key_fp', () => {
    const sharedSecret = Buffer.alloc(32, 0x55);
    const nonceI = Buffer.alloc(32, 0xaa);
    const nonceR = Buffer.alloc(32, 0xbb);
    const transcriptHash = crypto.createHash('sha256').update('demo-transcript').digest();

    const s1 = deriveEpochSecrets({ sharedSecret, nonceI, nonceR, transcriptHash });
    expect(s1.kI2R.length).toBe(32);
    expect(s1.kR2I.length).toBe(32);
    expect(s1.ivI2R.length).toBe(12);
    expect(s1.ivR2I.length).toBe(12);
    expect(s1.kcI2R.length).toBe(32);
    expect(s1.kcR2I.length).toBe(32);
    expect(s1.keyFp).toMatch(/^[0-9a-f]{16}$/);
    expect(s1.kI2R.equals(s1.kR2I)).toBe(false);
    expect(s1.ivI2R.equals(s1.ivR2I)).toBe(false);
    expect(Object.values(HKDF_LABELS)).toHaveLength(7);

    // Reject all-zero shared secret directly
    expect(() => deriveEpochSecrets({
      sharedSecret: Buffer.alloc(32, 0), nonceI, nonceR, transcriptHash,
    })).toThrow(/X25519_ZERO_SHARED_SECRET/);

    // Key confirmation MAC verification
    const macI = computeConfirmTag(s1.kcI2R, 'i2r', transcriptHash);
    expect(verifyConfirmTag(s1.kcI2R, 'i2r', transcriptHash, macI)).toBe(true);
    expect(verifyConfirmTag(s1.kcR2I, 'r2i', transcriptHash, macI)).toBe(false);
  });

  test('computeNonce() matches RFC 8446 §5.3 XOR layout', () => {
    const ivBase = Buffer.from('0102030405060708090a0b0c', 'hex');
    expect(computeNonce(ivBase, 0n)).toEqual(ivBase);
    expect(computeNonce(ivBase, 1n)).toEqual(Buffer.from('0102030405060708090a0b0d', 'hex'));
    expect(computeNonce(ivBase, 0x0102n)).toEqual(Buffer.from('0102030405060708090a0a0e', 'hex'));
  });

  test('AES-256-GCM (128-bit tag) encrypts/decrypts and rejects tampered AAD or ciphertext', () => {
    const key = Buffer.alloc(32, 0x42);
    const ivBase = Buffer.alloc(12, 0x13);
    const aad = buildCanonicalAad({
      sessionId: 'KRS-00000001', epoch: 1, direction: 0, senderId: 'dev-a', recipientId: 'dev-b', seq: 7n,
    });
    const pt = Buffer.from('hello end-to-end world', 'utf8');
    const enc = aes256GcmEncrypt({ key, ivBase, seq: 7n, plaintext: pt, aad });
    expect(enc.tag.length).toBe(16);

    const dec = aes256GcmDecrypt({
      key, ivBase, seq: 7n, ciphertext: enc.ciphertext, tag: enc.tag, aad,
    });
    expect(dec).toEqual(pt);

    // Tampered AAD must fail
    const badAad = buildCanonicalAad({
      sessionId: 'KRS-00000001', epoch: 1, direction: 0, senderId: 'dev-a', recipientId: 'dev-b', seq: 8n,
    });
    expect(() => aes256GcmDecrypt({
      key, ivBase, seq: 7n, ciphertext: enc.ciphertext, tag: enc.tag, aad: badAad,
    })).toThrow();
  });

  test('tampered ciphertext and tampered authentication tag are rejected without mutating replay state', async () => {
    const key = Buffer.alloc(32, 0x33);
    const ivBase = Buffer.alloc(12, 0x24);
    const aad = buildCanonicalAad({
      sessionId: 'KRS-TAMPER-01', epoch: 1, direction: 0, senderId: 'dev-a', recipientId: 'dev-b', seq: 5n,
    });
    const pt = Buffer.from('integrity-protected-payload', 'utf8');
    const enc = aes256GcmEncrypt({ key, ivBase, seq: 5n, plaintext: pt, aad });

    const alerts = [];
    const tracker = new RateLimitedAuthFailureTracker({
      windowMs: 10000,
      maxEventsPerWindow: 5,
      onAlert: (ev) => alerts.push(ev),
    });
    const rw = new ReplayWindow({ epoch: 1, failureTracker: tracker });

    // 1. Modified ciphertext with original tag
    const badCt = Buffer.from(enc.ciphertext);
    badCt[0] ^= 0x01;
    const r1 = await rw.receiveAndCommit(1, 5n, () => aes256GcmDecrypt({
      key, ivBase, seq: 5n, ciphertext: badCt, tag: enc.tag, aad,
    }));
    expect(r1).toEqual({ accepted: false, reason: 'auth_failed' });
    expect(rw.initialized).toBe(false);
    expect(tracker.totalFailures).toBe(1);

    // 2. Modified tag with original ciphertext
    const badTag = Buffer.from(enc.tag);
    badTag[badTag.length - 1] ^= 0x80;
    const r2 = await rw.receiveAndCommit(1, 5n, () => aes256GcmDecrypt({
      key, ivBase, seq: 5n, ciphertext: enc.ciphertext, tag: badTag, aad,
    }));
    expect(r2).toEqual({ accepted: false, reason: 'auth_failed' });
    expect(rw.initialized).toBe(false);
    expect(tracker.totalFailures).toBe(2);
    expect(alerts).toHaveLength(2);

    // 3. Original untampered envelope for seq 5 is still accepted (replay window was untouched)
    const ok = await rw.receiveAndCommit(1, 5n, () => aes256GcmDecrypt({
      key, ivBase, seq: 5n, ciphertext: enc.ciphertext, tag: enc.tag, aad,
    }));
    expect(ok.accepted).toBe(true);
    expect(ok.plaintext).toEqual(pt);
    expect(rw.initialized).toBe(true);
  });

  test('exact AES-CTR & GHASH block accounting + soft/hard caps + zeroization', () => {
    const maxUsage = computeGcmBlockUsage(65536, 512);
    expect(maxUsage.ctrInvocations).toBe(4097n);
    expect(maxUsage.ghashBlocks).toBe(4129n);

    expect(USAGE_POLICY.SOFT_MAX_MESSAGES).toBe(2n ** 20n);
    expect(USAGE_POLICY.HARD_MAX_MESSAGES).toBe(2n ** 22n);

    const sender = new DirectionalSenderState({
      key: Buffer.alloc(32, 0x77),
      ivBase: Buffer.alloc(12, 0x99),
      limits: {
        ...USAGE_POLICY,
        SOFT_MAX_MESSAGES: 2n,
        HARD_MAX_MESSAGES: 3n,
      },
    });
    const aad = buildCanonicalAad({
      sessionId: 'KRS-1', epoch: 1, direction: 0, senderId: 'a', recipientId: 'b', seq: 0n,
    });

    expect(sender.encrypt('m1', aad).rotationRecommended).toBe(false);
    expect(sender.encrypt('m2', aad).rotationRecommended).toBe(true);
    expect(sender.encrypt('m3', aad).rotationRecommended).toBe(true);
    expect(() => sender.encrypt('m4', aad)).toThrow(/USAGE_LIMIT_EXCEEDED/);

    sender.destroy();
    expect(sender.key.equals(Buffer.alloc(32, 0))).toBe(true);
    expect(() => sender.encrypt('m5', aad)).toThrow(/KEY_ZEROIZED/);
  });
});

describe('B-1.4 / B-1.6 Endpoint-only replayWindow.js', () => {
  test('W = 64 accepts out-of-order within window, rejects duplicates & seq_too_old, and ignores failed auth', async () => {
    expect(WINDOW_SIZE).toBe(64n);
    const alerts = [];
    const tracker = new RateLimitedAuthFailureTracker({
      windowMs: 10000,
      maxEventsPerWindow: 2,
      onAlert: (ev) => alerts.push(ev),
    });
    const rw = new ReplayWindow({ epoch: 1, failureTracker: tracker });

    // Failed auth with huge seq MUST NOT advance replay window
    for (let i = 0; i < 5; i += 1) {
      const fail = await rw.receiveAndCommit(1, 9999, async () => { throw new Error('bad tag'); });
      expect(fail.accepted).toBe(false);
      expect(fail.reason).toBe('auth_failed');
    }
    expect(rw.initialized).toBe(false);
    expect(alerts.length).toBe(2); // Rate-limited (3 suppressed)
    expect(tracker.suppressedInWindow).toBe(3);

    // Legitimate packets out of order
    expect((await rw.receiveAndCommit(1, 10, async () => 'p10')).accepted).toBe(true);
    expect((await rw.receiveAndCommit(1, 5, async () => 'p5')).accepted).toBe(true);
    expect((await rw.receiveAndCommit(1, 5, async () => 'p5-dup')).reason).toBe('replay_detected');

    // Move forward to 100 -> seq 36 is too old (diff = 64)
    expect((await rw.receiveAndCommit(1, 100, async () => 'p100')).accepted).toBe(true);
    expect((await rw.receiveAndCommit(1, 36, async () => 'p36')).reason).toBe('seq_too_old');
    expect((await rw.receiveAndCommit(1, 37, async () => 'p37')).accepted).toBe(true);
  });

  test('concurrent duplicate packets deliver at most once & epoch transition rejects in-flight old epoch', async () => {
    const rw = new ReplayWindow({ epoch: 1 });
    let gateRelease;
    const gate = new Promise((r) => { gateRelease = r; });

    const p1 = rw.receiveAndCommit(1, 7, async () => {
      await gate;
      return 'ok-1';
    });
    const p2 = rw.receiveAndCommit(1, 7, async () => {
      await gate;
      return 'ok-2';
    });
    gateRelease();

    const [r1, r2] = await Promise.all([p1, p2]);
    const acceptedCount = [r1, r2].filter((r) => r.accepted).length;
    expect(acceptedCount).toBe(1);
    expect([r1, r2].some((r) => r.reason === 'concurrent_replay_rejected')).toBe(true);

    // Epoch transition while a packet is decrypting invalidates commit in Phase 3
    let slowRelease;
    const slowGate = new Promise((r) => { slowRelease = r; });
    const oldInFlight = rw.receiveAndCommit(1, 8, async () => {
      await slowGate;
      return 'stale';
    });
    await rw.transitionToEpoch(2);
    slowRelease();
    const res = await oldInFlight;
    expect(res.accepted).toBe(false);
    expect(res.reason).toBe('epoch_mismatch');
  });
});
