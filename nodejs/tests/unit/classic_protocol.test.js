'use strict';

const crypto = require('crypto');
const {
  SUITE_CLASSIC_01,
  lp,
  uint64be,
  validateDeviceId,
  encodeSuites,
  extractRawPublicKey,
  buildCanonicalTranscript,
  computeTranscriptHash,
  buildSigInputInit,
  buildSigInputResp,
  verifyEd25519Signature,
  buildCanonicalAad,
  makePairKey,
} = require('../../src/crypto/classicProtocol');

describe('B-1.1 / B-1.6 Gateway-safe classicProtocol.js', () => {
  test('lp() produces exact uint16be length prefix + bytes', () => {
    const out = lp('KAIROS');
    expect(out.subarray(0, 2)).toEqual(Buffer.from([0x00, 0x06]));
    expect(out.subarray(2).toString('ascii')).toBe('KAIROS');
  });

  test('uint64be() encodes big-endian 64-bit unsigned integer', () => {
    expect(uint64be(1)).toEqual(Buffer.from('0000000000000001', 'hex'));
    expect(() => uint64be(-1)).toThrow();
  });

  test('validateDeviceId() enforces strict ASCII charset without case-folding', () => {
    expect(validateDeviceId('Sensor_A:01.edge-2').toString('ascii')).toBe('Sensor_A:01.edge-2');
    expect(() => validateDeviceId('')).toThrow();
    expect(() => validateDeviceId('dev a')).toThrow();
    expect(() => validateDeviceId('dev/a')).toThrow();
    expect(() => validateDeviceId('a'.repeat(65))).toThrow();
    expect(() => validateDeviceId('café')).toThrow();
  });

  test('encodeSuites() enforces sorted, deduplicated binary encoding (no CSV)', () => {
    const encoded = encodeSuites(['KAIROS-CLASSIC-01', 'KAIROS-HYBRID-01']);
    expect(encoded.readUInt16BE(0)).toBe(2);
    expect(() => encodeSuites([])).toThrow();
    expect(() => encodeSuites(['KAIROS-HYBRID-01', 'KAIROS-CLASSIC-01'])).toThrow(/sorted/);
    expect(() => encodeSuites(['KAIROS-CLASSIC-01', 'KAIROS-CLASSIC-01'])).toThrow(/duplicate/);
    expect(() => encodeSuites(Array.from({ length: 9 }, (_, i) => `S${i}`))).toThrow(/outside bounds/);
  });

  test('extractRawPublicKey() returns identical 32-byte raw key from SPKI PEM and raw Buffer', () => {
    const { publicKey } = crypto.generateKeyPairSync('ed25519', {
      publicKeyEncoding: { type: 'spki', format: 'pem' },
      privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    });
    const raw = extractRawPublicKey(publicKey, 'ed25519');
    expect(raw.length).toBe(32);
    expect(extractRawPublicKey(raw, 'ed25519')).toEqual(raw);
  });

  test('canonical transcript & Ed25519 signature inputs verify and bind rotation_id for epoch >= 2', () => {
    const devI = crypto.generateKeyPairSync('ed25519');
    const devR = crypto.generateKeyPairSync('ed25519');
    const ephI = crypto.generateKeyPairSync('x25519');
    const ephR = crypto.generateKeyPairSync('x25519');

    const pkEdI = devI.publicKey.export({ type: 'spki', format: 'pem' });
    const pkEdR = devR.publicKey.export({ type: 'spki', format: 'pem' });
    const ephPkI = extractRawPublicKey(ephI.publicKey.export({ type: 'spki', format: 'der' }), 'x25519');
    const ephPkR = extractRawPublicKey(ephR.publicKey.export({ type: 'spki', format: 'der' }), 'x25519');
    const nonceI = Buffer.alloc(32, 0xaa);
    const nonceR = Buffer.alloc(32, 0xbb);

    const base = {
      suite: SUITE_CLASSIC_01,
      offeredSuites: [SUITE_CLASSIC_01],
      sessionId: 'KRS-00000001',
      epoch: 1,
      initiatorId: 'dev-alpha',
      responderId: 'dev-beta',
      pkEdI,
      pkEdR,
      ephPkI,
      ephPkR,
      nonceI,
      nonceR,
    };

    const transcript1 = buildCanonicalTranscript(base);
    const hash1 = computeTranscriptHash(transcript1);
    expect(hash1.length).toBe(32);

    // Epoch 1 rejects rotation_id; epoch 2 requires rotation_id
    expect(() => buildCanonicalTranscript({ ...base, rotationId: 'ROT-1' })).toThrow(/epoch 1/);
    expect(() => buildCanonicalTranscript({ ...base, epoch: 2 })).toThrow(/rotation_id is required/);
    const hash2 = computeTranscriptHash(buildCanonicalTranscript({ ...base, epoch: 2, rotationId: 'ROT-abc' }));
    expect(hash2.equals(hash1)).toBe(false);

    // Init & responder signature inputs verify and reject tampering
    const sigInputInit = buildSigInputInit({
      suite: base.suite,
      offeredSuites: base.offeredSuites,
      sessionId: base.sessionId,
      epoch: 1,
      initiatorId: base.initiatorId,
      responderId: base.responderId,
      pkEdI,
      ephPkI,
      nonceI,
    });
    const sigI = crypto.sign(null, sigInputInit, devI.privateKey);
    expect(verifyEd25519Signature(pkEdI, sigInputInit, sigI)).toBe(true);
    expect(verifyEd25519Signature(pkEdR, sigInputInit, sigI)).toBe(false);

    const sigInputResp = buildSigInputResp(hash1);
    const sigR = crypto.sign(null, sigInputResp, devR.privateKey);
    expect(verifyEd25519Signature(pkEdR, sigInputResp, sigR)).toBe(true);
    const tampered = Buffer.from(sigR);
    tampered[0] ^= 0xff;
    expect(verifyEd25519Signature(pkEdR, sigInputResp, tampered)).toBe(false);
  });

  test('buildCanonicalAad() and makePairKey() enforce deterministic ordering & bounds', () => {
    const aad = buildCanonicalAad({
      sessionId: 'KRS-00000001',
      epoch: 1,
      direction: 0,
      senderId: 'dev-a',
      recipientId: 'dev-b',
      seq: 42n,
    });
    expect(aad.length).toBeGreaterThan(0);
    expect(aad.length).toBeLessThanOrEqual(512);
    expect(() => buildCanonicalAad({
      sessionId: 'KRS-1', epoch: 1, direction: 2, senderId: 'a', recipientId: 'b', seq: 0,
    })).toThrow(/direction/);

    expect(makePairKey('dev-b', 'dev-a')).toBe('dev-a\0dev-b');
    expect(makePairKey('dev-a', 'dev-b')).toBe('dev-a\0dev-b');
    expect(() => makePairKey('dev-a', 'dev-a')).toThrow(/distinct/);
  });
});
