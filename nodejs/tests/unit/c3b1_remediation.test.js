'use strict';

/**
 * Phase C / C3-B1 — Endpoint Rotation & Handshake Safety Regression Tests
 * Covers:
 * - C3-B-01: Reject reused lastAbortedRotationId / lastCommittedRotationId
 * - C3-B-02: Duplicate handshake_confirm on staged D10 rotation does not zeroize it
 * - C3-B-03: Validate supplied key_fp format & equality in handshake_ready
 */

const crypto = require('crypto');
const { EndpointSession } = require('../../../scripts/lib/endpointSession');

function makeEd25519() {
  return crypto.generateKeyPairSync('ed25519', {
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });
}

function makePair(sessionId = 'KRS-C3B1') {
  const kA = makeEd25519();
  const kB = makeEd25519();
  const esA = new EndpointSession({
    sessionId,
    deviceId: 'DEV_A',
    peerId: 'DEV_B',
    ed25519PrivateKey: kA.privateKey,
    ed25519PublicKey: kA.publicKey,
    peerEd25519PublicKey: kB.publicKey,
  });
  const esB = new EndpointSession({
    sessionId,
    deviceId: 'DEV_B',
    peerId: 'DEV_A',
    ed25519PrivateKey: kB.privateKey,
    ed25519PublicKey: kB.publicKey,
    peerEd25519PublicKey: kA.publicKey,
  });
  return { kA, kB, esA, esB };
}

function activateEpoch1(esA, esB) {
  const i = esA.startHandshake({ epoch: 1 });
  const r = esB.handleHandshakeInit(i);
  const c = esA.handleHandshakeResponse(r);
  const rd = esB.handleHandshakeConfirm(c);
  esA.handleHandshakeReady(rd);
}

describe('C3-B-01: Reject reused rotation IDs in handleHandshakeInit()', () => {
  test('rejects lastAbortedRotationId and lastCommittedRotationId, accepts fresh rotation ID', () => {
    const { kA, esA, esB } = makePair();
    activateEpoch1(esA, esB);
    const activeFp1 = esB.activeKeyFp;

    // Abort ROT-ABORT-1
    const iAbort = esA.startHandshake({ epoch: 2, rotationId: 'ROT-ABORT-1' });
    esB.handleHandshakeInit(iAbort);
    esB.abortPendingRotation('ROT-ABORT-1');
    esA.abortPendingRotation('ROT-ABORT-1');

    // Reusing ROT-ABORT-1 must fail without mutating state
    const reuseAborted = new EndpointSession({
      sessionId: 'KRS-C3B1',
      deviceId: 'DEV_A',
      peerId: 'DEV_B',
      ed25519PrivateKey: kA.privateKey,
      ed25519PublicKey: kA.publicKey,
    }).startHandshake({ epoch: 2, rotationId: 'ROT-ABORT-1' });
    expect(() => esB.handleHandshakeInit(reuseAborted)).toThrow(/rotation_id_reused/);
    expect(esB.activeEpoch).toBe(1);
    expect(esB.activeKeyFp).toBe(activeFp1);
    expect(esB.pendingHandshake).toBeNull();

    // Fresh rotation ID succeeds and commits epoch 2
    const i2 = esA.startHandshake({ epoch: 2, rotationId: 'ROT-COMMIT-2' });
    const r2 = esB.handleHandshakeInit(i2);
    const c2 = esA.handleHandshakeResponse(r2);
    const rd2 = esB.handleHandshakeConfirm(c2);
    esA.handleHandshakeReady(rd2);
    expect(esA.activateStagedEpoch('ROT-COMMIT-2', 2).ok).toBe(true);
    expect(esB.activateStagedEpoch('ROT-COMMIT-2', 2).ok).toBe(true);
    const activeFp2 = esB.activeKeyFp;

    // Reusing ROT-COMMIT-2 for epoch 3 must fail without mutating state
    const reuseCommitted = new EndpointSession({
      sessionId: 'KRS-C3B1',
      deviceId: 'DEV_A',
      peerId: 'DEV_B',
      ed25519PrivateKey: kA.privateKey,
      ed25519PublicKey: kA.publicKey,
    }).startHandshake({ epoch: 3, rotationId: 'ROT-COMMIT-2' });
    expect(() => esB.handleHandshakeInit(reuseCommitted)).toThrow(/rotation_id_reused/);
    expect(esB.activeEpoch).toBe(2);
    expect(esB.activeKeyFp).toBe(activeFp2);
    expect(esB.pendingHandshake).toBeNull();
  });
});

describe('C3-B-02: Duplicate handshake_confirm does not destroy staged D10 rotation', () => {
  test('rejects duplicate confirm as already_staged while preserving staged keys and fingerprint', () => {
    const { esA, esB } = makePair('KRS-C3B2');
    activateEpoch1(esA, esB);

    const i2 = esA.startHandshake({ epoch: 2, rotationId: 'ROT-DUP-OK' });
    const r2 = esB.handleHandshakeInit(i2);
    const c2 = esA.handleHandshakeResponse(r2);
    esB.handleHandshakeConfirm(c2);

    const stagedRef = esB.pendingHandshake;
    const stagedFp = stagedRef.keyFp;
    const stagedRecvKeyCopy = Buffer.from(stagedRef.stagedRecvKey);
    expect(stagedRef.staged).toBe(true);

    // Duplicate confirm must throw already_staged WITHOUT zeroizing pendingHandshake
    expect(() => esB.handleHandshakeConfirm(c2)).toThrow(/already_staged/);
    expect(esB.pendingHandshake).toBe(stagedRef);
    expect(esB.pendingHandshake.keyFp).toBe(stagedFp);
    expect(esB.pendingHandshake.stagedRecvKey.equals(stagedRecvKeyCopy)).toBe(true);
    expect(esB.activeEpoch).toBe(1);
  });

  test('genuinely invalid first-time confirm still zeroizes and clears pendingHandshake', () => {
    const { esA, esB } = makePair('KRS-C3B2-BAD');
    activateEpoch1(esA, esB);

    const i2 = esA.startHandshake({ epoch: 2, rotationId: 'ROT-BAD-INIT' });
    const r2 = esB.handleHandshakeInit(i2);
    const c2 = esA.handleHandshakeResponse(r2);
    const stagedRef = esB.pendingHandshake;
    const stagedRecvRef = stagedRef.stagedRecvKey;

    const badConfirm = { ...c2, confirm_i: Buffer.alloc(32, 0xff).toString('base64') };
    expect(() => esB.handleHandshakeConfirm(badConfirm)).toThrow(/invalid_initiator_confirmation/);
    expect(esB.pendingHandshake).toBeNull();
    expect(stagedRecvRef.equals(Buffer.alloc(32, 0))).toBe(true);
  });
});

describe('C3-B-03: Validate supplied key_fp in handleHandshakeReady()', () => {
  test('rejects mismatched or malformed key_fp without mutating state; allows matching or omitted key_fp', () => {
    const { esA, esB } = makePair('KRS-C3B3');
    const i = esA.startHandshake({ epoch: 1 });
    const r = esB.handleHandshakeInit(i);
    const c = esA.handleHandshakeResponse(r);
    const rd = esB.handleHandshakeConfirm(c);
    expect(esA.state).toBe('CONFIRM_SENT');

    expect(() => esA.handleHandshakeReady({ ...rd, key_fp: 'ffffffffffffffff' })).toThrow(/key_fp_mismatch/);
    expect(esA.state).toBe('CONFIRM_SENT');
    expect(esA.activeEpoch).toBe(0);

    expect(() => esA.handleHandshakeReady({ ...rd, key_fp: 'not-hex' })).toThrow(/invalid_key_fp/);
    expect(esA.state).toBe('CONFIRM_SENT');

    // Uppercase valid matching fingerprint succeeds
    expect(esA.handleHandshakeReady({ ...rd, key_fp: rd.key_fp.toUpperCase() }).active).toBe(true);
    expect(esA.state).toBe('ACTIVE');

    // Omitted key_fp compatibility on fresh session
    const p2 = makePair('KRS-C3B3-OMIT');
    const i2 = p2.esA.startHandshake({ epoch: 1 });
    const r2 = p2.esB.handleHandshakeInit(i2);
    const c2 = p2.esA.handleHandshakeResponse(r2);
    const rd2 = p2.esB.handleHandshakeConfirm(c2);
    delete rd2.key_fp;
    expect(p2.esA.handleHandshakeReady(rd2).active).toBe(true);
    expect(p2.esA.state).toBe('ACTIVE');
  });
});
