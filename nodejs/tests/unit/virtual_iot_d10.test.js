'use strict';

/**
 * VirtualIoTSim D10 client-side protocol handlers (migrated to KAIROS-CLASSIC-01 in B-6.2).
 * Zero legacy hybridEncrypt/hybridDecrypt calls remain.
 */

const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');

const { DeviceStore, VirtualIoTSimulator } = require('../../../scripts/virtual_iot_sim');
const { EndpointSession } = require('../../../scripts/lib/endpointSession');

function makeTempFile(name) {
  return path.join(os.tmpdir(), `kairos_${name}_${Date.now()}_${crypto.randomBytes(3).toString('hex')}.json`);
}

describe('VirtualIoTSim D10 client-side protocol handlers (KAIROS-CLASSIC-01)', () => {
  test('EndpointSession prepare -> commit -> abort -> zeroize lifecycle without leaking raw keys', () => {
    const storePathA = makeTempFile('vis_m6_a');
    const storePathB = makeTempFile('vis_m6_b');
    try {
      const storeA = new DeviceStore(storePathA);
      const storeB = new DeviceStore(storePathB);
      const devA = storeA.create('DevA', 'sensor', 'DEV_A');
      const devB = storeB.create('DevB', 'sensor', 'DEV_B');

      const esA = new EndpointSession({
        sessionId: 'KRS-1', deviceId: 'DEV_A', peerId: 'DEV_B',
        ed25519PrivateKey: devA.privateKey, ed25519PublicKey: devA.publicKey, peerEd25519PublicKey: devB.publicKey,
      });
      const esB = new EndpointSession({
        sessionId: 'KRS-1', deviceId: 'DEV_B', peerId: 'DEV_A',
        ed25519PrivateKey: devB.privateKey, ed25519PublicKey: devB.publicKey, peerEd25519PublicKey: devA.publicKey,
      });

      // Epoch 1 handshake
      const i1 = esA.startHandshake({ epoch: 1 });
      const r1 = esB.handleHandshakeInit(i1, devA.publicKey);
      const c1 = esA.handleHandshakeResponse(r1, devB.publicKey);
      expect(esA.state).toBe('CONFIRM_SENT'); // Initiator NOT active yet!
      const rd1 = esB.handleHandshakeConfirm(c1);
      expect(esB.state).toBe('ACTIVE'); // Responder active after confirm_I + ready
      esA.handleHandshakeReady(rd1);
      expect(esA.state).toBe('ACTIVE'); // Initiator active only after confirm_R

      const oldKeyRef = esA.recvKey;

      // D10 Rotation ROT-1 -> epoch 2
      const i2 = esA.startHandshake({ epoch: 2, rotationId: 'ROT-1' });
      const r2 = esB.handleHandshakeInit(i2, devA.publicKey);
      const c2 = esA.handleHandshakeResponse(r2, devB.publicKey);
      const rd2 = esB.handleHandshakeConfirm(c2);
      const stA = esA.handleHandshakeReady(rd2);
      expect(stA.staged).toBe(true);
      expect(esA.activeEpoch).toBe(1); // Still epoch 1 until commit!

      expect(esA.activateStagedEpoch('ROT-1', 2).ok).toBe(true);
      expect(esB.activateStagedEpoch('ROT-1', 2).ok).toBe(true);
      expect(oldKeyRef.equals(Buffer.alloc(32, 0))).toBe(true); // Old key zeroized!
      expect(esA.activeEpoch).toBe(2);
      expect(esB.activeEpoch).toBe(2);

      // Duplicate commit is idempotent
      expect(esA.activateStagedEpoch('ROT-1', 2)).toEqual({ ok: true, duplicate: true });

      // Abort discards staged ROT-2 and keeps epoch 2
      const i3 = esA.startHandshake({ epoch: 3, rotationId: 'ROT-2' });
      esB.handleHandshakeInit(i3, devA.publicKey);
      esA.abortPendingRotation('ROT-2');
      esB.abortPendingRotation('ROT-2');
      expect(esA.pendingHandshake).toBeNull();
      expect(esA.activeEpoch).toBe(2);

      // ZeroizeAll wipes active keys on permanent termination
      const ep2KeyRef = esA.recvKey;
      esA.zeroizeAll();
      expect(ep2KeyRef.equals(Buffer.alloc(32, 0))).toBe(true);
      expect(esA.state).toBe('TERMINATED');
    } finally {
      for (const f of [storePathA, storePathB]) if (fs.existsSync(f)) fs.unlinkSync(f);
    }
  });
});
