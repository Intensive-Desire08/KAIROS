'use strict';

const { ActionExecutor } = require('../../src/policy/actions');
const { SessionManager } = require('../../src/sessions/manager');
const { SUITE_CLASSIC_01 } = require('../../src/crypto/classicProtocol');

function makeHarness({ onNotify } = {}) {
  const sm = new SessionManager({ maxLifetimeSeconds: 300 });
  const sent = [];
  const ws = {
    notifyDevice: jest.fn(async (id, msg) => {
      sent.push({ id, msg });
      if (onNotify) return onNotify(id, msg, exec, sm);
      return true;
    }),
    sendError: jest.fn(async () => true),
  };
  const cryptoSpy = {
    hybridEncrypt: jest.fn(() => { throw new Error('FORBIDDEN: hybridEncrypt must not be called in M5'); }),
    hybridDecrypt: jest.fn(() => { throw new Error('FORBIDDEN: hybridDecrypt must not be called in M5'); }),
  };
  const exec = new ActionExecutor({
    sessionManager: sm,
    cryptoEngine: cryptoSpy,
    entropyPool: { getRandomBytes: async (n) => require('crypto').randomBytes(n) },
    webSocketServer: ws,
    rotationAckTimeoutMs: 60,
    rotationMaxRetries: 1,
    rotationRetryDelayMs: 10,
  });
  sm.createSession({
    sessionId: 'KRS-M5-01',
    sourceDevice: 'DEV_A',
    targetDevice: 'DEV_B',
    status: 'active',
    handshakeState: 'ACTIVE',
  });
  return { sm, exec, ws, sent, cryptoSpy };
}

describe('M5 B-5.1: Endpoint-owned irrevocable D10 two-phase rotation', () => {
  test('completes PREPARING -> COMMIT_DECISION -> ENDPOINT_ACTIVATING -> COMPLETED with zero Gateway traffic keys', async () => {
    const fp = '0123456789abcdef';
    const { sm, exec, sent, cryptoSpy } = makeHarness({
      onNotify: (id, msg, ex) => {
        if (msg.type === 'key_rotate_trigger') {
          expect(msg.suite).toBe(SUITE_CLASSIC_01);
          expect(msg.encrypted_key).toBeUndefined();
          ex.handlePrepareAck(id, {
            session_id: msg.session_id,
            rotation_id: msg.rotation_id,
            epoch: msg.epoch,
            status: 'ok',
            key_fp: fp,
          });
        } else if (msg.type === 'key_rotate_commit') {
          ex.handleCommitAck(id, {
            session_id: msg.session_id,
            rotation_id: msg.rotation_id,
            epoch: msg.epoch,
            status: 'ok',
          });
        }
        return true;
      },
    });

    const res = await exec.rotateSessionKey('KRS-M5-01');
    expect(res.success).toBe(true);
    expect(res.committed).toBe(true);
    expect(res.state).toBe('COMPLETED');
    expect(res.keyEpoch).toBe(2);
    expect(res.keyFp).toBe(fp);
    expect(res.encryptedKeys).toBeUndefined();

    const s = sm.getSession('KRS-M5-01');
    expect(s.sessionKey).toBeUndefined();
    expect(s.previousKey).toBeUndefined();
    expect(s.committedEpoch).toBe(2);
    expect(s.keyFp).toBe(fp);
    expect(s.status).toBe('active');
    expect(sm.updateKey).toBeUndefined();
    expect(sent.some((e) => e.msg.type === 'key_rotate_trigger')).toBe(true);
    expect(sent.some((e) => e.msg.type === 'key_rotate_commit')).toBe(true);
  });

  test('aborts safely in PREPARING on public key_fp mismatch and preserves epoch 1', async () => {
    const { sm, exec, sent } = makeHarness({
      onNotify: (id, msg, ex) => {
        if (msg.type === 'key_rotate_trigger') {
          ex.handlePrepareAck(id, {
            session_id: msg.session_id,
            rotation_id: msg.rotation_id,
            epoch: msg.epoch,
            status: 'ok',
            key_fp: id === 'DEV_A' ? 'aaaaaaaaaaaaaaaa' : 'bbbbbbbbbbbbbbbb',
          });
        }
        return true;
      },
    });

    const res = await exec.rotateSessionKey('KRS-M5-01');
    expect(res.success).toBe(false);
    expect(res.committed).toBe(false);
    expect(res.error_code).toBe('KEY_FP_MISMATCH');
    expect(sm.getSession('KRS-M5-01').committedEpoch).toBe(1);
    expect(sm.getSession('KRS-M5-01').status).toBe('active');
    expect(sent.some((e) => e.msg.type === 'key_rotate_abort' && e.msg.reason === 'key_fp_mismatch')).toBe(true);
  });

  test('COMMIT_INCOMPLETE is irrevocable: terminates permanently, tombstones sessionId, sends zeroization notice', async () => {
    const fp = 'fedcba9876543210';
    const { sm, exec, sent } = makeHarness({
      onNotify: (id, msg, ex) => {
        if (msg.type === 'key_rotate_trigger') {
          ex.handlePrepareAck(id, {
            session_id: msg.session_id,
            rotation_id: msg.rotation_id,
            epoch: msg.epoch,
            status: 'ok',
            key_fp: fp,
          });
        } else if (msg.type === 'key_rotate_commit' && id === 'DEV_A') {
          ex.handleCommitAck(id, {
            session_id: msg.session_id,
            rotation_id: msg.rotation_id,
            epoch: msg.epoch,
            status: 'ok',
          });
        }
        return true;
      },
    });

    const res = await exec.rotateSessionKey('KRS-M5-01');
    expect(res.success).toBe(false);
    expect(res.committed).toBe(true);
    expect(res.commitIrrevocable).toBe(true);
    expect(res.state).toBe('COMMIT_INCOMPLETE');
    expect(res.terminated).toBe(true);
    expect(res.tombstoned).toBe(true);
    expect(sm.isTombstoned('KRS-M5-01')).toBe(true);
    expect(sm.getSession('KRS-M5-01')).toBeNull();
    expect(sent.filter((e) => e.msg.type === 'session_terminated_rotation_failed')).toHaveLength(2);

    // Tombstoned session rejects late ACKs and cannot be revived
    expect(exec.handleCommitAck('DEV_B', {
      session_id: 'KRS-M5-01', rotation_id: res.rotationId, epoch: 2, status: 'ok',
    }).reason).toBe('session_permanently_terminated');
  });

  test('revocation takes precedence during ENDPOINT_ACTIVATING', async () => {
    const { sm, exec } = makeHarness({
      onNotify: (id, msg, ex, sMgr) => {
        if (msg.type === 'key_rotate_trigger') {
          ex.handlePrepareAck(id, {
            session_id: msg.session_id,
            rotation_id: msg.rotation_id,
            epoch: msg.epoch,
            status: 'ok',
            key_fp: '1122334455667788',
          });
        } else if (msg.type === 'key_rotate_commit' && id === 'DEV_A') {
          sMgr.terminateSession('KRS-M5-01');
        }
        return true;
      },
    });

    const res = await exec.rotateSessionKey('KRS-M5-01');
    expect(res.success).toBe(false);
    expect(res.commitIrrevocable).toBe(true);
    expect(sm.isTombstoned('KRS-M5-01')).toBe(true);
  });
});
