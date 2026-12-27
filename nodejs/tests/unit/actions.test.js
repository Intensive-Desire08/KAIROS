'use strict';

const { ActionExecutor } = require('../../src/policy/actions');
const { Blocklist } = require('../../src/policy/blocklist');
const { RateLimiter } = require('../../src/policy/rateLimiter');
const { baseSessionContext } = require('../fixtures/testData');

function makeMockSessionManager(session = baseSessionContext) {
  const state = {
    ...session,
    keyEpoch: 1,
    status: 'active',
    pendingRotation: null,
    previousKey: null,
    rotationCount: session.rotationCount || 0,
  };
  return {
    getSession: jest.fn((id) => (id === state.sessionId ? state : null)),
    updateKey: jest.fn((_id, key) => { state.sessionKey = key; }),
    updateExpiry: jest.fn(),
    incrementRotationCount: jest.fn(() => { state.rotationCount += 1; }),
    terminateSession: jest.fn(() => { state.status = 'terminated'; }),
    terminateSessionsByIP: jest.fn(),
    terminateAllSessionsForDevice: jest.fn(),
  };
}

function makeExecutor(overrides = {}) {
  const sessionManager = overrides.sessionManager || makeMockSessionManager();
  const cryptoEngine = overrides.cryptoEngine || {
    hybridEncrypt: jest.fn(async (buf) => buf.toString('base64')),
  };
  const entropyPool = overrides.entropyPool || {
    getRandomBytes: jest.fn(async (n) => require('crypto').randomBytes(n)),
  };
  let executor;
  const webSocketServer = overrides.webSocketServer || {
    notifyDevice: jest.fn(async (deviceId, msg) => {
      if (executor && msg && msg.type === 'key_rotate_prepare') {
        executor.handlePrepareAck(deviceId, {
          session_id: msg.session_id,
          rotation_id: msg.rotation_id,
          epoch: msg.epoch,
          status: 'ok',
        });
      } else if (executor && msg && msg.type === 'key_rotate_commit') {
        executor.handleCommitAck(deviceId, {
          session_id: msg.session_id,
          rotation_id: msg.rotation_id,
          epoch: msg.epoch,
          status: 'ok',
        });
      }
      return true;
    }),
    sendError: jest.fn(async () => true),
  };
  const blocklist = overrides.blocklist || new Blocklist('/tmp/kairos_test_blocklist.json');
  const rateLimiter = overrides.rateLimiter || new RateLimiter();
  const logger = overrides.logger || { info: jest.fn(), warn: jest.fn(), error: jest.fn() };

  executor = new ActionExecutor({
    sessionManager,
    cryptoEngine,
    entropyPool,
    webSocketServer,
    deviceRegistry: overrides.deviceRegistry || { clearRegistration: jest.fn(), getPublicKey: jest.fn() },
    blocklist,
    rateLimiter,
    logger,
    rotationAckTimeoutMs: overrides.rotationAckTimeoutMs ?? 50,
    rotationMaxRetries: overrides.rotationMaxRetries ?? 0,
    rotationRetryDelayMs: overrides.rotationRetryDelayMs ?? 0,
  });
  return executor;
}

describe('rotateSessionKey()', () => {
  test('completes two-phase prepare/commit ACK for both devices', async () => {
    const executor = makeExecutor();
    const result = await executor.rotateSessionKey(baseSessionContext.sessionId);

    expect(result.success).toBe(true);
    expect(result.committed).toBe(true);
    expect(result.keyEpoch).toBe(2);
    expect(result.encryptedKeys.source).toBeDefined();
    expect(result.encryptedKeys.target).toBeDefined();
    // 2 prepare + 2 commit notifications
    expect(executor.webSocketServer.notifyDevice).toHaveBeenCalledTimes(4);
    expect(executor.sessionManager.updateKey).toHaveBeenCalled();
    expect(executor.sessionManager.incrementRotationCount).toHaveBeenCalled();
  });

  test('fails gracefully for an unknown session', async () => {
    const executor = makeExecutor();
    const result = await executor.rotateSessionKey('nonexistent_session');
    expect(result.success).toBe(false);
  });

  test('fails safely without updating key when WebSocket notification fails (D10)', async () => {
    const webSocketServer = {
      notifyDevice: jest.fn(async () => {
        throw new Error('socket closed');
      }),
    };
    const executor = makeExecutor({ webSocketServer });
    const result = await executor.rotateSessionKey(baseSessionContext.sessionId);
    expect(result.success).toBe(false);
    expect(result.committed).toBe(false);
    expect(result.error_code).toBe('WEBSOCKET_SEND_FAILED');
    expect(executor.sessionManager.updateKey).not.toHaveBeenCalled();
  });

  test('records rotation metrics, audit ledger, and enforces replay protection', async () => {
    const executor = makeExecutor();
    const result = await executor.rotateSessionKey(baseSessionContext.sessionId);
    expect(result.success).toBe(true);
    expect(executor.cryptoEngine.hybridEncrypt).toHaveBeenCalledWith(
      expect.any(Buffer),
      expect.anything(),
      expect.objectContaining({ suite: 'KAIROS-HYBRID-01', nonce: expect.any(String) })
    );
    const metrics = executor.getRotationMetrics();
    expect(metrics.count).toBe(1);
    expect(metrics.medianMs).toBeGreaterThanOrEqual(0);
    expect(executor.auditLedger.verify()).toEqual({ valid: true, length: 6 });
    expect(executor.verifyReplayNonce('abc123')).toBe(true);
    expect(executor.verifyReplayNonce('abc123')).toBe(false);
  });
});

describe('rateLimitClient()', () => {
  test('sets a rate limit for the session source device', () => {
    const executor = makeExecutor();
    const result = executor.rateLimitClient(baseSessionContext.sessionId, 50);
    expect(result.success).toBe(true);
    expect(result.deviceId).toBe(baseSessionContext.sourceDevice);
    expect(result.limit).toBe(50);
    expect(executor.rateLimiter.getLimit(baseSessionContext.sourceDevice).limit).toBe(50);
  });

  test('uses default limit when none specified', () => {
    const executor = makeExecutor();
    const result = executor.rateLimitClient(baseSessionContext.sessionId);
    expect(result.limit).toBe(100);
  });
});

describe('blockIP()', () => {
  const testBlocklistPath = '/tmp/kairos_test_blocklist_blockip.json';

  afterEach(() => {
    const fs = require('fs');
    try {
      fs.unlinkSync(testBlocklistPath);
    } catch (e) {
      /* ignore */
    }
  });

  test('adds the session source IP to the blocklist and terminates sessions', async () => {
    const blocklist = new Blocklist(testBlocklistPath);
    const executor = makeExecutor({ blocklist });
    const result = await executor.blockIP(baseSessionContext.sessionId, 7200);

    expect(result.success).toBe(true);
    expect(result.ip).toBe(baseSessionContext.sourceIP);
    expect(blocklist.isBlocked(baseSessionContext.sourceIP)).toBe(true);
    expect(executor.sessionManager.terminateSessionsByIP).toHaveBeenCalledWith(baseSessionContext.sourceIP);
  });

  test('skips duplicate block without re-terminating sessions', async () => {
    const blocklist = new Blocklist(testBlocklistPath);
    const executor = makeExecutor({ blocklist });
    await executor.blockIP(baseSessionContext.sessionId, 7200);
    executor.sessionManager.terminateSessionsByIP.mockClear();

    const result = await executor.blockIP(baseSessionContext.sessionId, 7200);
    expect(result.success).toBe(true);
    expect(executor.sessionManager.terminateSessionsByIP).not.toHaveBeenCalled();
  });
});

describe('forceReAuthentication()', () => {
  test('terminates the session and notifies both devices', async () => {
    const executor = makeExecutor();
    const result = await executor.forceReAuthentication(baseSessionContext.sessionId);
    expect(result.success).toBe(true);
    expect(executor.sessionManager.terminateSession).toHaveBeenCalledWith(baseSessionContext.sessionId);
    expect(executor.webSocketServer.notifyDevice).toHaveBeenCalledTimes(2);
  });
});

describe('alertAdmin() / alertAdminUrgent()', () => {
  test('alertAdmin returns an alertId and does not throw without a dashboard', async () => {
    const executor = makeExecutor({ webSocketServer: undefined });
    const result = await executor.alertAdmin(baseSessionContext.sessionId, 'test message');
    expect(result.success).toBe(true);
    expect(result.alertId).toBeDefined();
  });

  test('alertAdminUrgent logs with high severity', async () => {
    const logger = { info: jest.fn(), warn: jest.fn(), error: jest.fn() };
    const executor = makeExecutor({ logger });
    await executor.alertAdminUrgent(baseSessionContext.sessionId, 'urgent message');
    const warnCall = logger.warn.mock.calls.find((c) => c[0].includes('admin_alert'));
    expect(warnCall).toBeDefined();
    expect(JSON.parse(warnCall[0]).severity).toBe('high');
  });
});

describe('reduceKeyLifetime()', () => {
  test('updates session expiry', () => {
    const executor = makeExecutor();
    const result = executor.reduceKeyLifetime(baseSessionContext.sessionId, 30);
    expect(result.success).toBe(true);
    expect(executor.sessionManager.updateExpiry).toHaveBeenCalled();
  });
});

describe('fullSessionReset()', () => {
  const testBlocklistPath = '/tmp/kairos_test_blocklist_reset.json';
  afterEach(() => {
    const fs = require('fs');
    try {
      fs.unlinkSync(testBlocklistPath);
    } catch (e) {
      /* ignore */
    }
  });

  test('terminates all sessions for both devices and blocks both IPs', async () => {
    const blocklist = new Blocklist(testBlocklistPath);
    const executor = makeExecutor({ blocklist });
    const result = await executor.fullSessionReset(baseSessionContext.sessionId);

    expect(result.success).toBe(true);
    expect(executor.sessionManager.terminateAllSessionsForDevice).toHaveBeenCalledWith(
      baseSessionContext.sourceDevice
    );
    expect(executor.sessionManager.terminateAllSessionsForDevice).toHaveBeenCalledWith(
      baseSessionContext.targetDevice
    );
    expect(blocklist.isBlocked(baseSessionContext.sourceIP)).toBe(true);
    expect(blocklist.isBlocked(baseSessionContext.targetIP)).toBe(true);
  });
});
