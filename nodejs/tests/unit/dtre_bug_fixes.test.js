'use strict';

const fs = require('fs');
const os = require('os');
const path = require('path');

const { evaluate } = require('../../src/policy/engine');
const thresholds = require('../../src/policy/thresholds');
const { executeAction, Blocklist, RateLimiter } = require('../../src/policy');
const { ActionExecutor } = require('../../src/policy/actions');
const { GatewayPipeline } = require('../../src/gateway/pipeline');
const { baseSessionContext } = require('../fixtures/testData');

beforeAll(() => {
  thresholds.reload(path.join(__dirname, '..', '..', 'config', 'config.json'));
});

function makeTmpBlocklist() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'kairos-dtre-fix-'));
  const file = path.join(dir, 'blocklist.json');
  return {
    dir,
    blocklist: new Blocklist(file),
    cleanup: () => fs.rmSync(dir, { recursive: true, force: true }),
  };
}

describe('DTRE bug fix regressions', () => {
  test('Bug 1: block_ip succeeds after force_re_auth terminates the session on red + label', async () => {
    const tmp = makeTmpBlocklist();
    try {
      const state = { ...baseSessionContext, status: 'active' };
      const sessionManager = {
        isRotating: jest.fn(() => false),
        getSession: jest.fn((id) => (id === state.sessionId && state.status === 'active' ? state : null)),
        terminateSession: jest.fn(() => { state.status = 'terminated'; }),
        terminateSessionsByIP: jest.fn(),
        terminateAllSessionsForDevice: jest.fn(),
        updateExpiry: jest.fn(),
      };
      const mlClient = {
        analyze: jest.fn(async () => ({
          threat_score: 0.80,
          level: 'red',
          confidence: 0.9,
          attack_label: 'DOS',
          fallback: false,
          degraded: false,
        })),
        getStatus: () => ({}),
      };
      const pipeline = new GatewayPipeline({
        sessionManager,
        blocklist: tmp.blocklist,
        rateLimiter: new RateLimiter(),
        mlClient,
      });
      pipeline.actionExecutor.rotateSessionKey = jest.fn(async () => ({ success: true }));

      const out = await pipeline.processTraffic({
        sessionId: state.sessionId,
        source: state.sourceDevice,
        target: state.targetDevice,
        sourceIP: state.sourceIP,
      });

      const reauthRes = out.results.find((r) => r.type === 'force_re_auth');
      const blockRes = out.results.find((r) => r.type === 'block_ip');
      expect(reauthRes.success).toBe(true);
      expect(blockRes.success).toBe(true);
      expect(tmp.blocklist.isBlocked(state.sourceIP)).toBe(true);
      expect(tmp.blocklist.getEntry(state.sourceIP).reason).toBe('dos_detected');
      expect(out.allowed).toBe(false);
    } finally {
      tmp.cleanup();
    }
  });

  test('Bug 2: evaluate() rejects non-finite threat_score values (NaN, Infinity, -Infinity)', () => {
    for (const badScore of [NaN, Infinity, -Infinity]) {
      expect(() =>
        evaluate(
          { threat_score: badScore, level: 'red', confidence: 0.9, attack_label: null },
          baseSessionContext
        )
      ).toThrow();
    }
  });

  test('Bug 3: rate_limit uses config.action_parameters.rate_limit_default', () => {
    const spy = jest.spyOn(thresholds, 'getActionParameters').mockReturnValue({
      ...thresholds.getActionParameters(),
      rate_limit_default: 42,
    });
    try {
      const actions = evaluate(
        { threat_score: 0.80, level: 'red', confidence: 0.9, attack_label: null },
        baseSessionContext
      );
      const rateLimit = actions.find((a) => a.type === 'rate_limit');
      expect(rateLimit).toBeDefined();
      expect(rateLimit.limit).toBe(42);
    } finally {
      spy.mockRestore();
    }
  });

  test('Bug 4: block_ip records the real attack label/reason instead of hardcoded dos_detected', async () => {
    const tmp = makeTmpBlocklist();
    try {
      const state = { ...baseSessionContext, status: 'active' };
      const sessionManager = {
        getSession: jest.fn((id) => (id === state.sessionId ? state : null)),
        terminateSessionsByIP: jest.fn(),
      };
      const executor = new ActionExecutor({
        sessionManager,
        blocklist: tmp.blocklist,
        logger: { info: jest.fn(), warn: jest.fn(), error: jest.fn() },
      });

      await executeAction(executor, {
        type: 'block_ip',
        sessionId: state.sessionId,
        reason: 'port_scan_detected',
        ip: state.sourceIP,
      });

      expect(tmp.blocklist.getEntry(state.sourceIP).reason).toBe('port_scan_detected');
    } finally {
      tmp.cleanup();
    }
  });

  test('Bug 5a: lock_account reports success: false when skipped/unimplemented', async () => {
    const result = await executeAction({}, { type: 'lock_account', sessionId: baseSessionContext.sessionId });
    expect(result.success).toBe(false);
    expect(result.skipped).toBe(true);
  });

  test('Bug 5b: enableVerboseLogging reports success: false when sessionManager.setLogLevel is absent', () => {
    const executor = new ActionExecutor({
      sessionManager: { getSession: jest.fn() },
      logger: { info: jest.fn(), warn: jest.fn(), error: jest.fn() },
    });
    const res = executor.enableVerboseLogging(baseSessionContext.sessionId);
    expect(res.success).toBe(false);
    expect(res.skipped).toBe(true);
  });

  test('Bug 5c: fullSessionReset reports success: false when a sub-operation throws', async () => {
    const tmp = makeTmpBlocklist();
    try {
      const state = { ...baseSessionContext, status: 'active' };
      const executor = new ActionExecutor({
        sessionManager: {
          getSession: jest.fn((id) => (id === state.sessionId ? state : null)),
          terminateAllSessionsForDevice: jest.fn(() => {
            throw new Error('terminate boom');
          }),
        },
        blocklist: tmp.blocklist,
        deviceRegistry: { clearRegistration: jest.fn() },
        logger: { info: jest.fn(), warn: jest.fn(), error: jest.fn() },
      });

      const res = await executor.fullSessionReset(state.sessionId);
      expect(res.success).toBe(false);
      expect(res.errors && res.errors.length).toBeGreaterThan(0);
    } finally {
      tmp.cleanup();
    }
  });
});
