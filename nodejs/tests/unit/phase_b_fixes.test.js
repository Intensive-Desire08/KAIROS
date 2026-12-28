'use strict';

const crypto = require('crypto');
const http = require('http');
const fs = require('fs');
const os = require('os');
const path = require('path');

const { FeatureExtractor } = require('../../src/monitoring/featureExtractor');
const { GatewayPipeline } = require('../../src/gateway/pipeline');
const { MLClient } = require('../../src/ml/client');
const { ActionExecutor } = require('../../src/policy/actions');
const { Blocklist } = require('../../src/policy/blocklist');
const { RateLimiter } = require('../../src/policy/rateLimiter');
const { SessionManager } = require('../../src/sessions/manager');
const { CryptoEngine } = require('../../src/crypto/cryptoEngine');
const { GatewayEventBus } = require('../../src/events/eventBus');

function startMockServer(handler) {
  return new Promise((resolve) => {
    const server = http.createServer(handler);
    server.listen(0, '127.0.0.1', () => {
      resolve({ server, url: `http://127.0.0.1:${server.address().port}` });
    });
  });
}

function closeServer(server) {
  return new Promise((resolve) => server.close(resolve));
}

describe('Phase B fixes (D2, D4, D8)', () => {
  describe('D2: FeatureExtractor warmup & GatewayPipeline behavior', () => {
    test('first packet is marked warmup with packet_rate=0 and does not invoke ML', async () => {
      const fe = new FeatureExtractor();
      const mlAnalyze = jest.fn(async () => ({
        threat_score: 0.95,
        level: 'red',
        confidence: 0.9,
        attack_label: null,
        fallback: false,
      }));
      const eventBus = new GatewayEventBus({ printToConsole: false });
      const pipe = new GatewayPipeline({
        featureExtractor: fe,
        mlClient: { analyze: mlAnalyze },
        eventBus,
        blocklist: new Blocklist(path.join(os.tmpdir(), `kairos_d2_${Date.now()}.json`)),
      });

      const r1 = await pipe.processTraffic({
        sessionId: 'S-WARMUP',
        source: 'devA',
        target: 'devB',
        byteLength: 100,
        timestamp: 1000,
      });

      expect(r1.allowed).toBe(true);
      expect(r1.warmup).toBe(true);
      expect(r1.threat.warmup).toBe(true);
      expect(r1.threat.level).toBe('warmup');
      expect(r1.actions).toEqual([]);
      expect(mlAnalyze).not.toHaveBeenCalled();

      const extracted1 = fe.extract({ sessionId: 'S-WARMUP', dataLength: 100, timestamp: 1000 });
      expect(extracted1.packet_rate).toBe(0);
      expect(extracted1.session_duration).toBe(0);
      expect(fe.isWarmup('S-WARMUP')).toBe(true);
      expect(pipe.auditLedger.getEntries().some((e) => e.action === 'feature_warmup')).toBe(true);
      expect(eventBus.getRecent({ sessionId: 'S-WARMUP' }).some((e) => e.event === 'FEATURE_WARMUP')).toBe(true);

      // Second packet exits warmup and produces meaningful rate (2 packets / 1.0s = 2 pps)
      mlAnalyze.mockImplementationOnce(async () => ({
        threat_score: 0.05,
        level: 'green',
        confidence: 0.9,
        attack_label: null,
        fallback: false,
      }));
      const r2 = await pipe.processTraffic({
        sessionId: 'S-WARMUP',
        source: 'devA',
        target: 'devB',
        byteLength: 120,
        timestamp: 2000,
      });

      expect(fe.isWarmup('S-WARMUP')).toBe(false);
      expect(r2.warmup).toBeUndefined();
      expect(mlAnalyze).toHaveBeenCalledTimes(1);
      expect(mlAnalyze.mock.calls[0][0].features.packet_rate).toBe(2);
      expect(mlAnalyze.mock.calls[0][0].features.session_duration).toBe(1);
    });

    test('normal traffic and sustained high-rate traffic produce accurate rates', () => {
      const fe = new FeatureExtractor();
      // Normal: 10 packets over 10 seconds -> ~1 pps
      for (let i = 0; i < 10; i++) {
        fe.recordPacket({ sessionId: 'S-NORM', byteLength: 100, timestamp: 10000 + i * 1000 });
      }
      const norm = fe.extract({ sessionId: 'S-NORM', dataLength: 100, timestamp: 20000 });
      expect(fe.isWarmup('S-NORM')).toBe(false);
      expect(norm.packet_rate).toBe(1);

      // High-rate burst: 500 packets over 0.25s -> 2000 pps
      for (let i = 0; i < 500; i++) {
        fe.recordPacket({ sessionId: 'S-HIGH', byteLength: 1400, timestamp: 50000 + Math.floor(i * 0.5) });
      }
      const high = fe.extract({ sessionId: 'S-HIGH', dataLength: 1400, timestamp: 50250 });
      expect(fe.isWarmup('S-HIGH')).toBe(false);
      expect(high.packet_rate).toBe(2000);
    });
  });

  describe('D4: Configurable ML failure policies', () => {
    test('fail_open_flagged allows traffic with explicit fallback flags, event, audit, and verbose_logging', async () => {
      const blPath = path.join(os.tmpdir(), `kairos_d4_open_${Date.now()}.json`);
      let mode = 'down';
      const mock = await startMockServer((_req, res) => {
        if (mode === 'down') {
          res.writeHead(503, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ message: 'Model is not loaded' }));
        } else {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({
            threat_score: 0.08,
            level: 'green',
            confidence: 0.9,
            attack_label: null,
          }));
        }
      });

      const eventBus = new GatewayEventBus({ printToConsole: false });
      const mlClient = new MLClient({ url: mock.url, timeoutMs: 500, degradationThreshold: 3 });
      const fe = new FeatureExtractor();
      fe.recordPacket({ sessionId: 'S-D4-OPEN', byteLength: 100, timestamp: 1000 });
      const pipe = new GatewayPipeline({
        featureExtractor: fe,
        mlClient,
        eventBus,
        blocklist: new Blocklist(blPath),
        mlFailurePolicy: 'fail_open_flagged',
      });

      try {
        const r1 = await pipe.processTraffic({ sessionId: 'S-D4-OPEN', source: 'd1', target: 'd2', byteLength: 100, timestamp: 2000 });
        const r2 = await pipe.processTraffic({ sessionId: 'S-D4-OPEN', source: 'd1', target: 'd2', byteLength: 100, timestamp: 3000 });
        const r3 = await pipe.processTraffic({ sessionId: 'S-D4-OPEN', source: 'd1', target: 'd2', byteLength: 100, timestamp: 4000 });

        expect(r1.allowed).toBe(true);
        expect(r1.mlUnavailable).toBe(true);
        expect(r1.threat.fallback).toBe(true);
        expect(r1.threat.ml_unavailable).toBe(true);
        expect(r1.threat.level).toBe('unavailable');
        expect(r1.actions[0].type).toBe('verbose_logging');
        expect(r2.threat.degraded).toBe(false);
        expect(r3.threat.degraded).toBe(true);
        expect(mlClient.degraded).toBe(true);

        const auditEntries = pipe.auditLedger.getEntries().filter((e) => e.action === 'ml_unavailable_fallback');
        expect(auditEntries.length).toBe(3);
        const events = eventBus.getRecent({ sessionId: 'S-D4-OPEN' }).filter((e) => e.event === 'ML_UNAVAILABLE_FALLBACK');
        expect(events.length).toBe(3);
        expect(events[2].details.degraded).toBe(true);

        // Recovery
        mode = 'up';
        const r4 = await pipe.processTraffic({ sessionId: 'S-D4-OPEN', source: 'd1', target: 'd2', byteLength: 100, timestamp: 5000 });
        expect(r4.allowed).toBe(true);
        expect(r4.mlUnavailable).toBeUndefined();
        expect(r4.threat.fallback).toBe(false);
        expect(r4.threat.level).toBe('green');
        expect(mlClient.degraded).toBe(false);
      } finally {
        await closeServer(mock.server);
        if (fs.existsSync(blPath)) fs.unlinkSync(blPath);
      }
    });

    test('fail_closed rejects traffic when ML is unavailable', async () => {
      const blPath = path.join(os.tmpdir(), `kairos_d4_closed_${Date.now()}.json`);
      const eventBus = new GatewayEventBus({ printToConsole: false });
      const mlClient = new MLClient({ url: 'http://127.0.0.1:19996', timeoutMs: 250, degradationThreshold: 2 });
      const fe = new FeatureExtractor();
      fe.recordPacket({ sessionId: 'S-D4-CLOSED', byteLength: 100, timestamp: 1000 });
      const pipe = new GatewayPipeline({
        featureExtractor: fe,
        mlClient,
        eventBus,
        blocklist: new Blocklist(blPath),
        mlFailurePolicy: 'fail_closed',
      });

      try {
        const res = await pipe.processTraffic({ sessionId: 'S-D4-CLOSED', source: 'd1', target: 'd2', byteLength: 100, timestamp: 2000 });
        expect(res.allowed).toBe(false);
        expect(res.reason).toBe('ml_unavailable');
        expect(res.mlUnavailable).toBe(true);
        expect(res.threat.fallback).toBe(true);
        expect(res.threat.level).toBe('unavailable');
        expect(res.actions[0].type).toBe('quarantine_ml_unavailable');
        expect(pipe.auditLedger.getEntries().some((e) => e.action === 'ml_unavailable_fallback')).toBe(true);
      } finally {
        if (fs.existsSync(blPath)) fs.unlinkSync(blPath);
      }
    });
  });

  describe('D8: Per-session rotation serialization & pre-commit revocation check', () => {
    test('coalesces concurrent rotations on same session and releases lock safely', async () => {
      const sm = new SessionManager();
      const origKey = crypto.randomBytes(32);
      sm.createSession({ sessionId: 'S-D8', sourceDevice: 'a', targetDevice: 'b', sessionKey: origKey });

      let releaseEntropy;
      const entropyGate = new Promise((resolve) => { releaseEntropy = resolve; });
      const entropyPool = {
        getRandomBytes: jest.fn(async (n) => {
          await entropyGate;
          return crypto.randomBytes(n);
        }),
      };

      let exec;
      exec = new ActionExecutor({
        sessionManager: sm,
        cryptoEngine: new CryptoEngine(),
        entropyPool,
        rotationAckTimeoutMs: 50,
        rotationMaxRetries: 0,
        rotationRetryDelayMs: 0,
        webSocketServer: {
          notifyDevice: async (id, msg) => {
            if (msg.type === 'key_rotate_trigger') {
              exec.handlePrepareAck(id, { session_id: msg.session_id, rotation_id: msg.rotation_id, epoch: msg.epoch, status: 'ok', key_fp: '0123456789abcdef' });
            } else if (msg.type === 'key_rotate_commit') {
              exec.handleCommitAck(id, { session_id: msg.session_id, rotation_id: msg.rotation_id, epoch: msg.epoch, status: 'ok' });
            }
            return true;
          },
        },
      });

      const p1 = exec.rotateSessionKey('S-D8');
      const p2 = exec.rotateSessionKey('S-D8');
      const r2 = await p2;

      expect(r2).toEqual({ success: false, skipped: true, reason: 'rotation_in_progress' });

      releaseEntropy();
      const r1 = await p1;
      expect(r1.success).toBe(true);
      expect(sm.getSession('S-D8').rotationCount).toBe(1);
      expect(exec._rotationLocks.has('S-D8')).toBe(false);

      // Subsequent rotation after lock release succeeds
      const r3 = await exec.rotateSessionKey('S-D8');
      expect(r3.success).toBe(true);
      expect(sm.getSession('S-D8').rotationCount).toBe(2);
    });

    test('releases lock when entropy fails so future rotations are not blocked', async () => {
      const sm = new SessionManager();
      sm.createSession({ sessionId: 'S-D8-ERR', sourceDevice: 'a', targetDevice: 'b', sessionKey: crypto.randomBytes(32) });
      let fail = true;
      const entropyPool = {
        getRandomBytes: async (n) => {
          if (fail) throw new Error('entropy down');
          return crypto.randomBytes(n);
        },
      };
      let exec;
      exec = new ActionExecutor({
        sessionManager: sm,
        cryptoEngine: new CryptoEngine(),
        entropyPool,
        rotationAckTimeoutMs: 50,
        rotationMaxRetries: 0,
        rotationRetryDelayMs: 0,
        webSocketServer: {
          notifyDevice: async (id, msg) => {
            if (msg.type === 'key_rotate_trigger') {
              exec.handlePrepareAck(id, { session_id: msg.session_id, rotation_id: msg.rotation_id, epoch: msg.epoch, status: 'ok', key_fp: '0123456789abcdef' });
            } else if (msg.type === 'key_rotate_commit') {
              exec.handleCommitAck(id, { session_id: msg.session_id, rotation_id: msg.rotation_id, epoch: msg.epoch, status: 'ok' });
            }
            return true;
          },
        },
      });

      const r1 = await exec.rotateSessionKey('S-D8-ERR');
      expect(r1.success).toBe(false);
      expect(exec._rotationLocks.has('S-D8-ERR')).toBe(false);

      fail = false;
      const r2 = await exec.rotateSessionKey('S-D8-ERR');
      expect(r2.success).toBe(true);
    });

    test('aborts commit if session is revoked mid-rotation', async () => {
      const sm = new SessionManager();
      const origKey = crypto.randomBytes(32);
      sm.createSession({ sessionId: 'S-D8-REV', sourceDevice: 'a', targetDevice: 'b', sessionKey: origKey });

      const entropyPool = {
        getRandomBytes: async (n) => {
          sm.terminateSession('S-D8-REV');
          return crypto.randomBytes(n);
        },
      };
      const notifyDevice = jest.fn(async () => true);
      const exec = new ActionExecutor({
        sessionManager: sm,
        cryptoEngine: new CryptoEngine(),
        entropyPool,
        webSocketServer: { notifyDevice },
      });

      const res = await exec.rotateSessionKey('S-D8-REV');
      expect(res.success).toBe(false);
      expect(res.error_code).toBe('SESSION_INVALID_BEFORE_COMMIT');
      expect(notifyDevice).not.toHaveBeenCalled();
      expect(exec._rotationLocks.has('S-D8-REV')).toBe(false);
    });
  });
});
