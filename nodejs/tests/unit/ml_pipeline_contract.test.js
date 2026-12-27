'use strict';

const http = require('http');
const { MLClient } = require('../../src/ml');
const { FeatureExtractor, FEATURE_ORDER } = require('../../src/monitoring');
const { GatewayPipeline } = require('../../src/gateway');
const { Blocklist, ActionExecutor } = require('../../src/policy');

function startMockServer(handler) {
  return new Promise((resolve) => {
    const server = http.createServer((req, res) => {
      let body = '';
      req.on('data', (chunk) => { body += chunk; });
      req.on('end', () => handler(req, res, body));
    });
    server.listen(0, '127.0.0.1', () => {
      const { port } = server.address();
      resolve({ server, url: `http://127.0.0.1:${port}` });
    });
  });
}

function closeServer(server) {
  return new Promise((resolve) => server.close(resolve));
}

describe('ML Client, FeatureExtractor & Pipeline Contract', () => {
  test('FeatureExtractor emits all 12 features and clamps range-bounded fields', () => {
    const fe = new FeatureExtractor();
    fe.recordPacket({
      sessionId: 'KRS-TEST',
      byteLength: 120000,
      direction: 'outbound',
      destination: 'SENSOR_002',
      port: 3000,
    });
    const features = fe.extract({
      sessionId: 'KRS-TEST',
      dataLength: 120000,
      protocol: 'websocket',
    });

    for (const key of FEATURE_ORDER) {
      expect(typeof features[key]).toBe('number');
      expect(Number.isFinite(features[key])).toBe(true);
    }
    expect(features.data_length).toBe(65535);
    expect(features.avg_packet_size).toBe(65535);
    expect(features.destination_diversity).toBeLessThanOrEqual(255);
  });

  test('GatewayPipeline sends FastAPI-compatible ThreatRequest payload (plaintext + features.protocol)', async () => {
    let captured = null;
    const mock = await startMockServer((req, res, raw) => {
      if (req.url === '/api/threat/analyze' && req.method === 'POST') {
        captured = JSON.parse(raw);
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({
          threat_score: 0.12,
          level: 'green',
          confidence: 0.85,
          attack_label: null,
          timestamp: new Date().toISOString(),
        }));
        return;
      }
      res.writeHead(404);
      res.end();
    });

    try {
      const mlClient = new MLClient({ url: mock.url, timeoutMs: 1000, degradationThreshold: 3 });
      const pipeline = new GatewayPipeline({
        featureExtractor: new FeatureExtractor(),
        mlClient,
      });

      // Packet 1 enters warmup; packet 2 exercises full ML payload contract.
      const warmupResult = await pipeline.processTraffic({
        sessionId: 'KRS-CONTRACT',
        source: 'SENSOR_001',
        target: 'SENSOR_002',
        sourceIP: '127.0.0.1',
        byteLength: 128,
        direction: 'inbound',
        protocol: 'websocket',
        timestamp: 1000,
      });
      expect(warmupResult.warmup).toBe(true);
      expect(warmupResult.allowed).toBe(true);

      const result = await pipeline.processTraffic({
        sessionId: 'KRS-CONTRACT',
        source: 'SENSOR_001',
        target: 'SENSOR_002',
        sourceIP: '127.0.0.1',
        byteLength: 128,
        direction: 'inbound',
        protocol: 'websocket',
        timestamp: 2000,
      });

      expect(result.allowed).toBe(true);
      expect(result.threat.fallback).toBe(false);
      expect(result.threat.threat_score).toBe(0.12);
      expect(captured).toBeTruthy();
      expect(captured.session_id).toBe('KRS-CONTRACT');
      expect(captured.source).toBe('SENSOR_001');
      expect(captured.target).toBe('SENSOR_002');
      expect(typeof captured.plaintext).toBe('string');
      expect(captured.plaintext).toBe(''); // Never leaks real plaintext
      expect(captured.features.protocol).toBe('websocket');
      expect(captured.features.data_length).toBe(128);
    } finally {
      await closeServer(mock.server);
    }
  });

  test('MLClient degrades after 3 failures, rejects malformed responses, and recovers on success', async () => {
    let mode = 'malformed';
    const mock = await startMockServer((req, res) => {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      if (mode === 'malformed') {
        res.end(JSON.stringify({ unexpected: true }));
      } else {
        res.end(JSON.stringify({
          threat_score: 0.42,
          level: 'yellow',
          confidence: 0.7,
          attack_label: null,
        }));
      }
    });

    try {
      const client = new MLClient({ url: mock.url, timeoutMs: 500, fallbackScore: 0.02, degradationThreshold: 3 });

      const r1 = await client.analyze({ session_id: 'S1' });
      expect(r1.fallback).toBe(true);
      expect(r1.threat_score).toBe(0.02);
      expect(client.degraded).toBe(false);
      expect(client.consecutiveFailures).toBe(1);

      await client.analyze({ session_id: 'S1' });
      expect(client.degraded).toBe(false);

      const r3 = await client.analyze({ session_id: 'S1' });
      expect(r3.fallback).toBe(true);
      expect(r3.degraded).toBe(true);
      expect(client.degraded).toBe(true);

      // Recovery
      mode = 'ok';
      const r4 = await client.analyze({ session_id: 'S1' });
      expect(r4.fallback).toBe(false);
      expect(r4.degraded).toBe(false);
      expect(r4.level).toBe('yellow');
      expect(client.consecutiveFailures).toBe(0);
    } finally {
      await closeServer(mock.server);
    }
  });

  test('ActionExecutor.fullSessionReset skips null IPs instead of poisoning blocklist', async () => {
    const os = require('os');
    const path = require('path');
    const fs = require('fs');
    const tmpFile = path.join(os.tmpdir(), `kairos-bl-null-${Date.now()}.json`);
    const blocklist = new Blocklist(tmpFile);
    const sessionManager = {
      getSession: () => ({
        sessionId: 'KRS-NULLIP',
        sourceDevice: 'SENSOR_001',
        targetDevice: 'gateway',
        sourceIP: null,
        targetIP: null,
      }),
      terminateAllSessionsForDevice: jest.fn(),
    };
    const executor = new ActionExecutor({ sessionManager, blocklist });

    try {
      const res = await executor.fullSessionReset('KRS-NULLIP');
      expect(res.success).toBe(true);
      expect(blocklist.size()).toBe(0);
    } finally {
      if (fs.existsSync(tmpFile)) fs.unlinkSync(tmpFile);
    }
  });
});
