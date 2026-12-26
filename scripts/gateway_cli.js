'use strict';

/**
 * KAIROS GATEWAY — Interactive CLI Test Bench
 * Matches the aesthetic and navigation conventions of EntropyCLI and ml_menu.py.
 * Reuses the real Gateway modules in ../nodejs/ with isolated test state.
 */

const fs = require('fs');
const os = require('os');
const path = require('path');
const http = require('http');
const readline = require('readline');
const { performance } = require('perf_hooks');
const { spawnSync } = require('child_process');

const NODEJS_DIR = path.resolve(__dirname, '..', 'nodejs');
const WebSocket = require(path.join(NODEJS_DIR, 'node_modules', 'ws'));

const { config } = require(path.join(NODEJS_DIR, 'src', 'config'));
const { EntropyClient, CryptoEngine, HYBRID_SUITE } = require(path.join(NODEJS_DIR, 'src', 'crypto'));
const { DeviceRegistry } = require(path.join(NODEJS_DIR, 'src', 'devices'));
const { SessionManager } = require(path.join(NODEJS_DIR, 'src', 'sessions'));
const { FeatureExtractor } = require(path.join(NODEJS_DIR, 'src', 'monitoring'));
const { MLClient } = require(path.join(NODEJS_DIR, 'src', 'ml'));
const { GatewayPipeline } = require(path.join(NODEJS_DIR, 'src', 'gateway'));
const { GatewayWebSocketServer } = require(path.join(NODEJS_DIR, 'src', 'websocket'));
const { startServer } = require(path.join(NODEJS_DIR, 'server'));
const {
  DynamicThreatResponseEngine,
  ActionExecutor,
  Blocklist,
  RateLimiter,
  executeAction,
} = require(path.join(NODEJS_DIR, 'src', 'policy'));
const { AuditLedger } = require(path.join(NODEJS_DIR, 'src', 'policy', 'auditLedger'));

// ANSI green-on-black terminal helpers (disabled if NO_COLOR is set)
const USE_COLOR = !process.env.NO_COLOR;
const C = {
  reset: USE_COLOR ? '\x1b[0m' : '',
  green: USE_COLOR ? '\x1b[32m' : '',
  brightGreen: USE_COLOR ? '\x1b[92m' : '',
  dim: USE_COLOR ? '\x1b[2m' : '',
  yellow: USE_COLOR ? '\x1b[33m' : '',
  red: USE_COLOR ? '\x1b[31m' : '',
  cyan: USE_COLOR ? '\x1b[36m' : '',
};

const badge = {
  pass: `${C.brightGreen}[PASS]${C.reset}`,
  fail: `${C.red}[FAIL]${C.reset}`,
  warn: `${C.yellow}[WARNING]${C.reset}`,
  online: `${C.brightGreen}[ONLINE]${C.reset}`,
  offline: `${C.red}[OFFLINE]${C.reset}`,
  skip: `${C.yellow}[SKIPPED]${C.reset}`,
  info: `${C.cyan}[INFO]${C.reset}`,
};

const silentLogger = {
  debug: () => {},
  info: () => {},
  warn: () => {},
  error: () => {},
};

// Shared isolated runtime context for interactive sandbox testing
function createIsolatedContext() {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'kairos-gw-cli-'));
  const devicesPath = path.join(tmpDir, 'devices.json');
  const blocklistPath = path.join(tmpDir, 'blocklist.json');

  const entropyClient = new EntropyClient({
    url: config.entropy.url,
    timeoutMs: config.entropy.timeout_ms,
    allowFallback: true,
    logger: silentLogger,
  });
  const cryptoEngine = new CryptoEngine({ entropyClient });
  const deviceRegistry = new DeviceRegistry({ filePath: devicesPath });
  const sessionManager = new SessionManager({
    defaultLifetimeSeconds: config.session.default_lifetime_seconds,
    maxLifetimeSeconds: config.session.max_lifetime_seconds,
    cleanupIntervalSeconds: config.session.cleanup_interval_seconds,
    logger: silentLogger,
  });
  const featureExtractor = new FeatureExtractor();
  const mlClient = new MLClient({
    url: config.ml.url,
    timeoutMs: config.ml.timeout_ms,
    fallbackScore: config.ml.fallback_score,
    degradationThreshold: config.ml.degradation_threshold,
    logger: silentLogger,
  });
  const blocklist = new Blocklist(blocklistPath);
  const rateLimiter = new RateLimiter();
  const auditLedger = new AuditLedger();
  const policyEngine = new DynamicThreatResponseEngine();
  const webSocketServer = new GatewayWebSocketServer({
    logger: silentLogger,
    maxMessageSizeBytes: config.websocket.max_message_size_bytes,
    pingIntervalSeconds: config.websocket.ping_interval_seconds,
  });
  const actionExecutor = new ActionExecutor({
    sessionManager,
    cryptoEngine,
    entropyPool: entropyClient,
    webSocketServer,
    deviceRegistry,
    blocklist,
    rateLimiter,
    logger: silentLogger,
    auditLedger,
  });
  const pipeline = new GatewayPipeline({
    logger: silentLogger,
    sessionManager,
    deviceRegistry,
    cryptoEngine,
    entropyClient,
    webSocketServer,
    featureExtractor,
    mlClient,
    blocklist,
    rateLimiter,
    auditLedger,
    policyEngine,
    actionExecutor,
  });
  webSocketServer.pipeline = pipeline;

  return {
    tmpDir,
    devicesPath,
    blocklistPath,
    entropyClient,
    cryptoEngine,
    deviceRegistry,
    sessionManager,
    featureExtractor,
    mlClient,
    blocklist,
    rateLimiter,
    auditLedger,
    policyEngine,
    actionExecutor,
    webSocketServer,
    pipeline,
    stats: {
      messagesProcessed: 0,
      mlRequests: 0,
      dtreExecutions: 0,
      threatEvents: 0,
    },
    cleanup() {
      try {
        sessionManager.stopCleanupTimer();
        webSocketServer.close();
        fs.rmSync(tmpDir, { recursive: true, force: true });
      } catch (_err) {
        // ignore cleanup errors
      }
    },
  };
}

let rl;
let ctx;

function ask(prompt) {
  return new Promise((resolve) => rl.question(`${C.green}${prompt}${C.reset}`, (ans) => resolve(ans.trim())));
}

async function pause() {
  await ask('\nPress Enter to continue...');
}

function line(char = '=', width = 71) {
  return char.repeat(width);
}

function printBanner() {
  console.log(`${C.brightGreen}
+${line('=', 69)}+
|       KAIROS GATEWAY -- ROUTER & SESSION MANAGEMENT TEST BENCH      |
|          Adaptive AI-Powered Cryptographic Gateway (v0.4)           |
+${line('=', 69)}+${C.reset}`);
}

function printSection(title) {
  console.log(`\n${C.brightGreen}+${line('-', 69)}+`);
  console.log(`| ${title.padEnd(67)} |`);
  console.log(`+${line('-', 69)}+${C.reset}`);
}

function gauge(score, width = 20) {
  const clamped = Math.max(0, Math.min(1, Number(score) || 0));
  const filled = Math.round(clamped * width);
  return `[${'#'.repeat(filled)}${'-'.repeat(width - filled)}] ${(clamped * 100).toFixed(1)}%`;
}

async function fetchJson(url, timeoutMs = 1500) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  const t0 = performance.now();
  try {
    const res = await fetch(url, { signal: controller.signal });
    const text = await res.text();
    const json = text ? JSON.parse(text) : {};
    return { ok: res.ok, status: res.status, ms: Math.round(performance.now() - t0), data: json };
  } catch (err) {
    return { ok: false, status: 0, ms: Math.round(performance.now() - t0), error: err.message };
  } finally {
    clearTimeout(timer);
  }
}

// ============================================================================
// [1] Gateway Status & Health
// ============================================================================
async function menuStatusAndHealth() {
  printSection('[1] GATEWAY STATUS & HEALTH');
  const gwBase = `http://127.0.0.1:${config.gateway.port}`;
  const gwHealth = await fetchJson(`${gwBase}/health`, 1500);
  const gwStatus = gwHealth.ok ? await fetchJson(`${gwBase}/status`, 1500) : { ok: false };
  const entropyHealth = await fetchJson(`${config.entropy.url}/health`, 1500);
  const mlHealth = await fetchJson(`${config.ml.url}/health`, 1500);

  console.log(`Gateway Listen Address : ${config.gateway.host}:${config.gateway.port}`);
  console.log(`Live Gateway Uptime    : ${gwHealth.ok ? `${gwHealth.data.uptime_seconds}s` : 'N/A (live server not running)'}`);
  console.log(`Sandbox Active Devices : ${ctx.deviceRegistry.listDevices().length}`);
  console.log(`Sandbox Active Sessions: ${ctx.sessionManager.getActiveCount()}`);
  console.log(`Messages Processed     : ${ctx.stats.messagesProcessed}`);
  console.log(`ML Inference Requests  : ${ctx.stats.mlRequests}`);
  console.log(`DTRE Executions        : ${ctx.stats.dtreExecutions}`);
  console.log(`Threat Events          : ${ctx.stats.threatEvents}`);
  console.log(`ML Degraded Mode       : ${ctx.mlClient.degraded ? badge.warn + ' YES' : badge.pass + ' NO'}`);

  console.log('\nSubsystem Health Table:');
  const rows = [
    ['Gateway Server', gwHealth.ok ? badge.online : badge.offline, gwHealth.ok ? `${gwHealth.ms} ms` : 'Not listening on :' + config.gateway.port],
    ['REST API', gwStatus.ok ? badge.online : badge.offline, gwStatus.ok ? `v${gwStatus.data.version}` : 'Live server offline'],
    ['WebSocket Server', gwStatus.ok ? badge.online : badge.info, gwStatus.ok ? `${gwStatus.data.connectedWebSockets} clients` : 'Embedded ws ready'],
    ['Entropy Module (:8080)', entropyHealth.ok ? badge.online : badge.offline, entropyHealth.ok ? `${entropyHealth.ms} ms` : (entropyHealth.error || 'Unreachable')],
    ['ML Service (:5000)', mlHealth.ok ? badge.online : badge.offline, mlHealth.ok ? `${mlHealth.ms} ms` : (mlHealth.error || 'Unreachable')],
    ['DTRE Engine', badge.online, 'Embedded in Gateway'],
    ['Device Registry', badge.online, 'JSON store ready'],
    ['Session Manager', badge.online, `${ctx.sessionManager.getActiveCount()} active (sandbox)`],
  ];
  for (const [name, status, detail] of rows) {
    console.log(`  ${name.padEnd(24)} ${status.padEnd(20)} ${detail}`);
  }
  await pause();
}

// ============================================================================
// [2] Module Connectivity & Integration Status
// ============================================================================
async function menuConnectivity() {
  printSection('[2] MODULE CONNECTIVITY & INTEGRATION STATUS');
  const entropy = await fetchJson(`${config.entropy.url}/health`, config.entropy.timeout_ms);
  const ml = await fetchJson(`${config.ml.url}/health`, config.ml.timeout_ms);

  console.log(`Entropy Module (:8080) : ${entropy.ok ? badge.online : badge.offline} (${entropy.ms} ms) ${entropy.ok ? '' : '- ' + entropy.error}`);
  console.log(`ML Service (:5000)     : ${ml.ok ? badge.online : badge.offline} (${ml.ms} ms) ${ml.ok ? '' : '- ' + ml.error}`);
  console.log(`DTRE Engine (Embedded) : ${badge.online} PolicyEngine + ActionExecutor loaded`);
  console.log(`WebSocket Server       : ${badge.online} ws package loaded`);
  console.log(`Entropy FFI Integration: ${badge.warn} Not implemented (Gateway bridges via HTTP REST to :8080)`);

  console.log(`\nRunning ML Degradation & Recovery Test (timeout=${config.ml.timeout_ms}ms, threshold=${config.ml.degradation_threshold})...`);
  const probe = new MLClient({
    url: 'http://127.0.0.1:59999',
    timeoutMs: Math.min(config.ml.timeout_ms, 250),
    fallbackScore: config.ml.fallback_score,
    degradationThreshold: config.ml.degradation_threshold,
    logger: silentLogger,
  });

  for (let i = 1; i <= config.ml.degradation_threshold; i++) {
    const res = await probe.analyze({ session_id: 'degrade-test' });
    console.log(`  Attempt ${i}/${config.ml.degradation_threshold}: fallback=${res.fallback}, score=${res.threat_score}, degraded=${probe.degraded}`);
  }
  console.log(probe.degraded ? `  ${badge.pass} Degraded mode activated at threshold ${config.ml.degradation_threshold}.` : `  ${badge.fail} Degraded mode did not activate.`);

  // Recovery check via local mock HTTP server
  const mockSrv = http.createServer((_req, res) => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ threat_score: 0.05, level: 'green', confidence: 0.9, attack_label: null }));
  });
  await new Promise((r) => mockSrv.listen(0, '127.0.0.1', r));
  probe.baseUrl = `http://127.0.0.1:${mockSrv.address().port}`;
  const recovered = await probe.analyze({ session_id: 'recover-test' });
  mockSrv.close();
  console.log(`  Recovery probe: fallback=${recovered.fallback}, degraded=${probe.degraded} -> ${!probe.degraded ? badge.pass : badge.fail}`);
  await pause();
}

// ============================================================================
// [3] Device Registration & Authentication
// ============================================================================
async function menuDeviceAuth() {
  while (true) {
    printSection('[3] DEVICE REGISTRATION & AUTHENTICATION (SANDBOX)');
    console.log('[1] Register a new test device');
    console.log('[2] Authenticate existing device (challenge-response)');
    console.log('[3] Test invalid public key rejection');
    console.log('[4] Test duplicate device registration');
    console.log('[5] Test failed authentication (wrong nonce)');
    console.log('[6] Simulate device reconnection');
    console.log('[0] Return to Main Menu');
    const choice = await ask('\nSelect option: ');
    if (choice === '0') return;

    if (choice === '1') {
      const id = (await ask('Device ID [test-sensor-01]: ')) || 'test-sensor-01';
      const pub = (await ask('Public Key [pk-demo-01]: ')) || 'pk-demo-01';
      const role = (await ask('Device Type [iot-sensor]: ')) || 'iot-sensor';
      try {
        const rec = ctx.deviceRegistry.registerDevice(id, pub, { role });
        console.log(`${badge.pass} Registered ${rec.deviceId} at ${rec.registeredAt}`);
      } catch (err) {
        console.log(`${badge.fail} ${err.message}`);
      }
    } else if (choice === '2') {
      const id = (await ask('Device ID [test-sensor-01]: ')) || 'test-sensor-01';
      if (!ctx.deviceRegistry.hasDevice(id)) {
        console.log(`${badge.warn} Device '${id}' not registered in sandbox. Registering temporary entry...`);
        ctx.deviceRegistry.registerDevice(id, 'pk-auto', { role: 'test' });
      }
      const ch = ctx.sessionManager.issueChallenge(id);
      const ok = ctx.sessionManager.verifyChallenge(id, ch.nonce);
      console.log(`  Issued nonce : ${ch.nonce}`);
      console.log(`  Verify result: ${ok ? badge.pass + ' Authenticated' : badge.fail + ' Rejected'}`);
    } else if (choice === '3') {
      try {
        ctx.deviceRegistry.registerDevice('bad-key-dev', '');
        console.log(`${badge.fail} Empty public key should have been rejected!`);
      } catch (err) {
        console.log(`${badge.pass} Rejected invalid public key: ${err.message}`);
      }
    } else if (choice === '4') {
      ctx.deviceRegistry.registerDevice('dup-dev', 'pk-1', { role: 'sensor' });
      const second = ctx.deviceRegistry.registerDevice('dup-dev', 'pk-2', { role: 'sensor' });
      console.log(`${badge.info} DeviceRegistry performs idempotent upsert on duplicate ID (publicKey updated, registeredAt preserved: ${second.registeredAt}).`);
    } else if (choice === '5') {
      ctx.sessionManager.issueChallenge('auth-fail-dev');
      const ok = ctx.sessionManager.verifyChallenge('auth-fail-dev', '00000000deadbeef');
      console.log(!ok ? `${badge.pass} Wrong nonce rejected as expected.` : `${badge.fail} Wrong nonce was accepted!`);
    } else if (choice === '6') {
      const id = (await ask('Device ID [test-sensor-01]: ')) || 'test-sensor-01';
      if (!ctx.deviceRegistry.hasDevice(id)) {
        ctx.deviceRegistry.registerDevice(id, 'pk-reconnect', { role: 'sensor' });
      }
      ctx.deviceRegistry.updateLastSeen(id);
      console.log(`${badge.pass} Updated lastSeen for '${id}' (reconnection simulated).`);
    } else {
      console.log(`${badge.warn} Invalid option.`);
    }
    await pause();
  }
}

// ============================================================================
// [4] Device Registry Explorer
// ============================================================================
async function menuDeviceExplorer() {
  printSection('[4] DEVICE REGISTRY EXPLORER');
  const liveRegistry = new DeviceRegistry({ filePath: path.resolve(NODEJS_DIR, config.data.device_registry_path) });
  const liveList = liveRegistry.listDevices();
  const sandboxList = ctx.deviceRegistry.listDevices();

  console.log(`Live Registry (${liveList.length} devices):`);
  if (liveList.length === 0) console.log('  (empty)');
  for (const d of liveList) {
    console.log(`  - ${d.deviceId} | type=${(d.metadata && d.metadata.role) || 'unknown'} | registered=${d.registeredAt}`);
  }

  console.log(`\nSandbox Registry (${sandboxList.length} devices):`);
  if (sandboxList.length === 0) console.log('  (empty)');
  for (const d of sandboxList) {
    console.log(`  - ${d.deviceId} | type=${(d.metadata && d.metadata.role) || 'unknown'} | lastSeen=${d.lastSeen}`);
  }

  const target = await ask('\nEnter Device ID to inspect (or press Enter to go back): ');
  if (target) {
    const dev = ctx.deviceRegistry.getDevice(target) || liveRegistry.getDevice(target);
    if (!dev) {
      console.log(`${badge.warn} Device '${target}' not found.`);
    } else {
      console.log(JSON.stringify({ ...dev, publicKey: '[PRESENT]' }, null, 2));
      const del = await ask('Delete from SANDBOX registry? Type YES to confirm (anything else cancels): ');
      if (del === 'YES') {
        const ok = ctx.deviceRegistry.removeDevice(target);
        console.log(ok ? `${badge.pass} Removed from sandbox.` : `${badge.info} Not in sandbox (live registry untouched).`);
      }
    }
  }
  await pause();
}

// ============================================================================
// [5] Session Lifecycle & Cryptographic Operations
// ============================================================================
async function menuSessionLifecycle() {
  while (true) {
    printSection('[5] SESSION LIFECYCLE & CRYPTOGRAPHIC OPERATIONS (SANDBOX)');
    console.log(`Active Suite: ${HYBRID_SUITE} (AES-256-GCM + SHA-256 envelope; keys never printed)`);
    console.log('[1] Establish new session & negotiate key');
    console.log('[2] Secure message exchange (encrypt -> decrypt)');
    console.log('[3] Rotate session key');
    console.log('[4] Test session expiration');
    console.log('[5] Force re-authentication');
    console.log('[6] Terminate session');
    console.log('[7] Test invalid / expired session lookup');
    console.log('[0] Return to Main Menu');
    const choice = await ask('\nSelect option: ');
    if (choice === '0') return;

    if (choice === '1') {
      const src = (await ask('Source Device [sensor-A]: ')) || 'sensor-A';
      const dst = (await ask('Target Device [gateway]: ')) || 'gateway';
      const key = await ctx.entropyClient.getRandomBytes(32);
      const s = ctx.sessionManager.createSession({
        sourceDevice: src,
        targetDevice: dst,
        sourceIP: '10.0.0.10',
        sourcePublicKey: 'pk-sensor-A',
        targetPublicKey: 'pk-gateway',
        sessionKey: key,
      });
      console.log(`${badge.pass} Session established:`);
      console.log(`  ID       : ${s.sessionId}`);
      console.log(`  Route    : ${s.sourceDevice} -> ${s.targetDevice}`);
      console.log(`  Suite    : ${HYBRID_SUITE}`);
      console.log(`  Expires  : ${new Date(s.expiresAt).toISOString()}`);
      console.log(`  Rotations: ${s.rotationCount}`);
    } else if (choice === '2') {
      const key = await ctx.entropyClient.getRandomBytes(32);
      const env = await ctx.cryptoEngine.hybridEncrypt(Buffer.from('telemetry:temp=23.4'), 'pk-gateway', { suite: HYBRID_SUITE });
      const plain = ctx.cryptoEngine.hybridDecrypt(env, 'pk-gateway').toString('utf8');
      const ok = plain === 'telemetry:temp=23.4' && key.length === 32;
      console.log(`  Suite    : ${env.suite}`);
      console.log(`  IV bytes : ${Buffer.from(env.iv, 'base64').length}`);
      console.log(`  Verified : ${ok ? badge.pass + ' Round-trip matched (payload not logged)' : badge.fail}`);
    } else if (choice === '3') {
      const sessions = ctx.sessionManager.listSessions();
      const s = sessions[0] || ctx.sessionManager.createSession({
        sourceDevice: 'sensor-rot',
        targetDevice: 'gateway',
        sourceIP: '10.0.0.11',
        sourcePublicKey: 'pk-a',
        targetPublicKey: 'pk-b',
      });
      const res = await ctx.actionExecutor.rotateSessionKey(s.sessionId);
      const updated = ctx.sessionManager.getSession(s.sessionId);
      console.log(`  Session  : ${s.sessionId}`);
      console.log(`  Result   : ${res.success ? badge.pass : badge.fail} rotationCount=${updated ? updated.rotationCount : 0}`);
    } else if (choice === '4') {
      const s = ctx.sessionManager.createSession({ sourceDevice: 'exp-dev', targetDevice: 'gw', lifetimeSeconds: 1 });
      ctx.sessionManager.updateExpiry(s.sessionId, Date.now() - 1000);
      const found = ctx.sessionManager.getSession(s.sessionId);
      console.log(found === null ? `${badge.pass} Expired session automatically rejected.` : `${badge.fail} Expired session still active!`);
    } else if (choice === '5') {
      const s = ctx.sessionManager.createSession({ sourceDevice: 'reauth-dev', targetDevice: 'gw' });
      const res = await ctx.actionExecutor.forceReAuthentication(s.sessionId);
      console.log(res.success ? `${badge.pass} Session terminated; re-auth required.` : `${badge.fail} ${res.error}`);
    } else if (choice === '6') {
      const id = await ask('Session ID to terminate: ');
      const ok = ctx.sessionManager.terminateSession(id);
      console.log(ok ? `${badge.pass} Terminated ${id}` : `${badge.warn} Session not found.`);
    } else if (choice === '7') {
      const found = ctx.sessionManager.getSession('non-existent-session-id');
      console.log(found === null ? `${badge.pass} Invalid session returned null cleanly.` : `${badge.fail}`);
    }
    await pause();
  }
}

// ============================================================================
// [6] Active Session Explorer
// ============================================================================
async function menuSessionExplorer() {
  printSection('[6] ACTIVE SESSION EXPLORER');
  const sessions = ctx.sessionManager.listSessions();
  if (sessions.length === 0) {
    console.log('No active sandbox sessions. Use [5] or [7] to create one.');
  } else {
    console.log('ID (short)   Source       Target       Rot  Status  Expires');
    console.log(line('-', 69));
    for (const s of sessions) {
      console.log(
        `${s.sessionId.slice(0, 10).padEnd(12)} ${String(s.sourceDevice).padEnd(12)} ${String(s.targetDevice).padEnd(12)} ${String(s.rotationCount).padEnd(4)} ${s.status.padEnd(7)} ${s.expiresAt}`
      );
    }
  }
  await pause();
}

// ============================================================================
// [7] Traffic Simulation & End-to-End Threat Testing
// ============================================================================
const SCENARIOS = {
  1: { name: 'Normal IoT Traffic', protocol: 'websocket', byteLength: 96, port: 443, failedLogin: false, overrides: { packet_rate: 12, failed_logins: 0, port_spread_count: 1 } },
  2: { name: 'DoS Flood Simulation', protocol: 'udp', byteLength: 1400, port: 80, failedLogin: false, overrides: { packet_rate: 2500, total_packets: 5000, avg_packet_size: 1400 } },
  3: { name: 'Port Scan Simulation', protocol: 'tcp', byteLength: 60, port: 22, failedLogin: false, overrides: { packet_rate: 180, port_spread_count: 120, destination_diversity: 80 } },
  4: { name: 'Brute Force Simulation', protocol: 'tcp', byteLength: 128, port: 22, failedLogin: true, overrides: { failed_logins: 25, packet_rate: 45 } },
};

async function runTrafficScenario(sc, label) {
  const s = ctx.sessionManager.createSession({
    sourceDevice: `sim-${label.toLowerCase().replace(/\s+/g, '-')}`,
    targetDevice: 'gateway',
    sourceIP: `192.0.2.${Math.floor(Math.random() * 200) + 10}`,
    sourcePublicKey: 'pk-sim',
    targetPublicKey: 'pk-gw',
  });
  ctx.stats.messagesProcessed += 1;
  ctx.stats.mlRequests += 1;

  const out = await ctx.pipeline.processTraffic({
    sessionId: s.sessionId,
    source: s.sourceDevice,
    target: s.targetDevice,
    sourceIP: s.sourceIP,
    byteLength: sc.byteLength,
    protocol: sc.protocol,
    port: sc.port,
    failedLogin: sc.failedLogin,
    featureOverrides: sc.overrides,
  });

  if (out.actions.length > 0) ctx.stats.dtreExecutions += out.actions.length;
  if (out.threat && out.threat.threat_score >= 0.5) ctx.stats.threatEvents += 1;

  console.log(`\n  Flow ID  : ${s.sessionId}`);
  console.log(`  Scenario : ${label} (${sc.protocol}, ${sc.byteLength}B)`);
  console.log(`  ML Score : ${gauge(out.threat.threat_score)} level=${String(out.threat.level).toUpperCase()} fallback=${Boolean(out.threat.fallback)}`);
  console.log(`  Attack   : ${out.threat.attack_label || 'none'} | Allowed: ${out.allowed}`);
  console.log(`  DTRE     : ${out.actions.length ? out.actions.map((a) => a.type).join(', ') : '(no actions)'}`);
}

async function menuTrafficSim() {
  while (true) {
    printSection('[7] TRAFFIC SIMULATION & END-TO-END THREAT TESTING');
    console.log('[1] Normal device communication');
    console.log('[2] DoS traffic simulation');
    console.log('[3] Port scan simulation');
    console.log('[4] Brute force simulation');
    console.log('[5] Mixed traffic simulation (all 4)');
    console.log('[6] Custom traffic simulation');
    console.log('[7] Continuous stream (5 flows)');
    console.log('[0] Return to Main Menu');
    const choice = await ask('\nSelect scenario: ');
    if (choice === '0') return;

    if (['1', '2', '3', '4'].includes(choice)) {
      await runTrafficScenario(SCENARIOS[choice], SCENARIOS[choice].name);
    } else if (choice === '5') {
      for (const k of ['1', '2', '3', '4']) {
        await runTrafficScenario(SCENARIOS[k], SCENARIOS[k].name);
      }
    } else if (choice === '6') {
      const protocol = (await ask('Protocol [websocket]: ')) || 'websocket';
      const byteLength = Number(await ask('Byte length [128]: ')) || 128;
      const packetRate = Number(await ask('Packet rate [20]: ')) || 20;
      const failedLogins = Number(await ask('Failed logins [0]: ')) || 0;
      await runTrafficScenario({ protocol, byteLength, port: 443, failedLogin: failedLogins > 0, overrides: { packet_rate: packetRate, failed_logins: failedLogins } }, 'Custom');
    } else if (choice === '7') {
      for (let i = 1; i <= 5; i++) {
        const sc = i % 2 === 0 ? SCENARIOS[3] : SCENARIOS[1];
        await runTrafficScenario(sc, `Stream-${i}`);
      }
    } else {
      console.log(`${badge.warn} Invalid option.`);
    }
    await pause();
  }
}

// ============================================================================
// [8] DTRE Policy Execution & Action Inspector
// ============================================================================
async function menuDTRE() {
  printSection('[8] DTRE POLICY EXECUTION & ACTION INSPECTOR');
  const score = Number(await ask('Threat score [0.80]: ')) || 0.80;
  const level = (await ask('Level (green/yellow/orange/red) [red]: ')) || 'red';
  const label = (await ask('Attack label (none/DOS/BRUTE_FORCE/PORT_SCAN) [none]: ')) || 'none';
  const dryRun = ((await ask('Dry Run? (Y/n) [Y]: ')) || 'Y').toLowerCase() !== 'n';

  const s = ctx.sessionManager.createSession({ sourceDevice: 'dtre-test', targetDevice: 'gw', sourceIP: '198.51.100.5' });
  const threatData = {
    threat_score: score,
    level: level.toLowerCase(),
    confidence: 0.9,
    attack_label: label === 'none' ? null : label.toUpperCase(),
  };
  const actions = ctx.policyEngine.evaluate(threatData, {
    sessionId: s.sessionId,
    sourceDevice: s.sourceDevice,
    targetDevice: s.targetDevice,
    sourceIP: s.sourceIP,
  });

  console.log(`\nEvaluated ${actions.length} ordered action(s):`);
  actions.forEach((a, idx) => console.log(`  ${idx + 1}. ${a.type} ${a.urgent ? '(urgent)' : ''}`));

  if (!dryRun) {
    for (const a of actions) {
      const r = await executeAction(ctx.actionExecutor, a);
      console.log(`  Executed ${a.type}: ${r.success ? badge.pass : badge.fail}`);
    }
  } else {
    console.log(`\n${badge.info} Dry Run mode: no Gateway state was modified.`);
  }
  await pause();
}

// ============================================================================
// [9] Blocklist & Rate Limiter Management
// ============================================================================
async function menuBlocklistAndRateLimiter() {
  while (true) {
    printSection('[9] BLOCKLIST & RATE LIMITER MANAGEMENT (SANDBOX)');
    console.log('[1] Blocklist: View blocked IPs');
    console.log('[2] Blocklist: Add IP');
    console.log('[3] Blocklist: Remove IP');
    console.log('[4] Blocklist: Test auto-expiry');
    console.log('[5] Rate Limiter: Set limit & burst test');
    console.log('[6] Rate Limiter: Test rolling-window reset (1.1s)');
    console.log('[0] Return to Main Menu');
    const choice = await ask('\nSelect option: ');
    if (choice === '0') return;

    if (choice === '1') {
      const entries = ctx.blocklist.entries instanceof Map ? Array.from(ctx.blocklist.entries.entries()) : [];
      console.log(`Blocked IPs (${entries.length}):`);
      for (const [ip, e] of entries) console.log(`  - ${ip} (expires: ${new Date(e.expiresAt).toISOString()})`);
    } else if (choice === '2') {
      const ip = (await ask('IP to block [203.0.113.99]: ')) || '203.0.113.99';
      ctx.blocklist.addIP(ip, 3600, 'cli_manual_test');
      console.log(`${badge.pass} Blocked ${ip}`);
    } else if (choice === '3') {
      const ip = await ask('IP to remove: ');
      console.log(ctx.blocklist.removeIP(ip) ? `${badge.pass} Removed ${ip}` : `${badge.warn} Not found.`);
    } else if (choice === '4') {
      ctx.blocklist.addIP('203.0.113.200', 0.05, 'expiry_test');
      await new Promise((r) => setTimeout(r, 120));
      console.log(!ctx.blocklist.isBlocked('203.0.113.200') ? `${badge.pass} Auto-expired cleanly.` : `${badge.fail}`);
    } else if (choice === '5') {
      ctx.rateLimiter.setLimit('rl-test-dev', 3);
      const results = [1, 2, 3, 4].map(() => ctx.rateLimiter.checkLimit('rl-test-dev'));
      console.log(`  Limit=3 results for 4 packets: ${results.join(', ')}`);
      console.log(results[3] === false ? `${badge.pass} 4th packet rejected.` : `${badge.fail}`);
    } else if (choice === '6') {
      ctx.rateLimiter.setLimit('rl-win-dev', 1);
      ctx.rateLimiter.checkLimit('rl-win-dev');
      const blocked = !ctx.rateLimiter.checkLimit('rl-win-dev');
      await new Promise((r) => setTimeout(r, 1100));
      const recovered = ctx.rateLimiter.checkLimit('rl-win-dev');
      console.log(blocked && recovered ? `${badge.pass} Window reset verified.` : `${badge.fail}`);
    }
    await pause();
  }
}

// ============================================================================
// [10] WebSocket Communication Tester
// ============================================================================
async function menuWebSocket() {
  printSection('[10] WEBSOCKET COMMUNICATION TESTER');
  const srv = http.createServer();
  const wss = new GatewayWebSocketServer({ logger: silentLogger, pingIntervalSeconds: 30 });
  wss.attach(srv);
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const url = `ws://127.0.0.1:${srv.address().port}?deviceId=ws-cli-dev`;

  const client = new WebSocket(url);
  await new Promise((r) => client.once('open', r));
  console.log(`${badge.pass} Connected to ephemeral WebSocket server`);

  const received = [];
  client.on('message', (data) => received.push(JSON.parse(data.toString('utf8'))));

  await wss.notifyDevice('ws-cli-dev', { type: 'key_rotate', session_id: 's1' });
  await wss.notifyDevice('ws-cli-dev', { type: 'reauthentication_required', session_id: 's1' });
  await wss.notifyDevice('ws-cli-dev', { type: 'admin_alert', message: 'test' });
  client.send('{invalid-json');
  await new Promise((r) => setTimeout(r, 150));

  for (const msg of received) {
    console.log(`  Received message type: ${msg.type}`);
  }
  console.log(received.length >= 4 ? `${badge.pass} All 3 control messages + invalid JSON error verified.` : `${badge.warn} Received ${received.length} messages.`);

  client.close();
  wss.close();
  srv.close();
  await pause();
}

// ============================================================================
// [11] Gateway Logs & Event Timeline
// ============================================================================
async function menuLogs() {
  printSection('[11] GATEWAY LOGS & EVENT TIMELINE');
  const filter = (await ask('Filter keyword (or Enter for recent): ')).toLowerCase();
  const entries = Array.isArray(ctx.auditLedger.entries) ? ctx.auditLedger.entries : [];
  const logFile = path.resolve(NODEJS_DIR, config.data.log_path);

  console.log(`\nAudit Ledger (${entries.length} entries):`);
  entries
    .filter((e) => !filter || JSON.stringify(e).toLowerCase().includes(filter))
    .slice(-15)
    .forEach((e) => console.log(`  [${e.timestamp}] ${e.event} session=${e.sessionId}`));

  if (fs.existsSync(logFile)) {
    const lines = fs.readFileSync(logFile, 'utf8').trim().split(/\r?\n/).slice(-10);
    console.log(`\nGateway Log (${logFile}):`);
    lines.filter((l) => !filter || l.toLowerCase().includes(filter)).forEach((l) => console.log(`  ${l}`));
  } else {
    console.log(`\n${badge.info} No gateway.log file yet (starts when server.js runs).`);
  }
  await pause();
}

// ============================================================================
// [12] Gateway Validation Suite
// ============================================================================
async function menuValidationSuite() {
  printSection('[12] GATEWAY VALIDATION SUITE');
  const t0 = performance.now();
  const results = [];

  async function runCheck(name, fn) {
    try {
      await fn();
      results.push({ name, status: 'PASS' });
      console.log(`  ${badge.pass} ${name}`);
    } catch (err) {
      results.push({ name, status: 'FAIL', error: err.message });
      console.log(`  ${badge.fail} ${name} -- ${err.message}`);
    }
  }

  await runCheck('1. Gateway startup & /health', async () => {
    const tmp = path.join(os.tmpdir(), `kairos-val-${Date.now()}.json`);
    const { app, server } = startServer({
      config: { ...config, gateway: { host: '127.0.0.1', port: 0 } },
      deviceRegistry: new DeviceRegistry({ filePath: tmp }),
      logger: silentLogger,
    });
    await new Promise((r) => server.once('listening', r));
    const res = await fetchJson(`http://127.0.0.1:${server.address().port}/health`);
    app.locals.webSocketServer.close();
    app.locals.sessionManager.stopCleanupTimer();
    server.close();
    if (fs.existsSync(tmp)) fs.unlinkSync(tmp);
    if (!res.ok || res.data.status !== 'healthy') throw new Error('unhealthy');
  });

  await runCheck('2. Device registration', () => {
    ctx.deviceRegistry.registerDevice('val-dev', 'val-pk', { role: 'test' });
    if (ctx.deviceRegistry.getPublicKey('val-dev') !== 'val-pk') throw new Error('mismatch');
  });

  await runCheck('3. Device authentication (challenge-response)', () => {
    const ch = ctx.sessionManager.issueChallenge('val-dev');
    if (!ctx.sessionManager.verifyChallenge('val-dev', ch.nonce)) throw new Error('verify failed');
  });

  await runCheck('4. Session establishment', () => {
    const s = ctx.sessionManager.createSession({ sourceDevice: 'val-dev', targetDevice: 'gw', sourceIP: '10.1.1.1' });
    if (!ctx.sessionManager.getSession(s.sessionId)) throw new Error('session missing');
  });

  await runCheck('5. Session expiration', () => {
    const s = ctx.sessionManager.createSession({ sourceDevice: 'val-exp', targetDevice: 'gw' });
    ctx.sessionManager.updateExpiry(s.sessionId, Date.now() - 500);
    if (ctx.sessionManager.getSession(s.sessionId) !== null) throw new Error('still active');
  });

  await runCheck('6. Key negotiation & rotation', async () => {
    const s = ctx.sessionManager.createSession({ sourceDevice: 'val-rot', targetDevice: 'gw', sourcePublicKey: 'a', targetPublicKey: 'b' });
    const r = await ctx.actionExecutor.rotateSessionKey(s.sessionId);
    if (!r.success) throw new Error(r.error);
  });

  await runCheck('7. ML client fallback & degradation', async () => {
    const ml = new MLClient({ url: 'http://127.0.0.1:59998', timeoutMs: 120, degradationThreshold: 3, fallbackScore: 0.02, logger: silentLogger });
    for (let i = 0; i < 3; i++) await ml.analyze({ session_id: 'val' });
    if (!ml.degraded) throw new Error('did not degrade');
  });

  await runCheck('8. DTRE policy evaluation', () => {
    const actions = ctx.policyEngine.evaluate({ threat_score: 0.8, level: 'orange', confidence: 0.9 }, { sessionId: 'val' });
    if (!actions.length) throw new Error('no actions');
  });

  await runCheck('9. Blocklist operations', () => {
    ctx.blocklist.addIP('203.0.113.55', 60, 'val');
    if (!ctx.blocklist.isBlocked('203.0.113.55')) throw new Error('not blocked');
    ctx.blocklist.removeIP('203.0.113.55');
  });

  await runCheck('10. Rate limiter operations', () => {
    ctx.rateLimiter.setLimit('val-rl', 1);
    if (!ctx.rateLimiter.checkLimit('val-rl') || ctx.rateLimiter.checkLimit('val-rl')) throw new Error('limit failed');
  });

  await runCheck('11. WebSocket notification', async () => {
    const srv = http.createServer();
    const wss = new GatewayWebSocketServer({ logger: silentLogger });
    wss.attach(srv);
    await new Promise((r) => srv.listen(0, '127.0.0.1', r));
    const ws = new WebSocket(`ws://127.0.0.1:${srv.address().port}?deviceId=val-ws`);
    await new Promise((r) => ws.once('open', r));
    const sent = await wss.notifyDevice('val-ws', { type: 'admin_alert', message: 'ok' });
    ws.close(); wss.close(); srv.close();
    if (!sent) throw new Error('send failed');
  });

  await runCheck('12. End-to-end Gateway pipeline', async () => {
    const s = ctx.sessionManager.createSession({ sourceDevice: 'val-e2e', targetDevice: 'gw', sourceIP: '10.1.1.2' });
    const out = await ctx.pipeline.processTraffic({ sessionId: s.sessionId, source: 'val-e2e', target: 'gw', sourceIP: '10.1.1.2', byteLength: 64 });
    if (!out || !out.threat) throw new Error('missing threat result');
  });

  await runCheck('13. Existing Jest unit suite (npm test)', () => {
    const run = spawnSync(process.platform === 'win32' ? 'npm.cmd' : 'npm', ['test'], {
      cwd: NODEJS_DIR,
      stdio: 'ignore',
    });
    if (run.status !== 0) throw new Error(`jest exited ${run.status}`);
  });

  const passed = results.filter((r) => r.status === 'PASS').length;
  const failed = results.filter((r) => r.status === 'FAIL').length;
  const elapsed = ((performance.now() - t0) / 1000).toFixed(2);
  console.log(`\nSummary: Total=${results.length} | Passed=${passed} | Failed=${failed} | Skipped=0 | Time=${elapsed}s`);
  await pause();
}

// ============================================================================
// [13] Live Gateway Event Monitor (streams from actual running Gateway)
// ============================================================================
async function menuLiveEventMonitor() {
  printSection('[13] LIVE GATEWAY EVENT MONITOR');
  const filterCat = (await ask('Filter category (blank=ALL, e.g. DEVICE/AUTH/SESSION/MESSAGE/SECURITY/SYSTEM): ')).toUpperCase();
  const filterDev = await ask('Filter device ID (blank=ALL): ');
  const wsUrl = `ws://127.0.0.1:${config.gateway.port}?deviceId=__monitor__`;

  console.log(`\n${badge.info} Connecting to ${wsUrl} ...`);
  console.log(`${C.dim}Press Enter to stop monitoring.${C.reset}\n`);

  await new Promise((resolve) => {
    const ws = new WebSocket(wsUrl);
    let closed = false;

    const finish = () => {
      if (closed) return;
      closed = true;
      try { ws.close(); } catch (_e) {}
      process.stdin.removeListener('data', onKey);
      resolve();
    };

    const onKey = () => finish();
    process.stdin.once('data', onKey);

    ws.on('open', () => {
      console.log(`${badge.online} Live event monitor attached. Waiting for Gateway events...`);
    });

    ws.on('message', (raw) => {
      try {
        const msg = JSON.parse(raw.toString('utf8'));
        const e = msg.event;
        if (!e) return;
        if (filterCat && e.category !== filterCat) return;
        if (filterDev && e.deviceId !== filterDev) return;

        const time = e.timestamp ? e.timestamp.slice(11, 23) : '';
        console.log(`${C.brightGreen}[${time}] [${e.category}] ${e.event}${C.reset}`);
        if (e.deviceId) console.log(`  Device     : ${e.deviceId}`);
        if (e.sessionId) console.log(`  Session ID : ${e.sessionId}`);
        if (e.messageId) console.log(`  Message ID : ${e.messageId}`);
        if (e.requestId) console.log(`  Request ID : ${e.requestId}`);
        if (e.details && Object.keys(e.details).length > 0) {
          console.log(`  Details    : ${JSON.stringify(e.details)}`);
        }
      } catch (_err) {
        // ignore malformed event frames
      }
    });

    ws.on('error', (err) => {
      console.log(`${badge.offline} Could not connect to live Gateway WebSocket: ${err.message}`);
      finish();
    });

    ws.on('close', () => {
      if (!closed) {
        console.log(`${badge.warn} Live monitor disconnected.`);
        finish();
      }
    });
  });

  await pause();
}

// ============================================================================
// [14] Live Gateway Status & Devices (REST-only, zero sandbox mix)
// ============================================================================
async function menuLiveStatusAndDevices() {
  printSection('[14] LIVE GATEWAY STATUS & DEVICES');
  const base = `http://127.0.0.1:${config.gateway.port}`;
  const status = await fetchJson(`${base}/status`, 1500);
  if (!status.ok) {
    console.log(`${badge.offline} Live Gateway is not reachable at ${base}`);
    await pause();
    return;
  }

  console.log(`Live Gateway Uptime  : ${status.data.uptime_seconds}s`);
  console.log(`Active Sessions      : ${status.data.activeSessions}`);
  console.log(`Connected WebSockets : ${status.data.connectedWebSockets}`);
  console.log(`Entropy Reachable    : ${status.data.dependencies.entropy.reachable}`);
  console.log(`ML Degraded          : ${status.data.dependencies.ml.degraded}`);

  const devs = await fetchJson(`${base}/api/devices`, 1500);
  if (devs.ok) {
    console.log(`\nRegistered Devices (${devs.data.devices.length}):`);
    for (const d of devs.data.devices) {
      console.log(`  - ${d.deviceId.padEnd(16)} auth=${d.authenticated ? 'YES' : 'NO '} lastSeen=${d.lastSeen}`);
    }
  }
  await pause();
}

// ============================================================================
// Main Menu Loop
// ============================================================================
async function main() {
  rl = readline.createInterface({ input: process.stdin, output: process.stdout });
  ctx = createIsolatedContext();

  try {
    while (true) {
      printBanner();
      console.log(`
  [1]  Gateway Status & Health
  [2]  Module Connectivity & Integration Status
  [3]  Device Registration & Authentication (Sandbox)
  [4]  Device Registry Explorer
  [5]  Session Lifecycle & Cryptographic Operations (Sandbox)
  [6]  Active Session Explorer (Sandbox)
  [7]  Traffic Simulation & End-to-End Threat Testing
  [8]  DTRE Policy Execution & Action Inspector
  [9]  Blocklist & Rate Limiter Management (Sandbox)
  [10] WebSocket Communication Tester
  [11] Gateway Logs & Event Timeline
  [12] Gateway Validation Suite
  [13] Live Gateway Event Monitor
  [14] Live Gateway Status & Devices

  [0]  Exit
`);
      const choice = await ask('Select option: ');
      switch (choice) {
        case '1': await menuStatusAndHealth(); break;
        case '2': await menuConnectivity(); break;
        case '3': await menuDeviceAuth(); break;
        case '4': await menuDeviceExplorer(); break;
        case '5': await menuSessionLifecycle(); break;
        case '6': await menuSessionExplorer(); break;
        case '7': await menuTrafficSim(); break;
        case '8': await menuDTRE(); break;
        case '9': await menuBlocklistAndRateLimiter(); break;
        case '10': await menuWebSocket(); break;
        case '11': await menuLogs(); break;
        case '12': await menuValidationSuite(); break;
        case '13': await menuLiveEventMonitor(); break;
        case '14': await menuLiveStatusAndDevices(); break;
        case '0':
          console.log(`${C.brightGreen}Exiting KAIROS Gateway CLI Test Bench.${C.reset}`);
          return;
        default:
          console.log(`${badge.warn} Invalid option '${choice}'. Enter 0-14.`);
      }
    }
  } finally {
    ctx.cleanup();
    rl.close();
  }
}

if (require.main === module) {
  main().catch((err) => {
    console.error(`${badge.fail} Unexpected error: ${err.message}`);
    process.exit(1);
  });
}
