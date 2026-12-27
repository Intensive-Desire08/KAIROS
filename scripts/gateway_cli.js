'use strict';

/**
 * KAIROS GATEWAY — Live Management & Monitoring CLI
 * Pure REST + WebSocket observer and management client for the actual running
 * KAIROS Gateway server. Maintains ZERO sandbox state.
 */

const fs = require('fs');
const path = require('path');
const readline = require('readline');
const { performance } = require('perf_hooks');
const { spawnSync } = require('child_process');

const NODEJS_DIR = path.resolve(__dirname, '..', 'nodejs');
const WebSocket = require(path.join(NODEJS_DIR, 'node_modules', 'ws'));
const { config } = require(path.join(NODEJS_DIR, 'src', 'config'));

const GW_HOST = process.env.GATEWAY_HOST || '127.0.0.1';
const GW_PORT = Number(process.env.GATEWAY_PORT || config.gateway.port || 3000);
const GW_BASE = `http://${GW_HOST}:${GW_PORT}`;
const GW_WS = `ws://${GW_HOST}:${GW_PORT}`;

const USE_COLOR = !process.env.NO_COLOR;
const C = {
  reset: USE_COLOR ? '\x1b[0m' : '',
  green: USE_COLOR ? '\x1b[32m' : '',
  bright: USE_COLOR ? '\x1b[92m' : '',
  yellow: USE_COLOR ? '\x1b[33m' : '',
  red: USE_COLOR ? '\x1b[31m' : '',
  cyan: USE_COLOR ? '\x1b[36m' : '',
  dim: USE_COLOR ? '\x1b[2m' : '',
};

const badge = {
  ok: `${C.bright}[OK]${C.reset}`,
  pass: `${C.bright}[PASS]${C.reset}`,
  fail: `${C.red}[FAIL]${C.reset}`,
  warn: `${C.yellow}[WARNING]${C.reset}`,
  online: `${C.bright}[ONLINE]${C.reset}`,
  offline: `${C.red}[OFFLINE]${C.reset}`,
  info: `${C.cyan}[INFO]${C.reset}`,
};

let rl;
const ask = (p) => new Promise((r) => rl.question(`${C.green}${p}${C.reset}`, (a) => r(a.trim())));
const pause = () => ask('\nPress Enter to continue...');
const line = (ch = '-', w = 71) => ch.repeat(w);

function printBanner() {
  console.log(`${C.bright}
+${line('=', 69)}+
|           KAIROS GATEWAY -- MANAGEMENT & MONITORING CLI             |
|        Live Observer & Admin Client for http://${GW_HOST}:${String(GW_PORT).padEnd(5)}       |
+${line('=', 69)}+${C.reset}`);
}

function printSection(title) {
  console.log(`\n${C.bright}+${line('-', 69)}+`);
  console.log(`| ${title.padEnd(67)} |`);
  console.log(`+${line('-', 69)}+${C.reset}`);
}

async function api(route, { method = 'GET', body, timeoutMs = 2000 } = {}) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  const t0 = performance.now();
  try {
    const headers = { Accept: 'application/json' };
    const init = { method, headers, signal: controller.signal };
    if (body !== undefined) {
      headers['Content-Type'] = 'application/json';
      init.body = JSON.stringify(body);
    }
    const res = await fetch(`${GW_BASE}${route}`, init);
    const text = await res.text();
    const data = text ? JSON.parse(text) : {};
    return { ok: res.ok, status: res.status, ms: Math.round(performance.now() - t0), data };
  } catch (err) {
    return { ok: false, status: 0, ms: Math.round(performance.now() - t0), error: err.message };
  } finally {
    clearTimeout(timer);
  }
}

async function probe(url, timeoutMs = 1500) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  const t0 = performance.now();
  try {
    const res = await fetch(url, { signal: controller.signal });
    const text = await res.text();
    const data = text ? JSON.parse(text) : {};
    return { ok: res.ok, status: res.status, ms: Math.round(performance.now() - t0), data };
  } catch (err) {
    return { ok: false, status: 0, ms: Math.round(performance.now() - t0), error: err.message };
  } finally {
    clearTimeout(timer);
  }
}

// [1] Gateway Status & Health
async function menuStatus() {
  printSection('[1] GATEWAY STATUS & HEALTH (LIVE)');
  const health = await api('/health');
  const status = health.ok ? await api('/status') : { ok: false };
  const summary = health.ok ? await api('/api/dashboard/summary') : { ok: false };
  const entropy = await probe(`${config.entropy.url}/health`);
  const ml = await probe(`${config.ml.url}/health`);

  console.log(`Gateway Endpoint     : ${GW_BASE}`);
  console.log(`Gateway Uptime       : ${health.ok ? `${health.data.uptime_seconds}s` : 'N/A'}`);
  console.log(`Registered Devices   : ${summary.ok ? summary.data.devices : 'N/A'}`);
  console.log(`Active Sessions      : ${status.ok ? status.data.activeSessions : 'N/A'}`);
  console.log(`Connected WebSockets : ${status.ok ? status.data.connectedWebSockets : 'N/A'}`);
  console.log(`Blocked IPs          : ${summary.ok ? summary.data.blockedIPs : 'N/A'}`);
  console.log(`ML Degraded Mode     : ${status.ok ? (status.data.dependencies.ml.degraded ? `${badge.warn} YES` : `${badge.pass} NO`) : 'N/A'}`);

  console.log('\nSubsystem Health Table:');
  const rows = [
    ['Gateway Server', health.ok ? badge.online : badge.offline, health.ok ? `${health.ms} ms` : (health.error || 'Unreachable')],
    ['REST API', status.ok ? badge.online : badge.offline, status.ok ? `v${status.data.version}` : 'Offline'],
    ['WebSocket Server', status.ok ? badge.online : badge.offline, status.ok ? `${status.data.connectedWebSockets} connected` : 'Offline'],
    ['Entropy Module (:8080)', entropy.ok ? badge.online : badge.offline, entropy.ok ? `${entropy.ms} ms` : (entropy.error || 'Unreachable')],
    ['ML Service (:5000)', ml.ok ? badge.online : badge.offline, ml.ok ? `${ml.ms} ms` : (ml.error || 'Unreachable')],
    ['DTRE Engine', health.ok ? badge.online : badge.offline, health.ok ? 'Embedded in Gateway' : 'Gateway offline'],
  ];
  for (const [name, st, detail] of rows) {
    console.log(`  ${name.padEnd(24)} ${st.padEnd(20)} ${detail}`);
  }
  await pause();
}

// [2] Module Connectivity & Integration
async function menuConnectivity() {
  printSection('[2] MODULE CONNECTIVITY & INTEGRATION');
  const gw = await api('/health');
  const entropy = await probe(`${config.entropy.url}/health`);
  const ml = await probe(`${config.ml.url}/health`);
  console.log(`Gateway (:3000)        : ${gw.ok ? badge.online : badge.offline} (${gw.ms} ms)`);
  console.log(`Entropy Module (:8080) : ${entropy.ok ? badge.online : badge.offline} (${entropy.ms} ms)`);
  console.log(`ML Service (:5000)     : ${ml.ok ? badge.online : badge.offline} (${ml.ms} ms)`);
  console.log(`Entropy Bridge         : ${badge.info} HTTP REST (${config.entropy.url})`);
  await pause();
}

// [3] Live Device Manager
async function menuDevices() {
  while (true) {
    printSection('[3] LIVE GATEWAY -- DEVICE MANAGER');
    const r = await api('/api/devices');
    if (!r.ok) {
      console.log(`${badge.offline} Could not query live Gateway at ${GW_BASE}`);
      await pause();
      return;
    }
    const devices = r.data.devices || [];
    console.log(`Registered Devices: ${devices.length}\n`);
    console.log('DEVICE ID      NAME                  AUTH     WS     LAST SEEN');
    console.log(line('-', 69));
    for (const d of devices) {
      const name = String((d.metadata && d.metadata.name) || d.deviceId).slice(0, 20);
      console.log(
        `${d.deviceId.padEnd(14)} ${name.padEnd(21)} ${(d.authenticated ? 'AUTH' : 'NO').padEnd(8)} ${(d.connected ? 'UP' : 'DOWN').padEnd(6)} ${d.lastSeen || '-'}`
      );
    }
    console.log('\n[1] Refresh  [2] View Details  [3] Disconnect  [4] Revoke/Unregister  [5] NUKE ALL  [0] Back');
    const ch = await ask('\nSelect option: ');
    if (ch === '0') return;
    if (ch === '1') continue;
    if (ch === '2') {
      const id = await ask('Device ID: ');
      const det = await api(`/api/devices/${encodeURIComponent(id)}`);
      console.log(det.ok ? JSON.stringify(det.data, null, 2) : `${badge.warn} ${det.data.error || det.error}`);
    } else if (ch === '3') {
      const id = await ask('Device ID to disconnect: ');
      const res = await api(`/api/devices/${encodeURIComponent(id)}/disconnect`, { method: 'POST' });
      console.log(res.ok ? `${badge.ok} Disconnected ${id} (${res.data.socketsClosed} socket(s)).` : `${badge.fail} ${res.data.error || res.error}`);
    } else if (ch === '4') {
      const id = await ask('Device ID to REVOKE/UNREGISTER: ');
      const conf = await ask(`Type YES to permanently revoke '${id}' from live Gateway: `);
      if (conf === 'YES') {
        const res = await api(`/api/devices/${encodeURIComponent(id)}/revoke`, { method: 'POST' });
        console.log(res.ok ? `${badge.ok} Revoked ${id} (${res.data.sessionsTerminated} session(s) terminated).` : `${badge.fail} ${res.data.error || res.error}`);
      } else {
        console.log(`${badge.info} Cancelled.`);
      }
    } else if (ch === '5') {
      console.log(`\n${badge.warn} WARNING: This will PERMANENTLY unregister ALL devices, clear ALL auth states, terminate ALL sessions, and disconnect ALL device WebSockets on the live Gateway.`);
      console.log(`${badge.info} VirtualIoTSim local storage, Gateway config, ML, and Entropy are NOT affected.`);
      const conf = await ask('Type NUKE to confirm: ');
      if (conf === 'NUKE') {
        const res = await api('/api/devices/nuke', { method: 'POST' });
        console.log(res.ok ? `${badge.ok} Gateway nuked: ${res.data.devicesRemoved} device(s), ${res.data.sessionsTerminated} session(s), ${res.data.socketsClosed} socket(s) cleared.` : `${badge.fail} ${res.data.error || res.error}`);
      } else {
        console.log(`${badge.info} Cancelled.`);
      }
    }
    await pause();
  }
}

// [4] Live Session Manager
async function menuSessions() {
  while (true) {
    printSection('[4] LIVE GATEWAY -- SESSION MANAGER');
    const r = await api('/api/sessions');
    if (!r.ok) {
      console.log(`${badge.offline} Could not query live Gateway at ${GW_BASE}`);
      await pause();
      return;
    }
    const sessions = r.data.sessions || [];
    console.log(`Active Sessions: ${sessions.length}\n`);
    console.log('SESSION ID     SOURCE        DESTINATION   ROT  EXPIRES');
    console.log(line('-', 69));
    for (const s of sessions) {
      console.log(
        `${s.sessionId.padEnd(14)} ${String(s.sourceDevice).padEnd(13)} ${String(s.targetDevice).padEnd(13)} ${String(s.rotationCount).padEnd(4)} ${s.expiresAt}`
      );
    }
    console.log('\n[1] Refresh  [2] Details  [3] By Device  [4] Terminate  [0] Back');
    const ch = await ask('\nSelect option: ');
    if (ch === '0') return;
    if (ch === '1') continue;
    if (ch === '2') {
      const id = await ask('Session ID: ');
      const det = await api(`/api/sessions/${encodeURIComponent(id)}`);
      console.log(det.ok ? JSON.stringify(det.data, null, 2) : `${badge.warn} ${det.data.error || det.error}`);
    } else if (ch === '3') {
      const id = await ask('Device ID: ');
      const det = await api(`/api/devices/${encodeURIComponent(id)}/sessions`);
      console.log(det.ok ? JSON.stringify(det.data.sessions, null, 2) : `${badge.warn} ${det.data.error || det.error}`);
    } else if (ch === '4') {
      const id = await ask('Session ID to terminate: ');
      const conf = await ask(`Type YES to terminate session '${id}': `);
      if (conf === 'YES') {
        const res = await api(`/api/sessions/${encodeURIComponent(id)}/terminate`, { method: 'POST' });
        console.log(res.ok ? `${badge.ok} Terminated ${id}` : `${badge.fail} ${res.data.error || res.error}`);
      } else {
        console.log(`${badge.info} Cancelled.`);
      }
    }
    await pause();
  }
}

// [5] Live Event Monitor
async function menuLiveMonitor() {
  printSection('[5] LIVE GATEWAY EVENT MONITOR');
  const filterCat = (await ask('Filter category (blank=ALL): ')).toUpperCase();
  const filterDev = await ask('Filter device ID (blank=ALL): ');
  const filterSes = await ask('Filter session ID (blank=ALL): ');
  const filterMsg = await ask('Filter message ID (blank=ALL): ');
  const wsUrl = `${GW_WS}?deviceId=__monitor__`;

  console.log(`\n${badge.info} Connecting to ${wsUrl} (Press Enter to stop)\n`);
  await new Promise((resolve) => {
    const ws = new WebSocket(wsUrl);
    let closed = false;
    const finish = () => {
      if (closed) return;
      closed = true;
      try { ws.close(); } catch (_e) {}
      process.stdin.removeListener('data', finish);
      resolve();
    };
    process.stdin.once('data', finish);

    ws.on('open', () => console.log(`${badge.online} Subscribed to centralized Gateway event stream.`));
    ws.on('message', (raw) => {
      try {
        const e = JSON.parse(raw.toString('utf8')).event;
        if (!e) return;
        if (filterCat && e.category !== filterCat) return;
        if (filterDev && e.deviceId !== filterDev) return;
        if (filterSes && e.sessionId !== filterSes) return;
        if (filterMsg && e.messageId !== filterMsg) return;
        const t = e.timestamp ? e.timestamp.slice(11, 23) : '';
        console.log(`${C.bright}[${t}] [${e.category}] ${e.event}${C.reset}`);
        if (e.deviceId) console.log(`  Device   : ${e.deviceId}`);
        if (e.sessionId) console.log(`  Session  : ${e.sessionId}`);
        if (e.messageId) console.log(`  Message  : ${e.messageId}`);
        if (e.requestId) console.log(`  Request  : ${e.requestId}`);
      } catch (_err) {}
    });
    ws.on('error', (err) => {
      console.log(`${badge.offline} Monitor error: ${err.message}`);
      finish();
    });
    ws.on('close', finish);
  });
  await pause();
}

// [6] Message & Communication Inspector
async function menuMessages() {
  printSection('[6] MESSAGE & COMMUNICATION INSPECTOR (LIVE)');
  const r = await api('/api/events?category=MESSAGE&limit=30');
  if (!r.ok) {
    console.log(`${badge.offline} Live Gateway unreachable.`);
  } else if (r.data.events.length === 0) {
    console.log('No MESSAGE events recorded yet.');
  } else {
    for (const e of r.data.events) {
      console.log(`  [${e.timestamp.slice(11, 23)}] ${e.event.padEnd(18)} msg=${e.messageId || '-'} ses=${e.sessionId || '-'} dev=${e.deviceId || '-'}`);
    }
  }
  await pause();
}

// [7] ML Integration & Degraded Mode Status
async function menuMLStatus() {
  printSection('[7] ML INTEGRATION & DEGRADED MODE STATUS');
  const status = await api('/status');
  if (!status.ok) console.log(`${badge.offline} Live Gateway unreachable.`);
  else console.log(JSON.stringify(status.data.dependencies.ml, null, 2));
  await pause();
}

// [8] DTRE & Security Action Inspector
async function menuSecurityEvents() {
  printSection('[8] DTRE & SECURITY ACTION INSPECTOR (LIVE)');
  const r = await api('/api/events?category=SECURITY&limit=30');
  if (!r.ok) console.log(`${badge.offline} Live Gateway unreachable.`);
  else if (r.data.events.length === 0) console.log('No SECURITY events recorded yet.');
  else {
    for (const e of r.data.events) {
      console.log(`  [${e.timestamp.slice(11, 23)}] ${e.event} dev=${e.deviceId || '-'} ${JSON.stringify(e.details)}`);
    }
  }
  await pause();
}

// [9] Blocklist & Rate Limiter Status
async function menuBlocklist() {
  printSection('[9] BLOCKLIST & RATE LIMITER STATUS (LIVE)');
  const r = await api('/api/dashboard/blocklist');
  if (!r.ok) {
    console.log(`${badge.offline} Live Gateway unreachable.`);
    await pause();
    return;
  }
  const list = r.data.blocklist || [];
  console.log(`Blocked IPs: ${list.length}`);
  for (const e of list) {
    console.log(`  - ${e.ip} expires=${e.expiresAt || '-'}`);
  }
  const ip = await ask('\nEnter IP to unblock (or Enter to go back): ');
  if (ip) {
    const del = await api(`/api/dashboard/blocklist/${encodeURIComponent(ip)}`, { method: 'DELETE' });
    console.log(del.ok ? `${badge.ok} Unblocked ${ip}` : `${badge.warn} ${del.data.error || del.error}`);
  }
  await pause();
}

// [10] Gateway Logs & Event Timeline
async function menuLogs() {
  printSection('[10] GATEWAY LOGS & EVENT TIMELINE (LIVE)');
  const cat = (await ask('Category filter (blank=ALL): ')).toUpperCase();
  const qs = cat ? `?category=${encodeURIComponent(cat)}&limit=30` : '?limit=30';
  const r = await api(`/api/events${qs}`);
  if (r.ok) {
    console.log(`\nCentralized Events (${r.data.events.length}):`);
    for (const e of r.data.events) {
      console.log(`  [${e.timestamp.slice(11, 23)}] [${e.category}] ${e.event} dev=${e.deviceId || '-'} ses=${e.sessionId || '-'} msg=${e.messageId || '-'}`);
    }
  }
  const logFile = path.resolve(NODEJS_DIR, config.data.log_path);
  if (fs.existsSync(logFile)) {
    console.log(`\nTail of ${logFile}:`);
    fs.readFileSync(logFile, 'utf8').trim().split(/\r?\n/).slice(-10).forEach((l) => console.log(`  ${l}`));
  }
  await pause();
}

// [11] Gateway Validation Suite
async function menuValidation() {
  printSection('[11] GATEWAY VALIDATION SUITE');
  const gw = await api('/health');
  console.log(`  ${gw.ok ? badge.pass : badge.warn} Live Gateway /health (${gw.ok ? 'ONLINE' : 'not running'})`);
  console.log(`\nRunning automated Jest unit + E2E integration suite (nodejs/)...`);
  const run = spawnSync(process.platform === 'win32' ? 'npm.cmd' : 'npm', ['test'], {
    cwd: NODEJS_DIR,
    stdio: 'inherit',
    shell: process.platform === 'win32',
  });
  if (run.error) {
    console.log(`\n${badge.fail} Spawn/execution error: ${run.error.message}`);
  } else if (run.signal) {
    console.log(`\n${badge.fail} Validation suite terminated by signal ${run.signal}.`);
  } else if (run.status === 0) {
    console.log(`\n${badge.pass} Validation suite passed (exit code 0).`);
  } else {
    console.log(`\n${badge.fail} Validation suite failed with exit code ${run.status}.`);
  }
  await pause();
}

async function main() {
  rl = readline.createInterface({ input: process.stdin, output: process.stdout });
  try {
    while (true) {
      printBanner();
      console.log(`
  [1]  Gateway Status & Health
  [2]  Module Connectivity & Integration
  [3]  Live Device Manager
  [4]  Live Session Manager
  [5]  Live Event Monitor
  [6]  Message & Communication Inspector
  [7]  ML Integration & Degraded Mode Status
  [8]  DTRE & Security Action Inspector
  [9]  Blocklist & Rate Limiter Status
  [10] Gateway Logs & Event Timeline
  [11] Gateway Validation Suite

  [0]  Exit (leaves running Gateway untouched)
`);
      const ch = await ask('Select option: ');
      switch (ch) {
        case '1': await menuStatus(); break;
        case '2': await menuConnectivity(); break;
        case '3': await menuDevices(); break;
        case '4': await menuSessions(); break;
        case '5': await menuLiveMonitor(); break;
        case '6': await menuMessages(); break;
        case '7': await menuMLStatus(); break;
        case '8': await menuSecurityEvents(); break;
        case '9': await menuBlocklist(); break;
        case '10': await menuLogs(); break;
        case '11': await menuValidation(); break;
        case '0':
          console.log(`${C.bright}Exiting Gateway CLI. Running Gateway server is unaffected.${C.reset}`);
          return;
        default:
          console.log(`${badge.warn} Invalid option '${ch}'. Enter 0-11.`);
      }
    }
  } finally {
    rl.close();
  }
}

if (require.main === module) {
  main().catch((err) => {
    console.error(`${badge.fail} ${err.message}`);
    process.exit(1);
  });
}
