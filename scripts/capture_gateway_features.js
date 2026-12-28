'use strict';

/**
 * Standalone, reproducible 12-feature Gateway traffic collector (Option A).
 *
 * Drives the REAL Node.js FeatureExtractor across simulated Gateway sessions
 * (benign varied sessions, repeated "Hello"/keepalives, early-session bursts,
 * DOS floods, PORT_SCAN sweeps, and BRUTE_FORCE login sequences) and exports a
 * labeled CSV compatible with `python/training/train.py --data <file>`.
 *
 * Guarantees:
 *   - Never touches live Gateway runtime or python/models/.
 *   - Never records or stores plaintext payloads.
 *   - Uses exact FEATURE_ORDER from nodejs/src/monitoring/featureExtractor.js.
 *
 * Usage:
 *   node scripts/capture_gateway_features.js
 *   node scripts/capture_gateway_features.js --out python/data/captured/gateway_12f_dataset.csv --scale 2 --seed 42
 */

const fs = require('fs');
const path = require('path');
const { FeatureExtractor, FEATURE_ORDER } = require('../nodejs/src/monitoring/featureExtractor');

function parseArgs(argv) {
  const args = {
    out: path.resolve(__dirname, '..', 'python', 'data', 'captured', 'gateway_12f_dataset.csv'),
    scale: 1,
    seed: 42,
  };
  for (let i = 2; i < argv.length; i += 1) {
    if (argv[i] === '--out' && argv[i + 1]) {
      args.out = path.resolve(argv[i + 1]);
      i += 1;
    } else if (argv[i] === '--scale' && argv[i + 1]) {
      args.scale = Math.max(1, Number(argv[i + 1]) || 1);
      i += 1;
    } else if (argv[i] === '--seed' && argv[i + 1]) {
      args.seed = Number(argv[i + 1]) || 42;
      i += 1;
    }
  }
  return args;
}

// Deterministic mulberry32 PRNG for reproducible captures
function createRng(seed) {
  let state = seed >>> 0;
  return () => {
    state += 0x6d2b79f5;
    let t = state;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function randRange(rng, lo, hi) {
  return lo + rng() * (hi - lo);
}

function randInt(rng, lo, hi) {
  return Math.floor(randRange(rng, lo, hi + 1));
}

function pick(rng, arr) {
  return arr[randInt(rng, 0, arr.length - 1)];
}

function emitRow(rows, fe, sessionId, byteLength, protocol, ts, label) {
  if (typeof fe.isWarmup === 'function' && fe.isWarmup(sessionId)) {
    return;
  }
  const f = fe.extract({ sessionId, dataLength: byteLength, protocol, timestamp: ts });
  rows.push({ features: f, label });
}

function generateDataset({ scale = 1, seed = 42 } = {}) {
  const rng = createRng(seed);
  const rows = [];
  let sessionCounter = 0;
  const baseTs = Date.UTC(2026, 11, 28, 0, 0, 0);

  const nextSession = (prefix) => {
    sessionCounter += 1;
    return `${prefix}_${sessionCounter}`;
  };

  // 1. Benign: standard varied bidirectional IoT sessions
  const nStd = 220 * scale;
  for (let s = 0; s < nStd; s += 1) {
    const fe = new FeatureExtractor();
    const sid = nextSession('benign_std');
    const proto = pick(rng, ['websocket', 'websocket', 'tcp', 'udp', 'icmp']);
    const port = proto === 'websocket' ? 3000 : pick(rng, [80, 443, 1883, 8080]);
    const dests = Array.from({ length: randInt(rng, 1, 3) }, (_, i) => `SENSOR_${i + 1}`);
    const nPkts = randInt(rng, 8, 28);
    let ts = baseTs + s * 60000;
    for (let p = 0; p < nPkts; p += 1) {
      ts += randInt(rng, 250, 2500);
      const len = randInt(rng, 48, 900);
      const dir = rng() < 0.5 ? 'outbound' : 'inbound';
      fe.recordPacket({ sessionId: sid, byteLength: len, direction: dir, destination: pick(rng, dests), port, timestamp: ts });
      emitRow(rows, fe, sid, len, proto, ts, 'BENIGN');
    }
  }

  // 2. Benign: repeated short "Hello" / periodic keepalives (one-way & bidirectional)
  const nKeep = 180 * scale;
  for (let s = 0; s < nKeep; s += 1) {
    const fe = new FeatureExtractor();
    const sid = nextSession('benign_keep');
    const proto = pick(rng, ['websocket', 'websocket', 'websocket', 'tcp']);
    const port = proto === 'websocket' ? 3000 : 1883;
    const msgLen = pick(rng, [5, 16, 48, 96, 120, 128, 175]);
    const intervalMs = pick(rng, [150, 500, 1000, 2000, 5000]);
    const oneWay = rng() < 0.6;
    const fixedDir = rng() < 0.5 ? 'outbound' : 'inbound';
    const nPkts = randInt(rng, 3, 12);
    let ts = baseTs + s * 30000;
    for (let p = 0; p < nPkts; p += 1) {
      ts += intervalMs;
      const dir = oneWay ? fixedDir : (p % 2 === 0 ? 'outbound' : 'inbound');
      fe.recordPacket({ sessionId: sid, byteLength: msgLen, direction: dir, destination: 'SENSOR_002', port, timestamp: ts });
      emitRow(rows, fe, sid, msgLen, proto, ts, 'BENIGN');
    }
  }

  // 3. Attack: DOS floods (high rate, small-to-large packets, concentrated destination)
  const nDos = 100 * scale;
  for (let s = 0; s < nDos; s += 1) {
    const fe = new FeatureExtractor();
    const sid = nextSession('dos');
    const proto = pick(rng, ['tcp', 'udp', 'websocket']);
    const port = pick(rng, [80, 443, 3000]);
    const msgLen = pick(rng, [60, 64, 512, 1400]);
    const nPkts = randInt(rng, 25, 60);
    let ts = baseTs + s * 20000;
    // Simulate a realistic burst (sub-millisecond spacing -> >1000 pkt/s)
    const burstDurationMs = randInt(rng, 10, 20);
    for (let p = 0; p < nPkts; p += 1) {
      const step = p % 3 === 0 ? 1 : 0;
      ts += p < nPkts - 1 ? step : Math.max(1, burstDurationMs - Math.floor(nPkts / 3));
      fe.recordPacket({ sessionId: sid, byteLength: msgLen, direction: 'outbound', destination: 'gateway', port, timestamp: ts });
      if (p >= 12) {
        emitRow(rows, fe, sid, msgLen, proto, ts, 'DOS');
      }
    }
  }

  // 4. Attack: PORT_SCAN sweeps (high destination diversity + port spread)
  const nScan = 100 * scale;
  for (let s = 0; s < nScan; s += 1) {
    const fe = new FeatureExtractor();
    const sid = nextSession('scan');
    const proto = 'tcp';
    const nPkts = randInt(rng, 55, 110);
    let ts = baseTs + s * 20000;
    for (let p = 0; p < nPkts; p += 1) {
      ts += randInt(rng, 10, 80);
      const dst = `10.0.${randInt(rng, 1, 4)}.${(p % 200) + 1}`;
      const port = 20 + ((p * 7) % 1000);
      fe.recordPacket({ sessionId: sid, byteLength: randInt(rng, 44, 68), direction: 'outbound', destination: dst, port, timestamp: ts });
      if (p >= 35) {
        emitRow(rows, fe, sid, 60, proto, ts, 'PORT_SCAN');
      }
    }
  }

  // 5. Attack: BRUTE_FORCE (repeated failed login attempts)
  const nBrute = 100 * scale;
  for (let s = 0; s < nBrute; s += 1) {
    const fe = new FeatureExtractor();
    const sid = nextSession('brute');
    const proto = pick(rng, ['tcp', 'websocket']);
    const port = proto === 'tcp' ? 22 : 3000;
    const nPkts = randInt(rng, 14, 35);
    let ts = baseTs + s * 20000;
    for (let p = 0; p < nPkts; p += 1) {
      ts += randInt(rng, 80, 600);
      const len = randInt(rng, 180, 360);
      fe.recordPacket({ sessionId: sid, byteLength: len, direction: 'outbound', destination: 'gateway', port, failedLogin: true, timestamp: ts });
      if (p >= 11) {
        emitRow(rows, fe, sid, len, proto, ts, 'BRUTE_FORCE');
      }
    }
  }

  return rows;
}

function writeCsv(rows, outPath) {
  fs.mkdirSync(path.dirname(outPath), { recursive: true });
  const header = [...FEATURE_ORDER, 'Label'].join(',');
  const lines = [header];
  for (const r of rows) {
    const vals = FEATURE_ORDER.map((k) => r.features[k]);
    vals.push(r.label);
    lines.push(vals.join(','));
  }
  fs.writeFileSync(outPath, `${lines.join('\n')}\n`, 'utf8');
}

function main() {
  const args = parseArgs(process.argv);
  const rows = generateDataset({ scale: args.scale, seed: args.seed });
  writeCsv(rows, args.out);

  const counts = {};
  for (const r of rows) {
    counts[r.label] = (counts[r.label] || 0) + 1;
  }
  console.log(`[capture] Wrote ${rows.length} rows to ${args.out}`);
  console.log(`[capture] Label counts:`, counts);
}

if (require.main === module) {
  main();
}

module.exports = { generateDataset, writeCsv };
