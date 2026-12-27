'use strict';

const PROTOCOL_ENCODING = {
  websocket: 0,
  tcp: 1,
  udp: 2,
  icmp: 3,
};

const FEATURE_ORDER = [
  'data_length',
  'protocol_encoded',
  'packet_rate',
  'avg_packet_size',
  'destination_diversity',
  'failed_logins',
  'session_duration',
  'total_packets',
  'packet_size_entropy',
  'port_spread_count',
  'bidirectional_byte_ratio',
  'packet_iat_entropy',
];

function shannonEntropy(values) {
  if (!values || values.length === 0) {
    return 0;
  }
  const counts = new Map();
  for (const v of values) {
    counts.set(v, (counts.get(v) || 0) + 1);
  }
  const total = values.length;
  let entropy = 0;
  for (const count of counts.values()) {
    const p = count / total;
    entropy -= p * Math.log2(p);
  }
  return Number(entropy.toFixed(6));
}

class FeatureExtractor {
  constructor(options = {}) {
    this.maxSamples = options.maxSamples || 256;
    this.minPacketsForRate = options.minPacketsForRate !== undefined ? options.minPacketsForRate : 2;
    this.sessions = new Map();
  }

  isWarmup(sessionId) {
    const state = this.sessions.get(sessionId);
    return !state || state.totalPackets < this.minPacketsForRate;
  }

  _getOrCreateState(sessionId, now = Date.now()) {
    let state = this.sessions.get(sessionId);
    if (!state) {
      state = {
        startedAt: now,
        lastPacketAt: null,
        totalPackets: 0,
        bytesSent: 0,
        bytesReceived: 0,
        failedLogins: 0,
        destinations: new Set(),
        ports: new Set(),
        packetSizes: [],
        interArrivalTimes: [],
      };
      this.sessions.set(sessionId, state);
    }
    return state;
  }

  recordPacket({
    sessionId,
    byteLength = 0,
    direction = 'outbound',
    destination = null,
    port = null,
    failedLogin = false,
    timestamp = Date.now(),
  } = {}) {
    if (!sessionId) {
      throw new Error('sessionId is required');
    }
    const state = this._getOrCreateState(sessionId, timestamp);
    state.totalPackets += 1;

    const size = Math.max(0, Number(byteLength) || 0);
    if (direction === 'inbound') {
      state.bytesReceived += size;
    } else {
      state.bytesSent += size;
    }

    if (destination) {
      state.destinations.add(String(destination));
    }
    if (port !== null && port !== undefined) {
      state.ports.add(Number(port));
    }
    if (failedLogin) {
      state.failedLogins += 1;
    }

    state.packetSizes.push(Math.round(size));
    if (state.packetSizes.length > this.maxSamples) {
      state.packetSizes.shift();
    }

    if (state.lastPacketAt !== null) {
      const iat = Math.max(0, Math.round(timestamp - state.lastPacketAt));
      state.interArrivalTimes.push(iat);
      if (state.interArrivalTimes.length > this.maxSamples) {
        state.interArrivalTimes.shift();
      }
    }
    state.lastPacketAt = timestamp;
  }

  /**
   * Extract the 12-feature dictionary matching python/ml_service/constants.py.
   * Never logs or stores plaintext payloads.
   */
  extract({
    sessionId,
    dataLength = 0,
    protocol = 'websocket',
    timestamp = Date.now(),
    overrides = {},
  } = {}) {
    if (!sessionId) {
      throw new Error('sessionId is required');
    }

    const state = this._getOrCreateState(sessionId, timestamp);
    const totalBytes = state.bytesSent + state.bytesReceived;
    const totalPackets = state.totalPackets;
    const elapsedMs = Math.max(0, timestamp - state.startedAt);
    const inWarmup = totalPackets < this.minPacketsForRate;
    const durationSec = inWarmup ? elapsedMs / 1000 : Math.max(0.001, elapsedMs / 1000);
    const packetRate = inWarmup ? 0 : Number((totalPackets / durationSec).toFixed(4));

    const features = {
      data_length: Math.min(65535, Math.max(0, Math.round(Number(dataLength) || 0))),
      protocol_encoded: PROTOCOL_ENCODING[String(protocol).toLowerCase()] ?? 0,
      packet_rate: packetRate,
      avg_packet_size: totalPackets > 0 ? Math.min(65535, Number((totalBytes / totalPackets).toFixed(4))) : 0,
      destination_diversity: Math.min(255, state.destinations.size),
      failed_logins: state.failedLogins,
      session_duration: Number(durationSec.toFixed(4)),
      total_packets: totalPackets,
      packet_size_entropy: shannonEntropy(state.packetSizes),
      port_spread_count: state.ports.size,
      bidirectional_byte_ratio:
        state.bytesReceived > 0
          ? Number(Math.min(state.bytesSent / state.bytesReceived, 100).toFixed(4))
          : state.bytesSent > 0
            ? Number(Math.min(state.bytesSent, 100).toFixed(4))
            : 1,
      packet_iat_entropy: shannonEntropy(state.interArrivalTimes),
      ...overrides,
    };

    return features;
  }

  toVector(features) {
    return FEATURE_ORDER.map((key) => Number(features[key] ?? 0));
  }

  clearSession(sessionId) {
    return this.sessions.delete(sessionId);
  }
}

module.exports = {
  FeatureExtractor,
  PROTOCOL_ENCODING,
  FEATURE_ORDER,
  shannonEntropy,
};
