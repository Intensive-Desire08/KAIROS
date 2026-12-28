'use strict';

/**
 * KAIROS — Virtual IoT Device Simulator (VirtualIoTSim)
 * Manages multiple persistent Ed25519 virtual IoT devices communicating with
 * the actual running KAIROS Gateway over REST + WebSocket.
 */

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const readline = require('readline');

const NODEJS_DIR = path.resolve(__dirname, '..', 'nodejs');
const WebSocket = require(path.join(NODEJS_DIR, 'node_modules', 'ws'));
const { EndpointSession } = require('./lib/endpointSession');

const DEFAULT_GATEWAY_HOST = process.env.GATEWAY_HOST || '127.0.0.1';
const DEFAULT_GATEWAY_PORT = Number(process.env.GATEWAY_PORT || 3000);
const STORE_PATH = path.resolve(__dirname, 'data', 'virtual_devices.json');
const HISTORY_PATH = path.resolve(__dirname, 'data', 'message_history.json');
const SIM_LOG_PATH = path.resolve(__dirname, 'logs', 'virtual_iot_sim.log');

function writeJsonAtomic(filePath, data, { mode } = {}) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  const tmpPath = `${filePath}.${process.pid}.${Date.now()}.tmp`;
  const opts = mode !== undefined ? { encoding: 'utf8', mode } : { encoding: 'utf8' };
  fs.writeFileSync(tmpPath, JSON.stringify(data, null, 2), opts);
  if (mode !== undefined && process.platform !== 'win32') {
    fs.chmodSync(tmpPath, mode);
  }
  fs.renameSync(tmpPath, filePath);
}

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
  fail: `${C.red}[FAIL]${C.reset}`,
  warn: `${C.yellow}[WARN]${C.reset}`,
  online: `${C.bright}[ONLINE]${C.reset}`,
  offline: `${C.red}[OFFLINE]${C.reset}`,
  info: `${C.cyan}[INFO]${C.reset}`,
};

const { EventEmitter } = require('events');

class DeviceStore {
  constructor(filePath = STORE_PATH) {
    this.filePath = filePath;
    this.devices = new Map();
    this.nextSequence = 1;
    this._load();
  }

  _load() {
    this.devices = new Map();
    try {
      if (!fs.existsSync(this.filePath)) return;
      const raw = JSON.parse(fs.readFileSync(this.filePath, 'utf8'));
      for (const [id, rec] of Object.entries(raw.devices || {})) {
        this.devices.set(id, rec);
      }
      if (Number.isInteger(raw.nextSequence) && raw.nextSequence > 0) {
        this.nextSequence = raw.nextSequence;
      }
      this._syncSequence();
    } catch (_err) {
      // ignore corrupt file
    }
  }

  _syncSequence() {
    for (const id of this.devices.keys()) {
      const m = /^SENSOR_(\d+)$/.exec(id);
      if (m) {
        const n = Number(m[1]);
        if (n >= this.nextSequence) this.nextSequence = n + 1;
      }
    }
  }

  _allocateId() {
    this._syncSequence();
    let candidate;
    do {
      candidate = `SENSOR_${String(this.nextSequence).padStart(3, '0')}`;
      this.nextSequence += 1;
    } while (this.devices.has(candidate));
    return candidate;
  }

  _save() {
    writeJsonAtomic(this.filePath, {
      _warning: 'DEVELOPMENT-ONLY STORAGE: Ed25519 private keys are stored in plaintext JSON. Use OS keystore/HSM in production.',
      nextSequence: this.nextSequence,
      devices: Object.fromEntries(this.devices.entries()),
    }, { mode: 0o600 });
  }

  create(name, type = 'sensor', customId = null) {
    this._load();
    const id = customId || this._allocateId();
    if (this.devices.has(id)) {
      throw new Error(`Device ID '${id}' already exists`);
    }
    const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519', {
      publicKeyEncoding: { type: 'spki', format: 'pem' },
      privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    });
    const record = {
      deviceId: id,
      name: name || id,
      type,
      publicKey,
      privateKey,
      createdAt: new Date().toISOString(),
      registered: false,
      authenticated: false,
      sessionId: null,
      suite: null,
      expiresAt: null,
    };
    this.devices.set(id, record);
    this._syncSequence();
    this._save();
    return record;
  }

  rename(id, newName) {
    this._load();
    const rec = this.devices.get(id);
    if (!rec) return null;
    rec.name = String(newName || '').trim() || rec.deviceId;
    this._save();
    return rec;
  }

  delete(id) {
    this._load();
    const existed = this.devices.delete(id);
    if (existed) this._save();
    return existed;
  }

  nuke() {
    this.devices = new Map();
    this.nextSequence = 1;
    this._save();
  }

  get(id) {
    this._load();
    return this.devices.get(id) || null;
  }

  update(id, patch) {
    this._load();
    const rec = this.devices.get(id);
    if (!rec) return null;
    Object.assign(rec, patch);
    this._save();
    return rec;
  }

  list() {
    this._load();
    return Array.from(this.devices.values());
  }
}

class VirtualIoTSimulator extends EventEmitter {
  constructor(options = {}) {
    super();
    this.host = options.host || DEFAULT_GATEWAY_HOST;
    this.port = options.port || DEFAULT_GATEWAY_PORT;
    this.store = options.store || new DeviceStore(options.storePath || STORE_PATH);
    this.sockets = new Map(); // deviceId -> WebSocket
    this.history = [];
    this.events = [];
    this.inbox = new Map(); // deviceId -> Array<msg>
    this.sessionStates = new Map(); // deviceId -> Map<sessionId, runtime D10 key/epoch state (in-memory only)>
    this.events = [];
    this.endpointSessions = new Map();
  }

  _getSessionState(deviceId, sessionId) {
    if (!this.sessionStates.has(deviceId)) {
      this.sessionStates.set(deviceId, new Map());
    }
    const perDevice = this.sessionStates.get(deviceId);
    if (!perDevice.has(sessionId)) {
      perDevice.set(sessionId, {
        activeKey: null,
        keyEpoch: 1,
        pendingRotation: null,
        lastCommittedRotationId: null,
        lastAbortedRotationId: null,
        status: 'active',
      });
    }
    return perDevice.get(sessionId);
  }

  getSessionState(deviceId, sessionId) {
    const perDevice = this.sessionStates.get(deviceId);
    const st = perDevice ? perDevice.get(sessionId) : null;
    if (!st) return null;
    // Never expose raw key buffers
    return {
      keyEpoch: st.keyEpoch,
      status: st.status,
      hasActiveKey: Boolean(st.activeKey),
      hasPendingRotation: Boolean(st.pendingRotation),
      pendingRotationId: st.pendingRotation ? st.pendingRotation.rotationId : null,
      pendingEpoch: st.pendingRotation ? st.pendingRotation.epoch : null,
      lastCommittedRotationId: st.lastCommittedRotationId,
      lastAbortedRotationId: st.lastAbortedRotationId,
    };
  }

  deleteDevice(deviceId) {
    this.disconnect(deviceId);
    this.inbox.delete(deviceId);
    this.sessionStates.delete(deviceId);
    this.history = this.history.filter((h) => h.deviceId !== deviceId);
    const deleted = this.store.delete(deviceId);
    if (deleted) {
      this._logEvent('DEVICE_DELETED_LOCAL', deviceId, { gatewayUntouched: true });
    }
    return deleted;
  }

  nukeAllLocal() {
    const count = this.store.list().length;
    this.disconnectAll();
    this.inbox.clear();
    this.sessionStates.clear();
    this.history = [];
    this.events = [];
    this.store.nuke();
    return count;
  }

  get baseUrl() {
    return `http://${this.host}:${this.port}`;
  }

  get wsUrl() {
    return `ws://${this.host}:${this.port}`;
  }

  _logEvent(event, deviceId = null, details = {}) {
    const entry = {
      timestamp: new Date().toISOString(),
      pid: process.pid,
      event,
      deviceId,
      details,
    };
    this.events.push(entry);
    if (this.events.length > 300) this.events.shift();
    try {
      fs.mkdirSync(path.dirname(SIM_LOG_PATH), { recursive: true });
      fs.appendFileSync(SIM_LOG_PATH, `${JSON.stringify(entry)}\n`, 'utf8');
    } catch (_err) {
      // non-fatal diagnostic log error
    }
    this.emit('event', entry);
    return entry;
  }

  async _http(route, method = 'GET', body = undefined, timeoutMs = 3000, extraHeaders = {}) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const headers = { Accept: 'application/json', ...extraHeaders };
      const init = { method, headers, signal: controller.signal };
      if (body !== undefined) {
        headers['Content-Type'] = 'application/json';
        init.body = JSON.stringify(body);
      }
      const res = await fetch(`${this.baseUrl}${route}`, init);
      const text = await res.text();
      const data = text ? JSON.parse(text) : {};
      return { ok: res.ok, status: res.status, data };
    } finally {
      clearTimeout(timer);
    }
  }

  async syncDeviceStatus(deviceId) {
    try {
      const r = await this._http(`/api/devices/${encodeURIComponent(deviceId)}`);
      if (r.status === 404) {
        return {
          gatewayOnline: true,
          registered: false,
          authenticated: false,
          connected: false,
          activeSessions: [],
          syncedAt: new Date().toISOString(),
        };
      }
      if (!r.ok) {
        return { gatewayOnline: false, syncedAt: new Date().toISOString() };
      }
      return {
        gatewayOnline: true,
        registered: true,
        authenticated: Boolean(r.data.authenticated),
        connected: Boolean(r.data.connected),
        activeSessions: Array.isArray(r.data.activeSessions) ? r.data.activeSessions : [],
        syncedAt: new Date().toISOString(),
      };
    } catch (_err) {
      return { gatewayOnline: false, syncedAt: new Date().toISOString() };
    }
  }

  async prepareForMessage(sourceDevice, destinationDevice, log = () => {}, confirmOpenRecipient = null) {
    const srcState = await this.syncDeviceStatus(sourceDevice);
    if (!srcState.gatewayOnline) {
      return { ok: false, reason: 'gateway_unreachable', message: 'Gateway is unreachable; cannot verify state.' };
    }
    if (!srcState.registered) {
      return { ok: false, reason: 'sender_unregistered', message: `Sender '${sourceDevice}' is not registered with Gateway.` };
    }
    if (!srcState.authenticated) {
      return { ok: false, reason: 'sender_unauthenticated', message: `Sender '${sourceDevice}' is not authenticated.` };
    }
    log(`${badge.ok} Sender registered & authenticated`);

    let dstState = null;
    if (destinationDevice === 'gateway') {
      log(`${badge.ok} Recipient is first-class endpoint 'gateway'`);
    } else {
      dstState = await this.syncDeviceStatus(destinationDevice);
      if (!dstState.gatewayOnline) {
        return { ok: false, reason: 'gateway_unreachable', message: 'Gateway is unreachable; cannot verify recipient state.' };
      }
      if (!dstState.registered) {
        return { ok: false, reason: 'recipient_unregistered', message: `Recipient '${destinationDevice}' is not registered with Gateway.` };
      }
      if (!dstState.authenticated) {
        return { ok: false, reason: 'recipient_unauthenticated', message: `Recipient '${destinationDevice}' is not authenticated.` };
      }
      log(`${badge.ok} Recipient registered & authenticated`);
    }

    const session = srcState.activeSessions.find(
      (s) =>
        (s.sourceDevice === sourceDevice && s.targetDevice === destinationDevice) ||
        (s.sourceDevice === destinationDevice && s.targetDevice === sourceDevice)
    );
    if (!session) {
      return {
        ok: false,
        reason: 'no_active_session',
        message: `No active session between '${sourceDevice}' and '${destinationDevice}'. Establish one manually first.`,
      };
    }
    log(`${badge.ok} Active session verified: ${session.sessionId}`);

    if (!this.sockets.has(sourceDevice)) {
      log(`${badge.warn} Sender WebSocket is DOWN. Connecting ${sourceDevice}...`);
      await this.connectWebSocket(sourceDevice);
      log(`${badge.ok} Sender WebSocket connected.`);
    }
    if (destinationDevice !== 'gateway' && dstState && !dstState.connected && !this.sockets.has(destinationDevice)) {
      const shouldOpen = confirmOpenRecipient ? await confirmOpenRecipient(destinationDevice) : false;
      if (shouldOpen) {
        log(`${badge.warn} Connecting recipient ${destinationDevice} in this terminal...`);
        await this.connectWebSocket(destinationDevice);
        log(`${badge.ok} Recipient WebSocket connected.`);
      } else {
        return {
          ok: false,
          reason: 'recipient_offline',
          message: `Recipient '${destinationDevice}' WebSocket is DOWN on the Gateway. Connect it in its own terminal first.`,
        };
      }
    }

    return { ok: true, sessionId: session.sessionId };
  }

  async checkGatewayHealth() {
    try {
      const r = await this._http('/health');
      return r.ok;
    } catch (_err) {
      return false;
    }
  }

  async registerDevice(deviceId) {
    const dev = this.store.get(deviceId);
    if (!dev) throw new Error(`Unknown virtual device: ${deviceId}`);
    const r = await this._http('/api/device/register', 'POST', {
      deviceId: dev.deviceId,
      publicKey: dev.publicKey,
      metadata: { name: dev.name, role: dev.type },
    });
    if (r.ok) {
      this.store.update(deviceId, { registered: true });
      this._logEvent('REGISTER_SUCCESS', deviceId, { requestId: r.data.requestId });
    }
    return r;
  }

  async authenticateDevice(deviceId, { tamperSignature = false } = {}) {
    const dev = this.store.get(deviceId);
    if (!dev) throw new Error(`Unknown virtual device: ${deviceId}`);
    const ch = await this._http('/api/device/challenge', 'POST', { deviceId });
    if (!ch.ok) return ch;

    this._logEvent('CHALLENGE_RECEIVED', deviceId, { challengeId: ch.data.challengeId });
    let sig = crypto.sign(null, Buffer.from(ch.data.nonce, 'utf8'), dev.privateKey).toString('base64');
    if (tamperSignature) {
      sig = Buffer.from('tampered-invalid-signature').toString('base64');
    }

    const auth = await this._http('/api/device/authenticate', 'POST', {
      deviceId,
      challengeId: ch.data.challengeId,
      signature: sig,
    });
    if (auth.ok && auth.data.authenticated) {
      if (auth.data.wsToken) {
        if (!this._wsTokens) this._wsTokens = new Map();
        this._wsTokens.set(deviceId, auth.data.wsToken);
      }
      if (auth.data.restToken) {
        if (!this._restTokens) this._restTokens = new Map();
        this._restTokens.set(deviceId, auth.data.restToken);
      }
      this.store.update(deviceId, { authenticated: true });
      this._logEvent('AUTH_SUCCESS', deviceId, { challengeId: auth.data.challengeId });
    } else {
      this._logEvent('AUTH_FAILED', deviceId, { reason: auth.data.reason });
    }
    return auth;
  }

  async establishSession(sourceDevice, targetDevice) {
    const restToken = this._restTokens && this._restTokens.get(sourceDevice);
    const headers = restToken ? { Authorization: `Bearer ${restToken}` } : {};
    const r = await this._http('/api/session/request', 'POST', {
      sourceDevice,
      targetDevice,
    }, 3000, headers);
    if (r.ok) {
      this.store.update(sourceDevice, {
        sessionId: r.data.sessionId,
        suite: r.data.suite || 'KAIROS-CLASSIC-01',
        expiresAt: r.data.expiresAt,
      });
      this._logEvent('SESSION_ESTABLISHED', sourceDevice, {
        sessionId: r.data.sessionId,
        targetDevice,
      });
    }
    return r;
  }

  async connectWebSocket(deviceId, tokenOverride = null) {
    if (this.sockets.has(deviceId)) return true;
    const token = tokenOverride || (this._wsTokens && this._wsTokens.get(deviceId)) || null;
    if (this._wsTokens) this._wsTokens.delete(deviceId); // single-use
    const headers = token ? { Authorization: `Bearer ${token}` } : {};
    const ws = new WebSocket(this.wsUrl, { headers });

    await new Promise((resolve, reject) => {
      const onOpen = () => {
        ws.off('error', onError);
        resolve();
      };
      const onError = (err) => {
        ws.off('open', onOpen);
        reject(err);
      };
      ws.once('open', onOpen);
      ws.once('error', onError);
    });

    ws.on('message', (raw) => {
      let msg;
      try {
        msg = JSON.parse(raw.toString('utf8'));
      } catch (_err) {
        return;
      }

      if (msg.type === 'device_message') {
        // B-6.1: If encrypted E2E envelope & EndpointSession active, verify replay window & decrypt locally
        const es = msg.session_id ? this._getEndpointSession(deviceId, msg.session_id) : null;
        if (es && msg.ciphertext && msg.nonce && msg.tag) {
          Promise.resolve(es.decryptApplicationMessage(msg)).then((res) => {
            if (!res.accepted) {
              this._logEvent('MESSAGE_REJECTED_LOCAL', deviceId, {
                messageId: msg.message_id,
                sessionId: msg.session_id,
                reason: res.reason,
              });
              return;
            }
            const delivered = { ...msg, plaintext: res.plaintext.toString('utf8') };
            if (!this.inbox.has(deviceId)) this.inbox.set(deviceId, []);
            this.inbox.get(deviceId).push(delivered);
            this.history.push({ direction: 'IN', deviceId, ...delivered });
            this._logEvent('MESSAGE_RECEIVED', deviceId, {
              messageId: msg.message_id,
              source: msg.source_device,
              epoch: msg.epoch,
            });
            if (ws.readyState === WebSocket.OPEN) {
              ws.send(JSON.stringify({
                type: 'message_ack',
                message_id: msg.message_id,
                session_id: msg.session_id,
                source_device: msg.source_device,
              }));
            }
          }).catch(() => {});
          return;
        }
        if (!this.inbox.has(deviceId)) this.inbox.set(deviceId, []);
        this.inbox.get(deviceId).push(msg);
        this.history.push({ direction: 'IN', deviceId, ...msg });
        this._logEvent('MESSAGE_RECEIVED', deviceId, {
          messageId: msg.message_id,
          source: msg.source_device,
        });
        // Send explicit delivery acknowledgement back to sender via Gateway
        ws.send(JSON.stringify({
          type: 'message_ack',
          message_id: msg.message_id,
          session_id: msg.session_id,
          source_device: msg.source_device,
        }));
      } else if (msg.type === 'handshake_init') {
        this._handleHandshakeInit(deviceId, ws, msg);
      } else if (msg.type === 'handshake_response') {
        this._handleHandshakeResponse(deviceId, ws, msg);
      } else if (msg.type === 'handshake_confirm') {
        this._handleHandshakeConfirm(deviceId, ws, msg);
      } else if (msg.type === 'handshake_ready') {
        this._handleHandshakeReady(deviceId, ws, msg);
      } else if (msg.type === 'handshake_superseded_by_peer') {
        this._zeroizeSession(deviceId, msg.session_id || msg.sessionId, 'handshake_superseded_by_peer');
      } else if (msg.type === 'message_accepted') {
        this._logEvent('MESSAGE_ACCEPTED', deviceId, { messageId: msg.message_id });
      } else if (msg.type === 'message_ack') {
        this._logEvent('MESSAGE_ACK', deviceId, {
          messageId: msg.message_id,
          acknowledgedBy: msg.acknowledged_by,
        });
      } else if (msg.type === 'key_rotate_trigger') {
        this._handleKeyRotateTrigger(deviceId, ws, msg);
      } else if (msg.type === 'key_rotate_commit') {
        this._handleKeyRotateCommit(deviceId, ws, msg);
      } else if (msg.type === 'key_rotate_abort') {
        this._handleKeyRotateAbort(deviceId, msg);
      } else if (msg.type === 'session_sync') {
        this._handleSessionSync(deviceId, msg);
      } else if (msg.type === 'session_terminated_rotation_failed' || msg.type === 'reauthentication_required') {
        const sid = msg.session_id || msg.sessionId;
        this._zeroizeSession(deviceId, sid, msg.reason || msg.type);
        this._logEvent('REAUTHENTICATION_REQUIRED', deviceId, {
          sessionId: sid || null,
          reason: msg.reason || 'unknown',
        });
      } else if (msg.type === 'error') {
        const sid = msg.session_id || msg.sessionId || null;
        if (sid && (msg.reason === 'invalid_or_expired_session' || msg.reason === 'session_permanently_terminated')) {
          this._zeroizeSession(deviceId, sid, msg.reason);
        }
        this._logEvent('GATEWAY_ERROR', deviceId, {
          sessionId: sid,
          messageId: msg.message_id || null,
          reason: msg.reason || null,
          error: msg.error || null,
        });
      }
    });

    ws.on('close', () => {
      this.sockets.delete(deviceId);
      this._logEvent('WS_DISCONNECTED', deviceId);
    });

    this.sockets.set(deviceId, ws);
    this._logEvent('WS_CONNECTED', deviceId);
    return true;
  }

  _getEndpointSession(deviceId, sessionId) {
    if (!this.endpointSessions) this.endpointSessions = new Map();
    return this.endpointSessions.get(`${deviceId}:${sessionId}`) || null;
  }

  _setEndpointSession(deviceId, sessionId, es) {
    if (!this.endpointSessions) this.endpointSessions = new Map();
    this.endpointSessions.set(`${deviceId}:${sessionId}`, es);
  }

  _zeroizeSession(deviceId, sessionId, reason = 'terminated') {
    if (!sessionId) return;
    const es = this._getEndpointSession(deviceId, sessionId);
    if (es) {
      es.zeroizeAll();
    }
    const st = this._getSessionState(deviceId, sessionId);
    if (st.activeKey && Buffer.isBuffer(st.activeKey)) st.activeKey.fill(0);
    if (st.pendingRotation && Buffer.isBuffer(st.pendingRotation.key)) st.pendingRotation.key.fill(0);
    st.activeKey = null;
    st.pendingRotation = null;
    st.status = 'terminated';
    this._logEvent('SESSION_ZEROIZED', deviceId, { sessionId, reason });
  }

  startE2EHandshake(deviceId, peerId, sessionId, peerEd25519PublicKey = null) {
    const ws = this.sockets.get(deviceId);
    if (!ws || ws.readyState !== WebSocket.OPEN) {
      throw new Error(`Device '${deviceId}' is not connected via WebSocket`);
    }
    const dev = this.store.get(deviceId);
    if (!dev) throw new Error(`Unknown local device '${deviceId}'`);
    const es = new EndpointSession({
      sessionId,
      deviceId,
      peerId,
      ed25519PrivateKey: dev.privateKey,
      ed25519PublicKey: dev.publicKey,
      peerEd25519PublicKey,
    });
    this._setEndpointSession(deviceId, sessionId, es);
    const initMsg = es.startHandshake({ epoch: 1 });
    ws.send(JSON.stringify(initMsg));
    this._logEvent('HANDSHAKE_INIT_SENT', deviceId, { sessionId, peerId, epoch: 1 });
    return initMsg;
  }

  _handleHandshakeInit(deviceId, ws, msg) {
    const sid = msg.session_id || msg.sessionId;
    const dev = this.store.get(deviceId);
    if (!dev || !sid) return;
    try {
      let es = this._getEndpointSession(deviceId, sid);
      if (!es) {
        es = new EndpointSession({
          sessionId: sid,
          deviceId,
          peerId: msg.initiator_id,
          ed25519PrivateKey: dev.privateKey,
          ed25519PublicKey: dev.publicKey,
          peerEd25519PublicKey: msg.pk_ed_i ? Buffer.from(msg.pk_ed_i, 'base64') : null,
        });
        this._setEndpointSession(deviceId, sid, es);
      }
      const resp = es.handleHandshakeInit(msg, msg.pk_ed_i ? Buffer.from(msg.pk_ed_i, 'base64') : es.peerEd25519PublicKey);
      if (ws.readyState === WebSocket.OPEN) ws.send(JSON.stringify(resp));
    } catch (err) {
      this._logEvent('HANDSHAKE_INIT_FAILED', deviceId, { sessionId: sid, error: err.message });
    }
  }

  _handleHandshakeResponse(deviceId, ws, msg) {
    const sid = msg.session_id || msg.sessionId;
    const es = this._getEndpointSession(deviceId, sid);
    if (!es) return;
    try {
      const confirm = es.handleHandshakeResponse(msg);
      if (ws.readyState === WebSocket.OPEN) ws.send(JSON.stringify(confirm));
    } catch (err) {
      this._logEvent('HANDSHAKE_RESPONSE_FAILED', deviceId, { sessionId: sid, error: err.message });
    }
  }

  _handleHandshakeConfirm(deviceId, ws, msg) {
    const sid = msg.session_id || msg.sessionId;
    const es = this._getEndpointSession(deviceId, sid);
    if (!es) return;
    try {
      const ready = es.handleHandshakeConfirm(msg);
      if (ws.readyState === WebSocket.OPEN) ws.send(JSON.stringify(ready));
      if (es.pendingHandshake && es.pendingHandshake.staged) {
        const st = this._getSessionState(deviceId, sid);
        st.pendingRotation = {
          rotationId: es.pendingHandshake.rotationId,
          epoch: es.pendingHandshake.epoch,
          keyFp: es.pendingHandshake.keyFp,
          stagedAt: Date.now(),
        };
        st.status = 'ROTATING';
        if (ws.readyState === WebSocket.OPEN) {
          ws.send(JSON.stringify({
            type: 'key_rotate_prepare_ack',
            session_id: sid,
            rotation_id: es.pendingHandshake.rotationId,
            epoch: es.pendingHandshake.epoch,
            status: 'ok',
            key_fp: es.pendingHandshake.keyFp,
          }));
        }
      } else if (!es.pendingHandshake && es.state === 'ACTIVE') {
        const st = this._getSessionState(deviceId, sid);
        st.keyEpoch = es.activeEpoch;
        st.status = 'active';
        st.activeKey = es.recvKey; // presence indicator only
      }
    } catch (err) {
      this._logEvent('HANDSHAKE_CONFIRM_FAILED', deviceId, { sessionId: sid, error: err.message });
    }
  }

  _handleHandshakeReady(deviceId, ws, msg) {
    const sid = msg.session_id || msg.sessionId;
    const es = this._getEndpointSession(deviceId, sid);
    if (!es) return;
    try {
      const res = es.handleHandshakeReady(msg);
      if (res.staged && ws.readyState === WebSocket.OPEN) {
        const st = this._getSessionState(deviceId, sid);
        st.pendingRotation = {
          rotationId: res.rotationId,
          epoch: res.epoch,
          keyFp: res.keyFp,
          stagedAt: Date.now(),
        };
        st.status = 'ROTATING';
        ws.send(JSON.stringify({
          type: 'key_rotate_prepare_ack',
          session_id: sid,
          rotation_id: res.rotationId,
          epoch: res.epoch,
          status: 'ok',
          key_fp: res.keyFp,
        }));
      } else if (res.active) {
        const st = this._getSessionState(deviceId, sid);
        st.keyEpoch = es.activeEpoch;
        st.status = 'active';
        st.activeKey = es.recvKey;
      }
    } catch (err) {
      this._logEvent('HANDSHAKE_READY_FAILED', deviceId, { sessionId: sid, error: err.message });
    }
  }

  _handleKeyRotateTrigger(deviceId, ws, msg) {
    const sessionId = msg.session_id || msg.sessionId;
    const rotationId = msg.rotation_id;
    const targetEpoch = Number(msg.target_epoch || msg.epoch);
    const sendAck = (status, extra = {}) => {
      if (ws.readyState === WebSocket.OPEN) {
        ws.send(JSON.stringify({
          type: 'key_rotate_prepare_ack',
          session_id: sessionId,
          rotation_id: rotationId,
          epoch: targetEpoch,
          status,
          ...extra,
        }));
      }
    };
    const st = this._getSessionState(deviceId, sessionId);
    const es = this._getEndpointSession(deviceId, sessionId);
    if (!es || es.state !== 'ACTIVE') {
      sendAck('error', { error: 'no_active_endpoint_session' });
      return;
    }
    // Idempotent duplicate trigger for already-staged rotation
    if (st.pendingRotation && st.pendingRotation.rotationId === rotationId && st.pendingRotation.epoch === targetEpoch) {
      if (st.pendingRotation.keyFp) {
        sendAck('ok', { key_fp: st.pendingRotation.keyFp });
      } else if (es.role === 'initiator' && es.pendingHandshake && es.pendingHandshake.rotationId === rotationId) {
        // Already initiated live epoch-2 handshake; wait for handshake_ready
      }
      return;
    }
    st.pendingRotation = {
      rotationId,
      epoch: targetEpoch,
      keyFp: null,
      stagedAt: Date.now(),
    };
    st.status = 'ROTATING';
    // Initiator starts the live epoch-2+ 4-message handshake over WebSocket relay
    if (es.role === 'initiator' && ws.readyState === WebSocket.OPEN) {
      const initMsg = es.startHandshake({ epoch: targetEpoch, rotationId });
      ws.send(JSON.stringify(initMsg));
    }
    this._logEvent('KEY_ROTATE_TRIGGERED', deviceId, { sessionId, rotationId, targetEpoch });
  }

  _handleKeyRotatePrepare(deviceId, ws, msg) {
    // Legacy compatibility wrapper — no longer calls hybridDecrypt (retired in B-1.5)
    const sessionId = msg.session_id || msg.sessionId;
    const rotationId = msg.rotation_id;
    const targetEpoch = Number(msg.epoch);
    const sendAck = (status, error = null) => {
      const ack = {
        type: 'key_rotate_prepare_ack',
        session_id: sessionId,
        rotation_id: rotationId,
        epoch: targetEpoch,
        status,
      };
      if (error) ack.error = error;
      if (ws.readyState === WebSocket.OPEN) ws.send(JSON.stringify(ack));
    };
    if (!sessionId || !rotationId || !Number.isInteger(targetEpoch) || targetEpoch < 1) {
      sendAck('error', 'invalid_prepare_payload');
      return;
    }
    const st = this._getSessionState(deviceId, sessionId);
    if (st.pendingRotation && st.pendingRotation.rotationId === rotationId && st.pendingRotation.epoch === targetEpoch) {
      sendAck('ok');
      return;
    }
    st.pendingRotation = { rotationId, epoch: targetEpoch, key: null, stagedAt: Date.now() };
    st.status = 'ROTATING';
    sendAck('ok');
  }

  _handleKeyRotateCommit(deviceId, ws, msg) {
    const sessionId = msg.session_id || msg.sessionId;
    const rotationId = msg.rotation_id;
    const epoch = Number(msg.epoch);
    const sendAck = (status, error = null) => {
      const ack = {
        type: 'key_rotate_commit_ack',
        session_id: sessionId,
        rotation_id: rotationId,
        epoch,
        status,
      };
      if (error) ack.error = error;
      if (ws.readyState === WebSocket.OPEN) {
        ws.send(JSON.stringify(ack));
      }
    };

    if (!sessionId || !rotationId || !Number.isInteger(epoch) || epoch < 1) {
      sendAck('error', 'invalid_commit_payload');
      return;
    }

    const st = this._getSessionState(deviceId, sessionId);
    // Idempotent duplicate commit for already-activated rotation
    if (st.lastCommittedRotationId === rotationId && st.keyEpoch === epoch) {
      st.status = 'active';
      sendAck('ok');
      return;
    }

    if (
      !st.pendingRotation ||
      st.pendingRotation.rotationId !== rotationId ||
      st.pendingRotation.epoch !== epoch
    ) {
      this._logEvent('KEY_ROTATE_COMMIT_FAILED', deviceId, {
        sessionId,
        rotationId,
        epoch,
        reason: 'missing_matching_pending_key',
      });
      sendAck('error', 'missing_matching_pending_key');
      return;
    }

    const es = this._getEndpointSession(deviceId, sessionId);
    if (es && es.pendingHandshake && es.pendingHandshake.staged) {
      const act = es.activateStagedEpoch(rotationId, epoch);
      if (!act.ok) {
        sendAck('error', act.reason);
        return;
      }
    }
    st.activeKey = es ? es.recvKey : st.pendingRotation.key;
    st.keyEpoch = epoch;
    st.lastCommittedRotationId = rotationId;
    st.pendingRotation = null;
    st.status = 'active';
    this._logEvent('KEY_ROTATE_COMMITTED', deviceId, {
      sessionId,
      rotationId,
      keyEpoch: st.keyEpoch,
    });
    sendAck('ok');
  }

  _handleKeyRotateAbort(deviceId, msg) {
    const sessionId = msg.session_id || msg.sessionId;
    const rotationId = msg.rotation_id;
    if (!sessionId || !rotationId) return;

    const st = this._getSessionState(deviceId, sessionId);
    // Duplicate/delayed abort safe handling
    if (st.lastAbortedRotationId === rotationId) {
      return;
    }
    if (st.pendingRotation && st.pendingRotation.rotationId === rotationId) {
      if (Buffer.isBuffer(st.pendingRotation.key)) st.pendingRotation.key.fill(0);
      st.pendingRotation = null;
    }
    const esAbort = this._getEndpointSession(deviceId, sessionId);
    if (esAbort) esAbort.abortPendingRotation(rotationId);
    st.lastAbortedRotationId = rotationId;
    st.status = 'active';
    this._logEvent('KEY_ROTATE_ABORTED', deviceId, {
      sessionId,
      rotationId,
      committedEpoch: st.keyEpoch,
      reason: msg.reason || null,
    });
  }

  _handleSessionSync(deviceId, msg) {
    const sessionId = msg.session_id || msg.sessionId;
    if (!sessionId) return;
    const st = this._getSessionState(deviceId, sessionId);

    if (Number.isInteger(Number(msg.committed_epoch)) && Number(msg.committed_epoch) >= 1) {
      st.keyEpoch = Number(msg.committed_epoch);
    }
    if (msg.status) {
      st.status = msg.status;
    }
    if (
      msg.last_aborted_rotation_id &&
      st.pendingRotation &&
      st.pendingRotation.rotationId === msg.last_aborted_rotation_id
    ) {
      st.pendingRotation = null;
      st.lastAbortedRotationId = msg.last_aborted_rotation_id;
    } else if (msg.pending_rotation_id === null && st.pendingRotation) {
      st.pendingRotation = null;
    }

    this._logEvent('SESSION_SYNC_RECONCILED', deviceId, {
      sessionId,
      committedEpoch: st.keyEpoch,
      status: st.status,
      hasPending: Boolean(st.pendingRotation),
    });
  }

  sendMessage(sourceDevice, destinationDevice, text, { sessionId = null } = {}) {
    const ws = this.sockets.get(sourceDevice);
    if (!ws || ws.readyState !== WebSocket.OPEN) {
      throw new Error(`Device '${sourceDevice}' is not connected via WebSocket`);
    }
    const dev = this.store.get(sourceDevice);
    const sid = sessionId || (dev && dev.sessionId) || 'NO-SESSION';
    const messageId = `MSG-${crypto.randomBytes(3).toString('hex').toUpperCase()}`;

    const esSend = this._getEndpointSession(sourceDevice, sid);
    let envelope;
    if (esSend && esSend.state === 'ACTIVE') {
      const enc = esSend.encryptApplicationMessage(String(text));
      envelope = {
        type: 'device_message',
        message_id: messageId,
        source_device: sourceDevice,
        destination_device: destinationDevice,
        session_id: sid,
        timestamp: new Date().toISOString(),
        suite: enc.suite,
        epoch: enc.epoch,
        direction: enc.direction,
        seq: enc.seq,
        nonce: enc.nonce,
        ciphertext: enc.ciphertext,
        tag: enc.tag,
        metadata: {},
      };
    } else {
      envelope = {
        type: 'device_message',
        message_id: messageId,
        source_device: sourceDevice,
        destination_device: destinationDevice,
        session_id: sid,
        timestamp: new Date().toISOString(),
        payload: text,
        metadata: {},
      };
    }

    ws.send(JSON.stringify(envelope));
    this.history.push({ direction: 'OUT', deviceId: sourceDevice, ...envelope });
    this._logEvent('MESSAGE_SENT', sourceDevice, {
      messageId,
      sessionId: sid,
      destination: destinationDevice,
    });
    return envelope;
  }

  disconnect(deviceId) {
    const ws = this.sockets.get(deviceId);
    if (!ws) return false;
    ws.close();
    this.sockets.delete(deviceId);
    return true;
  }

  disconnectAll() {
    for (const ws of this.sockets.values()) {
      try { ws.close(); } catch (_e) {}
    }
    this.sockets.clear();
  }
}

async function runCli() {
  const sim = new VirtualIoTSimulator();
  const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
  const ask = (p) => new Promise((r) => rl.question(`${C.green}${p}${C.reset}`, (a) => r(a.trim())));
  const pause = () => ask('\nPress Enter to continue...');
  let selectedId = null;

  const ensureSelected = async () => {
    if (selectedId && sim.store.get(selectedId)) return selectedId;
    const list = sim.store.list();
    if (list.length === 0) return null;
    selectedId = list[0].deviceId;
    return selectedId;
  };

  const printHeader = async () => {
    const online = await sim.checkGatewayHealth();
    console.log(`${C.bright}
========================================================
         KAIROS -- VIRTUAL IoT DEVICE SIMULATOR
========================================================${C.reset}
 Gateway Address : ${sim.host}:${sim.port}
 Connection      : ${online ? badge.online : badge.offline}
 Selected Device : ${selectedId || '(none)'}`);
  };

  const menuDevices = async () => {
    while (true) {
      await printHeader();
      console.log(`
 DEVICE MANAGEMENT
 [1] Create New Virtual Device
 [2] View All Virtual Devices (live sync + Select/Rename/Delete)
 [3] Device Details (live Gateway status)
 [4] Register Device with Gateway
 [5] Authenticate Device (Ed25519 Challenge-Response)
 [6] Establish Secure Session
 [7] NUKE ALL Local Virtual IoT Data
 [0] Back to Main Menu
`);
      const ch = await ask('Device choice > ');
      if (ch === '0') return;
      try {
        if (ch === '1') {
          const id = (await ask('Device ID (blank=auto): ')) || null;
          const name = (await ask('Device Name [Temperature Sensor]: ')) || 'Temperature Sensor';
          const type = (await ask('Device Type [sensor]: ')) || 'sensor';
          const rec = sim.store.create(name, type, id);
          selectedId = rec.deviceId;
          console.log(`${badge.ok} Created ${rec.deviceId} ("${rec.name}") with persistent Ed25519 identity.`);
        } else if (ch === '2') {
          while (true) {
            const list = sim.store.list();
            console.log('\nDEVICE ID    NAME                      REG      AUTH     WS    SESSION (LIVE)');
            console.log('-'.repeat(80));
            if (list.length === 0) console.log('  (no virtual devices)');
            for (const d of list) {
              const st = await sim.syncDeviceStatus(d.deviceId);
              const reg = st.gatewayOnline ? (st.registered ? 'YES' : 'NO') : 'UNKNOWN';
              const auth = st.gatewayOnline ? (st.authenticated ? 'YES' : 'NO') : 'UNKNOWN';
              const wsUp = st.gatewayOnline ? (st.connected ? 'UP' : 'DOWN') : (sim.sockets.has(d.deviceId) ? 'UP*' : 'DOWN*');
              const sid = st.gatewayOnline && st.activeSessions[0] ? st.activeSessions[0].sessionId : '-';
              console.log(
                `${d.deviceId.padEnd(12)} ${String(d.name || d.deviceId).slice(0, 24).padEnd(25)} ${reg.padEnd(8)} ${auth.padEnd(8)} ${wsUp.padEnd(5)} ${sid}`
              );
            }
            console.log('\n[1] Refresh  [2] Select  [3] Rename  [4] Delete  [0] Back');
            const sub = await ask('Action > ');
            if (sub === '0') break;
            if (sub === '1') continue;
            if (sub === '2') {
              const id = await ask('Device ID to select: ');
              if (sim.store.get(id)) {
                selectedId = id;
                console.log(`${badge.ok} Selected ${id}`);
              } else console.log(`${badge.warn} Device not found.`);
            } else if (sub === '3') {
              const id = (await ask(`Device ID to rename [${selectedId || ''}]: `)) || selectedId;
              const newName = await ask(`New name for ${id}: `);
              const updated = id && sim.store.rename(id, newName);
              console.log(updated ? `${badge.ok} Renamed ${id} -> "${updated.name}" (identity preserved).` : `${badge.warn} Device not found.`);
            } else if (sub === '4') {
              const id = (await ask(`Device ID to delete [${selectedId || ''}]: `)) || selectedId;
              const dev = id && sim.store.get(id);
              if (!dev) console.log(`${badge.warn} Device not found.`);
              else {
                console.log(`${badge.warn} Permanently deleting local Ed25519 identity for ${id} (Gateway registration untouched).`);
                const confirm = await ask('Type YES to confirm: ');
                if (confirm === 'YES') {
                  sim.deleteDevice(id);
                  if (selectedId === id) selectedId = null;
                  console.log(`${badge.ok} Deleted ${id} locally.`);
                }
              }
            }
          }
          continue;
        } else if (ch === '3') {
          const id = (await ask(`Device ID to inspect [${selectedId || ''}]: `)) || selectedId;
          const dev = id && sim.store.get(id);
          if (!dev) console.log(`${badge.warn} Device not found.`);
          else {
            const st = await sim.syncDeviceStatus(id);
            console.log(`  DEVICE ID        : ${dev.deviceId}`);
            console.log(`  NAME             : ${dev.name}`);
            console.log(`  TYPE             : ${dev.type}`);
            console.log(`  LOCAL IDENTITY   : AVAILABLE (private key hidden; dev-only JSON store)`);
            console.log(`  GATEWAY ONLINE   : ${st.gatewayOnline ? 'ONLINE' : 'OFFLINE'}`);
            console.log(`  GATEWAY REG      : ${st.gatewayOnline ? (st.registered ? 'REGISTERED' : 'NOT REGISTERED / REVOKED') : 'UNKNOWN'}`);
            console.log(`  GATEWAY AUTH     : ${st.gatewayOnline ? (st.authenticated ? 'AUTHENTICATED' : 'UNAUTHENTICATED') : 'UNKNOWN'}`);
            console.log(`  WEBSOCKET        : ${st.gatewayOnline ? (st.connected ? 'CONNECTED' : 'DISCONNECTED') : 'UNKNOWN'}`);
            console.log(`  ACTIVE SESSIONS  : ${st.gatewayOnline ? st.activeSessions.length : 'UNKNOWN'}`);
            console.log(`  LAST SYNC        : ${st.syncedAt}`);
          }
        } else if (ch === '4') {
          const id = await ensureSelected();
          if (!id) console.log(`${badge.warn} Create a device first.`);
          else {
            const r = await sim.registerDevice(id);
            console.log(r.ok ? `${badge.ok} Registered ${id} (req=${r.data.requestId})` : `${badge.fail} ${r.data.error || r.status}`);
          }
        } else if (ch === '5') {
          const id = await ensureSelected();
          if (!id) console.log(`${badge.warn} Create a device first.`);
          else {
            const r = await sim.authenticateDevice(id);
            console.log(r.ok ? `${badge.ok} Authenticated ${id} (challenge=${r.data.challengeId})` : `${badge.fail} ${r.data.reason || r.data.error}`);
          }
        } else if (ch === '6') {
          const src = await ensureSelected();
          if (!src) console.log(`${badge.warn} Create a device first.`);
          else {
            const dst = (await ask('Destination Device [gateway]: ')) || 'gateway';
            const r = await sim.establishSession(src, dst);
            console.log(r.ok ? `${badge.ok} Session ${r.data.sessionId} (${r.data.suite}) expires ${r.data.expiresAt}` : `${badge.fail} ${r.data.error || r.data.reason}`);
          }
        } else if (ch === '7') {
          console.log(`\n${badge.warn} WARNING: This will PERMANENTLY delete ALL local virtual devices, Ed25519 keys, inboxes, and message/event history in virtual_devices.json.`);
          console.log(`${badge.info} Gateway registrations are NOT removed automatically.`);
          const conf = await ask('Type NUKE to confirm: ');
          if (conf === 'NUKE') {
            const count = sim.nukeAllLocal();
            selectedId = null;
            console.log(`${badge.ok} Nuked ${count} local virtual device(s) and reset storage.`);
          } else {
            console.log(`${badge.info} Cancelled.`);
          }
        } else {
          console.log(`${badge.warn} Invalid choice.`);
        }
      } catch (err) {
        console.log(`${badge.fail} ${err.message}`);
      }
      await pause();
    }
  };

  const menuCommunication = async () => {
    while (true) {
      await printHeader();
      console.log(`
 COMMUNICATION
 [1] Connect Device via WebSocket
 [2] Send Message
 [3] Receive / Inspect Messages
 [4] Disconnect Device
 [5] View Message History
 [0] Back to Main Menu
`);
      const ch = await ask('Comm choice > ');
      if (ch === '0') return;
      try {
        if (ch === '1') {
          const id = await ensureSelected();
          if (!id) console.log(`${badge.warn} Create a device first.`);
          else {
            await sim.connectWebSocket(id);
            console.log(`${badge.ok} ${id} connected via WebSocket.`);
          }
        } else if (ch === '2') {
          const src = await ensureSelected();
          if (!src) console.log(`${badge.warn} Create a device first.`);
          else {
            const dst = (await ask('Destination Device [SENSOR_002]: ')) || 'SENSOR_002';
            console.log(`\n[Message Delivery Preparation]\nSender: ${src}  Recipient: ${dst}`);
            const prep = await sim.prepareForMessage(
              src,
              dst,
              (m) => console.log(`  ${m}`),
              async (id) => ((await ask(`  [!] Recipient '${id}' WebSocket is DOWN. Open it in THIS terminal? [y/N]: `)).toLowerCase() === 'y')
            );
            if (!prep.ok) {
              console.log(`  ${badge.fail} ${prep.message}`);
            } else {
              console.log(`  ${badge.ok} Both WebSockets are UP. Session is valid.`);
              const msg = await ask('\nEnter message: ');
              const env = sim.sendMessage(src, dst, msg, { sessionId: prep.sessionId });
              console.log(`${badge.ok} Sent ${env.message_id} (session=${env.session_id}) -> ${dst}`);
            }
          }
        } else if (ch === '3') {
          const id = await ensureSelected();
          const msgs = (id && sim.inbox.get(id)) || [];
          if (msgs.length === 0) console.log('No incoming messages.');
          for (const m of msgs) {
            console.log(`  [IN] from=${m.source_device} msg=${m.message_id} payload="${m.payload}"`);
          }
        } else if (ch === '4') {
          const id = await ensureSelected();
          console.log(id && sim.disconnect(id) ? `${badge.ok} Disconnected ${id}` : `${badge.warn} Not connected.`);
        } else if (ch === '5') {
          for (const h of sim.history.slice(-20)) {
            console.log(`  [${h.direction}] ${h.deviceId} ${h.message_id || ''} "${h.payload || ''}"`);
          }
        } else {
          console.log(`${badge.warn} Invalid choice.`);
        }
      } catch (err) {
        console.log(`${badge.fail} ${err.message}`);
      }
      await pause();
    }
  };

  const menuSimulation = async () => {
    while (true) {
      await printHeader();
      console.log(`
 SIMULATION
 [1] Multi-Device Communication Setup (3 devices)
 [2] Simulate Malicious Device
 [3] Simulate Invalid Authentication
 [4] Simulate Invalid / Expired Session
 [5] Generate Continuous Telemetry (5 msgs)
 [0] Back to Main Menu
`);
      const ch = await ask('Simulation choice > ');
      if (ch === '0') return;
      try {
        if (ch === '1') {
          const ids = ['SENSOR_001', 'SENSOR_002', 'SENSOR_003'];
          for (const id of ids) {
            if (!sim.store.get(id)) sim.store.create(id, 'sensor', id);
            await sim.registerDevice(id);
            await sim.authenticateDevice(id);
            await sim.connectWebSocket(id);
          }
          await sim.establishSession('SENSOR_001', 'SENSOR_002');
          console.log(`${badge.ok} SENSOR_001, SENSOR_002, SENSOR_003 registered, authenticated, and connected!`);
        } else if (ch === '2') {
          const id = await ensureSelected();
          if (id) {
            const ws = sim.sockets.get(id);
            if (ws) ws.send('{malformed-json');
            console.log(`${badge.warn} Sent malformed JSON payload from ${id}.`);
          }
        } else if (ch === '3') {
          const id = await ensureSelected();
          if (!id) console.log(`${badge.warn} Create a device first.`);
          else {
            const r = await sim.authenticateDevice(id, { tamperSignature: true });
            console.log(!r.ok ? `${badge.ok} Gateway rejected invalid signature (${r.data.reason})` : `${badge.fail} Should have failed!`);
          }
        } else if (ch === '4') {
          const id = await ensureSelected();
          if (id && sim.sockets.has(id)) {
            sim.sendMessage(id, 'SENSOR_002', 'invalid-session-probe', { sessionId: 'KRS-INVALID' });
            console.log(`${badge.info} Sent message with invalid session ID KRS-INVALID.`);
          } else console.log(`${badge.warn} Connect a device first.`);
        } else if (ch === '5') {
          const id = await ensureSelected();
          if (!id) console.log(`${badge.warn} Create a device first.`);
          else {
            const dst = (await ask('Destination [SENSOR_002]: ')) || 'SENSOR_002';
            const prep = await sim.prepareForMessage(
              id,
              dst,
              (m) => console.log(`  ${m}`),
              async (targetId) => ((await ask(`  [!] Recipient '${targetId}' WebSocket is DOWN. Open it in THIS terminal? [y/N]: `)).toLowerCase() === 'y')
            );
            if (!prep.ok) {
              console.log(`  ${badge.fail} ${prep.message}`);
            } else {
              for (let i = 1; i <= 5; i++) {
                const env = sim.sendMessage(id, dst, `Telemetry sample #${i} temp=${(22 + i * 0.4).toFixed(1)}C`, { sessionId: prep.sessionId });
                console.log(`  Sent ${env.message_id} (#${i}) session=${prep.sessionId}`);
                await new Promise((r) => setTimeout(r, 150));
              }
            }
          }
        } else {
          console.log(`${badge.warn} Invalid choice.`);
        }
      } catch (err) {
        console.log(`${badge.fail} ${err.message}`);
      }
      await pause();
    }
  };

  const menuMonitoring = async () => {
    while (true) {
      await printHeader();
      console.log(`
 MONITORING & STATUS
 [1] Live Device Event Monitor
 [2] Device and Session Status
 [0] Back to Main Menu
`);
      const ch = await ask('Monitoring choice > ');
      if (ch === '0') return;
      if (ch === '1') {
        console.log(`${badge.info} Live Device Event Monitor active. Press Enter to return.\n`);
        for (const e of sim.events.slice(-10)) {
          console.log(`  [${e.timestamp.slice(11, 23)}] ${e.event} device=${e.deviceId || '-'} ${JSON.stringify(e.details)}`);
        }
        await new Promise((resolve) => {
          const onEvt = (e) => {
            console.log(`  [${e.timestamp.slice(11, 23)}] ${e.event} device=${e.deviceId || '-'} ${JSON.stringify(e.details)}`);
          };
          sim.on('event', onEvt);
          process.stdin.once('data', () => {
            sim.off('event', onEvt);
            resolve();
          });
        });
      } else if (ch === '2') {
        for (const d of sim.store.list()) {
          console.log(`  ${d.deviceId} (${d.name}): type=${d.type} reg=${d.registered} auth=${d.authenticated} ws=${sim.sockets.has(d.deviceId) ? 'UP' : 'DOWN'} session=${d.sessionId || 'none'}`);
        }
      } else {
        console.log(`${badge.warn} Invalid choice.`);
      }
      await pause();
    }
  };

  try {
    while (true) {
      await printHeader();
      console.log(`
 [1] Device Management   (create, list, rename, delete, register, auth, session)
 [2] Communication       (connect WS, send, inbox, disconnect, history)
 [3] Simulation          (multi-device, malicious, invalid auth/session, telemetry)
 [4] Monitoring & Status (live event monitor, device & session status)

 [0] Exit
`);
      const ch = await ask('Enter choice > ');
      if (ch === '0') break;
      if (ch === '1') await menuDevices();
      else if (ch === '2') await menuCommunication();
      else if (ch === '3') await menuSimulation();
      else if (ch === '4') await menuMonitoring();
      else console.log(`${badge.warn} Invalid choice. Enter 0-4.`);
    }
  } finally {
    sim.disconnectAll();
    rl.close();
  }
}

if (require.main === module) {
  runCli().catch((err) => {
    console.error(`${badge.fail} ${err.message}`);
    process.exit(1);
  });
}

module.exports = {
  DeviceStore,
  VirtualIoTSimulator,
};
