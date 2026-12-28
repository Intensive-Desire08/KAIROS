'use strict';

const crypto = require('crypto');
const { WebSocketServer, WebSocket } = require('ws');
const {
  BOUNDS,
  encodeSuites,
  extractRawPublicKey,
  buildCanonicalTranscript,
  computeTranscriptHash,
  buildSigInputInit,
  buildSigInputResp,
  verifyEd25519Signature,
} = require('../crypto/classicProtocol');

const HANDSHAKE_TYPES = new Set([
  'handshake_init',
  'handshake_response',
  'handshake_confirm',
  'handshake_ready',
]);

function decodeExactBase64(value, expectedLen) {
  if (typeof value !== 'string' || value.length === 0) return null;
  if (value.length % 4 !== 0 || !/^[A-Za-z0-9+/]+={0,2}$/.test(value)) return null;
  const buf = Buffer.from(value, 'base64');
  // C2-R3 §4.1: Enforce strict canonical base64 (rejects non-canonical padding bits)
  if (buf.length !== expectedLen || buf.toString('base64') !== value) return null;
  return buf;
}

function decodeCanonicalBase64Bounded(value, maxLen) {
  if (typeof value !== 'string') return null;
  if (value.length === 0) return null;
  if (value.length % 4 !== 0 || !/^[A-Za-z0-9+/]+={0,2}$/.test(value)) return null;
  const buf = Buffer.from(value, 'base64');
  if (buf.length > maxLen || buf.toString('base64') !== value) return null;
  return buf;
}

function isValidKeyFp(fp) {
  return typeof fp === 'string' && /^[0-9a-f]{16}$/i.test(fp);
}

const DASHBOARD_ID = '__dashboard__';
const MONITOR_ID = '__monitor__';

class GatewayWebSocketServer {
  constructor(options = {}) {
    this.server = options.server || null;
    this.logger = options.logger || null;
    this.pipeline = options.pipeline || null;
    this.eventBus = options.eventBus || null;
    this.sessionManager = options.sessionManager || null;
    this.deviceRegistry = options.deviceRegistry || null;
    // C-06 §4.4: Derived from 64 KiB max plaintext (87,384 B base64) + nonce/tag/JSON overhead
    this.maxPayload = options.maxMessageSizeBytes || 131072;
    this.pingIntervalMs = (options.pingIntervalSeconds || 30) * 1000;
    this.maxConnections = options.maxConnections || 200;
    this.maxConnectionsPerIp = options.maxConnectionsPerIp || 20;
    this.maxUpgradesPerMinute = options.maxUpgradesPerMinute || 60;
    this.maxTrackedIps = options.maxTrackedIps || 2000;
    this.maxMessagesPerSecond = options.maxMessagesPerSecond || 100;
    this.maxRateViolations = options.maxRateViolations || 5;

    this.wss = null;
    this.clients = new Map(); // deviceId -> Set<WebSocket>
    this._connectionsByIp = new Map(); // ip -> count
    this._upgradeTimestampsByIp = new Map(); // ip -> number[]
    this._pingTimer = null;
  }

  _rejectUpgrade(socket, statusCode, reason) {
    const statusText = {
      400: 'Bad Request',
      401: 'Unauthorized',
      429: 'Too Many Requests',
      503: 'Service Unavailable',
    }[statusCode] || 'Forbidden';
    const body = JSON.stringify({ error: reason, reason });
    socket.write(
      `HTTP/1.1 ${statusCode} ${statusText}\r\n` +
      'Content-Type: application/json\r\n' +
      `Content-Length: ${Buffer.byteLength(body)}\r\n` +
      'Connection: close\r\n\r\n' +
      body
    );
    socket.destroy();
  }

  _checkUpgradeRateLimit(ip, now = Date.now()) {
    const windowMs = 60 * 1000;
    if (!this._upgradeTimestampsByIp.has(ip) && this._upgradeTimestampsByIp.size >= this.maxTrackedIps) {
      for (const [k, stamps] of this._upgradeTimestampsByIp.entries()) {
        const recent = stamps.filter((ts) => now - ts < windowMs);
        if (recent.length === 0) this._upgradeTimestampsByIp.delete(k);
        else this._upgradeTimestampsByIp.set(k, recent);
      }
      if (this._upgradeTimestampsByIp.size >= this.maxTrackedIps) {
        return false;
      }
    }
    const list = (this._upgradeTimestampsByIp.get(ip) || []).filter((ts) => now - ts < windowMs);
    if (list.length >= this.maxUpgradesPerMinute) {
      this._upgradeTimestampsByIp.set(ip, list);
      return false;
    }
    list.push(now);
    this._upgradeTimestampsByIp.set(ip, list);
    return true;
  }

  _checkSocketMessageRate(ws, now = Date.now()) {
    if (!ws._msgRate) {
      ws._msgRate = { windowStart: now, count: 0, violations: 0 };
    }
    if (now - ws._msgRate.windowStart >= 1000) {
      ws._msgRate.windowStart = now;
      ws._msgRate.count = 0;
    }
    ws._msgRate.count += 1;
    if (ws._msgRate.count > this.maxMessagesPerSecond) {
      ws._msgRate.violations += 1;
      return { allowed: false, shouldClose: ws._msgRate.violations >= this.maxRateViolations };
    }
    return { allowed: true };
  }

  _getTotalConnections() {
    let total = 0;
    for (const count of this._connectionsByIp.values()) {
      total += count;
    }
    return total;
  }

  _emit(payload) {
    if (this.eventBus) {
      this.eventBus.emitEvent(payload);
    }
  }

  attach(server = this.server) {
    if (!server) {
      throw new Error('HTTP server instance is required to attach WebSocket server');
    }
    this.server = server;
    this.wss = new WebSocketServer({
      noServer: true,
      maxPayload: this.maxPayload,
    });

    if (this.eventBus) {
      this.eventBus.on('event', (entry) => {
        this.broadcastMonitor(entry);
      });
    }

    server.on('upgrade', (req, socket, head) => {
      const ip = (req.socket && req.socket.remoteAddress) || 'unknown';
      const url = new URL(req.url || '/', 'http://127.0.0.1');

      // C5: Reject bearer tokens placed in URL query parameters
      const forbiddenParams = ['token', 'access_token', 'auth', 'bearer'];
      if (forbiddenParams.some((p) => url.searchParams.has(p))) {
        this._emit({
          level: 'WARN',
          category: 'SECURITY',
          event: 'WS_UPGRADE_REJECTED',
          direction: 'incoming',
          details: { ip, reason: 'query_token_forbidden' },
        });
        this._rejectUpgrade(socket, 400, 'query_token_forbidden');
        return;
      }

      // Defense-in-depth upgrade rate limiting
      if (!this._checkUpgradeRateLimit(ip)) {
        this._emit({
          level: 'WARN',
          category: 'SECURITY',
          event: 'WS_UPGRADE_REJECTED',
          direction: 'incoming',
          details: { ip, reason: 'upgrade_rate_limited' },
        });
        this._rejectUpgrade(socket, 429, 'upgrade_rate_limited');
        return;
      }

      // Defense-in-depth connection caps
      const ipCount = this._connectionsByIp.get(ip) || 0;
      if (this._getTotalConnections() >= this.maxConnections || ipCount >= this.maxConnectionsPerIp) {
        this._emit({
          level: 'WARN',
          category: 'SECURITY',
          event: 'WS_UPGRADE_REJECTED',
          direction: 'incoming',
          details: { ip, reason: 'connection_limit_exceeded' },
        });
        this._rejectUpgrade(socket, 503, 'connection_limit_exceeded');
        return;
      }

      // C5: Require Authorization: Bearer <64-hex single-use token>
      const authHeader = req.headers && req.headers.authorization;
      if (typeof authHeader !== 'string' || !authHeader.startsWith('Bearer ')) {
        this._emit({
          level: 'WARN',
          category: 'SECURITY',
          event: 'WS_UPGRADE_REJECTED',
          direction: 'incoming',
          details: { ip, reason: 'missing_authorization_bearer' },
        });
        this._rejectUpgrade(socket, 401, 'missing_authorization_bearer');
        return;
      }

      if (!this.sessionManager || typeof this.sessionManager.consumeWsToken !== 'function') {
        this._rejectUpgrade(socket, 503, 'auth_service_unavailable');
        return;
      }

      const token = authHeader.slice('Bearer '.length).trim();
      const authResult = this.sessionManager.consumeWsToken(token);
      if (!authResult.ok) {
        this._emit({
          level: 'WARN',
          category: 'SECURITY',
          event: 'WS_UPGRADE_REJECTED',
          direction: 'incoming',
          details: { ip, reason: authResult.reason },
        });
        this._rejectUpgrade(socket, 401, authResult.reason);
        return;
      }

      const authenticatedDeviceId = authResult.deviceId;
      this.wss.handleUpgrade(req, socket, head, (ws) => {
        ws._remoteIp = ip;
        this._connectionsByIp.set(ip, (this._connectionsByIp.get(ip) || 0) + 1);
        this.wss.emit('connection', ws, req, authenticatedDeviceId);
      });
    });

    this.wss.on('connection', (ws, req, authenticatedDeviceId) => {
      const deviceId = authenticatedDeviceId || null;
      ws.isAlive = true;

      if (!deviceId) {
        ws.close(4001, 'unauthenticated');
        return;
      }

      if (
        deviceId !== MONITOR_ID &&
        deviceId !== DASHBOARD_ID &&
        this.clients.has(deviceId) &&
        Array.from(this.clients.get(deviceId)).some((s) => s.readyState === WebSocket.OPEN)
      ) {
        this._emit({
          level: 'WARN',
          category: 'SYSTEM',
          event: 'WS_CONFLICT_REJECTED',
          direction: 'outgoing',
          deviceId,
          details: { reason: 'device_already_connected' },
        });
        ws.send(JSON.stringify({
          type: 'error',
          reason: 'device_already_connected',
          error: `Device '${deviceId}' already has an active WebSocket connection`,
        }));
        ws.close(4009, 'device_already_connected');
        return;
      }
      this._registerSocket(deviceId, ws);
      if (deviceId !== MONITOR_ID) {
        this._emit({
          category: 'SYSTEM',
          event: 'WS_CONNECTED',
          direction: 'incoming',
          deviceId,
        });
        if (
          deviceId !== DASHBOARD_ID &&
          this.pipeline &&
          this.pipeline.actionExecutor &&
          typeof this.pipeline.actionExecutor.reconcileDeviceOnReconnect === 'function'
        ) {
          Promise.resolve(this.pipeline.actionExecutor.reconcileDeviceOnReconnect(deviceId)).catch(() => {});
        }
      }

      ws.on('pong', () => {
        ws.isAlive = true;
      });

      ws.on('message', (raw) => {
        // C-06 §4.3: Per-socket message rate limiting BEFORE JSON.parse
        const msgRate = this._checkSocketMessageRate(ws);
        if (!msgRate.allowed) {
          this._emit({
            level: 'WARN',
            category: 'SECURITY',
            event: 'WS_MESSAGE_RATE_LIMITED',
            direction: 'incoming',
            deviceId: ws.deviceId || null,
            details: { shouldClose: msgRate.shouldClose },
          });
          if (ws.readyState === WebSocket.OPEN) {
            ws.send(JSON.stringify({ type: 'error', reason: 'message_rate_limited', error: 'WebSocket message rate limit exceeded' }));
            if (msgRate.shouldClose) {
              ws.close(4029, 'message_rate_limited');
            }
          }
          return;
        }
        Promise.resolve(this._handleMessage(ws, raw, req.socket ? req.socket.remoteAddress : null)).catch((err) => {
          if (this.logger) {
            this.logger.error('WebSocket message handler failed', {
              deviceId: ws.deviceId || null,
              error: err && err.message ? err.message : String(err),
            });
          }
          if (ws.readyState === WebSocket.OPEN) {
            ws.send(JSON.stringify({ type: 'error', error: 'Internal Gateway error while handling message' }));
          }
        });
      });

      ws.on('close', () => {
        const id = ws.deviceId;
        if (ws._remoteIp && this._connectionsByIp.has(ws._remoteIp)) {
          const next = this._connectionsByIp.get(ws._remoteIp) - 1;
          if (next <= 0) this._connectionsByIp.delete(ws._remoteIp);
          else this._connectionsByIp.set(ws._remoteIp, next);
        }
        this._unregisterSocket(ws);
        if (id && id !== MONITOR_ID) {
          this._emit({
            category: 'SYSTEM',
            event: 'WS_DISCONNECTED',
            direction: 'internal',
            deviceId: id,
          });
        }
      });

      ws.on('error', (err) => {
        if (this.logger) {
          this.logger.warn('WebSocket client error', { error: err.message });
        }
      });
    });

    this._pingTimer = setInterval(() => {
      if (!this.wss) return;
      for (const ws of this.wss.clients) {
        if (ws.isAlive === false) {
          ws.terminate();
          continue;
        }
        ws.isAlive = false;
        ws.ping();
      }
    }, this.pingIntervalMs);

    if (typeof this._pingTimer.unref === 'function') {
      this._pingTimer.unref();
    }

    return this.wss;
  }

  _registerSocket(deviceId, ws) {
    if (ws.deviceId && ws.deviceId !== deviceId) {
      this._unregisterSocket(ws);
    }
    ws.deviceId = deviceId;
    if (!this.clients.has(deviceId)) {
      this.clients.set(deviceId, new Set());
    }
    this.clients.get(deviceId).add(ws);
  }

  _unregisterSocket(ws) {
    const id = ws.deviceId;
    if (!id || !this.clients.has(id)) {
      return;
    }
    const set = this.clients.get(id);
    set.delete(ws);
    if (set.size === 0) {
      this.clients.delete(id);
    }
  }

  async _handleMessage(ws, raw, sourceIP) {
    let msg;
    try {
      msg = JSON.parse(raw.toString('utf8'));
    } catch (_err) {
      ws.send(JSON.stringify({ type: 'error', error: 'Invalid JSON payload' }));
      return;
    }

    // C5: Legacy { type: 'register', deviceId } authentication is disabled
    if (msg.type === 'register') {
      this._emit({
        level: 'WARN',
        category: 'SECURITY',
        event: 'WS_REGISTER_REJECTED',
        direction: 'outgoing',
        deviceId: ws.deviceId || null,
        details: { reason: 'legacy_register_disabled' },
      });
      ws.send(JSON.stringify({
        type: 'error',
        reason: 'legacy_register_disabled',
        error: 'Legacy register authentication is disabled; authenticate during WebSocket upgrade with Authorization: Bearer <token>',
      }));
      return;
    }

    // B-4.1: Four-message KAIROS-CLASSIC-01 authenticated handshake relay
    // Gateway validates signatures/state/public metadata ONLY — never derives keys.
    if (HANDSHAKE_TYPES.has(msg.type)) {
      await this._handleHandshakeMessage(ws, msg);
      return;
    }

    // D10 rotation control messages — always permitted even while session.status === 'ROTATING'
    // Participant identity is ALWAYS derived from the authenticated WebSocket (ws.deviceId), never msg body.
    if (msg.type === 'key_rotate_prepare_ack' || msg.type === 'key_rotate_commit_ack') {
      const executor = this.pipeline && this.pipeline.actionExecutor;
      if (!ws.deviceId) {
        ws.send(JSON.stringify({ type: 'error', reason: 'unauthenticated_socket', error: 'Socket has no authenticated deviceId' }));
        return;
      }
      if (!executor) {
        ws.send(JSON.stringify({ type: 'error', reason: 'rotation_handler_unavailable', error: 'ActionExecutor not configured' }));
        return;
      }
      const res = msg.type === 'key_rotate_prepare_ack'
        ? executor.handlePrepareAck(ws.deviceId, msg)
        : executor.handleCommitAck(ws.deviceId, msg);
      if (!res.accepted) {
        ws.send(JSON.stringify({
          type: 'error',
          reason: res.reason,
          session_id: msg.session_id || msg.sessionId || null,
          rotation_id: msg.rotation_id || null,
          error: `Rotation ACK rejected: ${res.reason}`,
        }));
      }
      return;
    }

    if (msg.type === 'session_sync' && (msg.session_id || msg.sessionId)) {
      const executor = this.pipeline && this.pipeline.actionExecutor;
      if (!ws.deviceId || !executor) {
        ws.send(JSON.stringify({ type: 'error', reason: 'unauthenticated_or_unavailable', error: 'Cannot sync session' }));
        return;
      }
      const sessionId = msg.session_id || msg.sessionId;
      const res = await executor.handleSessionSync(sessionId, ws.deviceId);
      if (!res.ok) {
        ws.send(JSON.stringify({ type: 'error', reason: res.reason, session_id: sessionId, error: `Session sync rejected: ${res.reason}` }));
      }
      return;
    }

    if (msg.type === 'message_ack' && msg.message_id) {
      // C-07 §5.2: Validate ACK sender & recipient are valid opposite participants of the session
      const sessionId = msg.session_id || msg.sessionId || null;
      const srcDevice = msg.source_device || null;
      if (!ws.deviceId || !sessionId || !srcDevice) {
        ws.send(JSON.stringify({ type: 'error', reason: 'invalid_ack', error: 'message_ack requires session_id and source_device' }));
        return;
      }
      if (this.sessionManager) {
        if (this.sessionManager.isTombstoned && this.sessionManager.isTombstoned(sessionId)) {
          ws.send(JSON.stringify({ type: 'error', reason: 'session_permanently_terminated', session_id: sessionId, error: 'Session terminated' }));
          return;
        }
        const ackSession = this.sessionManager.getSession(sessionId);
        if (!ackSession) {
          ws.send(JSON.stringify({ type: 'error', reason: 'invalid_or_expired_session', session_id: sessionId, error: 'Session not found or expired' }));
          return;
        }
        const senderIsParticipant = ackSession.sourceDevice === ws.deviceId || ackSession.targetDevice === ws.deviceId;
        const dstIsOtherParticipant =
          (ackSession.sourceDevice === srcDevice || ackSession.targetDevice === srcDevice) &&
          srcDevice !== ws.deviceId;
        if (!senderIsParticipant || !dstIsOtherParticipant) {
          this._emit({
            level: 'WARN',
            category: 'SECURITY',
            event: 'MESSAGE_ACK_REJECTED',
            direction: 'incoming',
            deviceId: ws.deviceId,
            sessionId,
            messageId: msg.message_id,
            details: { claimedSource: srcDevice, reason: 'unauthorized_ack' },
          });
          ws.send(JSON.stringify({ type: 'error', reason: 'unauthorized_ack', session_id: sessionId, error: 'ACK sender/recipient does not match session participants' }));
          return;
        }
      }
      this._emit({
        category: 'MESSAGE',
        event: 'MESSAGE_ACK',
        direction: 'incoming',
        deviceId: ws.deviceId,
        sessionId,
        messageId: msg.message_id,
        details: { from: ws.deviceId, to: srcDevice },
      });
      await this.notifyDevice(srcDevice, {
        type: 'message_ack',
        message_id: msg.message_id,
        session_id: sessionId,
        acknowledged_by: ws.deviceId,
        timestamp: new Date().toISOString(),
      });
      return;
    }

    if ((msg.type === 'data' || msg.type === 'device_message') && (msg.sessionId || msg.session_id)) {
      const sessionId = msg.sessionId || msg.session_id;
      const source = ws.deviceId || msg.source || msg.source_device || 'unknown';
      const target = msg.target || msg.destination_device || 'unknown';
      const messageId = msg.message_id || msg.messageId || `MSG-${crypto.randomBytes(3).toString('hex').toUpperCase()}`;

      this._emit({
        category: 'MESSAGE',
        event: 'MESSAGE_RECEIVED',
        direction: 'incoming',
        deviceId: source,
        sessionId,
        messageId,
        details: { target, bytes: raw.length },
      });

      // Authoritative message authorization check when wired to Gateway managers
      if (this.deviceRegistry && (!this.deviceRegistry.hasDevice(source))) {
        this._emit({
          level: 'WARN',
          category: 'SECURITY',
          event: 'MESSAGE_REJECTED',
          direction: 'outgoing',
          deviceId: source,
          sessionId,
          messageId,
          details: { reason: 'sender_unregistered' },
        });
        ws.send(JSON.stringify({ type: 'error', message_id: messageId, reason: 'sender_unregistered', error: 'Sender not registered' }));
        return;
      }
      if (this.sessionManager) {
        if (!this.sessionManager.isAuthenticated(source)) {
          this._emit({
            level: 'WARN',
            category: 'SECURITY',
            event: 'MESSAGE_REJECTED',
            direction: 'outgoing',
            deviceId: source,
            sessionId,
            messageId,
            details: { reason: 'sender_unauthenticated' },
          });
          ws.send(JSON.stringify({ type: 'error', message_id: messageId, reason: 'sender_unauthenticated', error: 'Sender not authenticated' }));
          return;
        }
        if (this.sessionManager.isTombstoned && this.sessionManager.isTombstoned(sessionId)) {
          this._emit({
            level: 'WARN',
            category: 'SECURITY',
            event: 'MESSAGE_REJECTED',
            direction: 'outgoing',
            deviceId: source,
            sessionId,
            messageId,
            details: { reason: 'session_permanently_terminated' },
          });
          ws.send(JSON.stringify({
            type: 'error',
            message_id: messageId,
            session_id: sessionId,
            reason: 'session_permanently_terminated',
            error: 'Session has been permanently terminated',
          }));
          return;
        }
        const activeSession = this.sessionManager.getSession(sessionId);
        if (!activeSession) {
          this._emit({
            level: 'WARN',
            category: 'SECURITY',
            event: 'MESSAGE_REJECTED',
            direction: 'outgoing',
            deviceId: source,
            sessionId,
            messageId,
            details: { reason: 'invalid_or_expired_session' },
          });
          ws.send(JSON.stringify({ type: 'error', message_id: messageId, session_id: sessionId, reason: 'invalid_or_expired_session', error: 'Session is invalid, expired, or terminated' }));
          return;
        }
        if (activeSession.handshakeState && activeSession.handshakeState !== 'ACTIVE') {
          ws.send(JSON.stringify({
            type: 'error',
            message_id: messageId,
            session_id: sessionId,
            reason: 'handshake_incomplete',
            error: 'Session handshake is not yet complete',
          }));
          return;
        }
        const isParticipant = activeSession.sourceDevice === source || activeSession.targetDevice === source;
        if (!isParticipant) {
          this._emit({
            level: 'WARN',
            category: 'SECURITY',
            event: 'MESSAGE_REJECTED',
            direction: 'outgoing',
            deviceId: source,
            sessionId,
            messageId,
            details: { reason: 'sender_not_session_participant' },
          });
          ws.send(JSON.stringify({ type: 'error', message_id: messageId, reason: 'sender_not_session_participant', error: 'Sender is not a participant in this session' }));
          return;
        }
        const isTargetParticipant = activeSession.sourceDevice === target || activeSession.targetDevice === target;
        if (!isTargetParticipant) {
          this._emit({
            level: 'WARN',
            category: 'SECURITY',
            event: 'MESSAGE_REJECTED',
            direction: 'outgoing',
            deviceId: source,
            sessionId,
            messageId,
            details: { target, reason: 'target_not_session_participant' },
          });
          ws.send(JSON.stringify({ type: 'error', message_id: messageId, reason: 'target_not_session_participant', error: 'Recipient is not a participant in this session' }));
          return;
        }
        if (msg.epoch !== undefined && Number(msg.epoch) !== activeSession.committedEpoch) {
          ws.send(JSON.stringify({
            type: 'error',
            message_id: messageId,
            session_id: sessionId,
            reason: 'epoch_mismatch',
            error: 'Message epoch does not match active session epoch',
          }));
          return;
        }
        if (msg.direction !== undefined) {
          const expectedDir = activeSession.sourceDevice === source ? 0 : 1;
          if (Number(msg.direction) !== expectedDir) {
            ws.send(JSON.stringify({
              type: 'error',
              message_id: messageId,
              session_id: sessionId,
              reason: 'direction_mismatch',
              error: 'Message direction does not match sender role',
            }));
            return;
          }
        }
        // D10 traffic barrier: reject application messages while session is ROTATING (explicit outcome, never silent drop)
        if (activeSession.status === 'ROTATING') {
          this._emit({
            level: 'INFO',
            category: 'SECURITY',
            event: 'MESSAGE_REJECTED',
            direction: 'outgoing',
            deviceId: source,
            sessionId,
            messageId,
            details: { target, reason: 'session_rotating' },
          });
          ws.send(JSON.stringify({
            type: 'error',
            message_id: messageId,
            session_id: sessionId,
            reason: 'session_rotating',
            error: 'Session is currently rotating keys; retry after rotation completes',
          }));
          return;
        }
      }

      // C-07 / C2-R3: Strict canonical base64 + mandatory metadata validation before relay
      const hasAnyCipherField = msg.ciphertext !== undefined || msg.nonce !== undefined || msg.tag !== undefined;
      if (hasAnyCipherField) {
        const nonceBuf = decodeExactBase64(msg.nonce, 12);
        const tagBuf = decodeExactBase64(msg.tag, 16);
        const ctBuf = decodeCanonicalBase64Bounded(msg.ciphertext, BOUNDS.MAX_PLAINTEXT_BYTES);
        const hasValidMeta =
          typeof msg.suite === 'string' &&
          msg.suite === 'KAIROS-CLASSIC-01' &&
          Number.isInteger(msg.epoch) && msg.epoch >= 1 &&
          (msg.direction === 0 || msg.direction === 1) &&
          Number.isInteger(msg.seq) && msg.seq >= 0;
        if (!nonceBuf || !tagBuf || !ctBuf || !hasValidMeta) {
          this._emit({
            level: 'WARN',
            category: 'SECURITY',
            event: 'MESSAGE_REJECTED',
            direction: 'outgoing',
            deviceId: source,
            sessionId,
            messageId,
            details: { reason: 'malformed_envelope' },
          });
          ws.send(JSON.stringify({
            type: 'error',
            message_id: messageId,
            session_id: sessionId,
            reason: 'malformed_envelope',
            error: 'Malformed E2E ciphertext envelope (requires canonical base64 12B nonce, 16B tag, non-empty <=64 KiB ciphertext, suite, epoch, direction, and seq)',
          }));
          return;
        }
      }

      let result = { allowed: true, threat: null, actions: [] };
      if (this.pipeline) {
        const activeSession =
          this.sessionManager && typeof this.sessionManager.getSession === 'function'
            ? this.sessionManager.getSession(sessionId)
            : null;
        const direction = activeSession && activeSession.sourceDevice === source ? 'outbound' : 'inbound';
        const addr =
          this.server && typeof this.server.address === 'function' ? this.server.address() : null;
        const wsPort = addr && typeof addr === 'object' && addr.port ? addr.port : null;

        result = await this.pipeline.processTraffic({
          sessionId,
          source,
          target,
          sourceIP,
          byteLength: raw.length,
          direction,
          protocol: 'websocket',
          port: wsPort,
        });
      }

      if (!result.allowed) {
        this._emit({
          category: 'SECURITY',
          event: 'MESSAGE_BLOCKED',
          direction: 'outgoing',
          deviceId: source,
          sessionId,
          messageId,
          details: { reason: result.reason || 'policy_block' },
        });
        ws.send(JSON.stringify({
          type: 'error',
          message_id: messageId,
          error: 'Traffic blocked by policy',
          reason: result.reason || 'policy_block',
        }));
        return;
      }

      // Confirm acceptance to sender (distinct from forwarding/ack)
      ws.send(JSON.stringify({
        type: 'message_accepted',
        message_id: messageId,
        session_id: sessionId,
        timestamp: new Date().toISOString(),
      }));

      if (target === 'gateway') {
        // First-class Gateway endpoint (V1 void sink: logs, emits, and acknowledges)
        this._emit({
          category: 'MESSAGE',
          event: 'GATEWAY_MESSAGE_RECEIVED',
          direction: 'incoming',
          deviceId: source,
          sessionId,
          messageId,
          details: { endpoint: 'gateway', bytes: raw.length },
        });
        ws.send(JSON.stringify({
          type: 'message_ack',
          message_id: messageId,
          session_id: sessionId,
          acknowledged_by: 'gateway',
          timestamp: new Date().toISOString(),
        }));
      } else if (target && target !== 'unknown') {
        // B-4.2: Relay original ciphertext envelope UNCHANGED (no decrypt, no re-encrypt, no field mutation)
        const forwardEnvelope = {
          type: 'device_message',
          message_id: messageId,
          session_id: sessionId,
          source_device: source,
          destination_device: target,
          payload: msg.payload,
          timestamp: new Date().toISOString(),
        };
        if (msg.suite !== undefined) forwardEnvelope.suite = msg.suite;
        if (msg.epoch !== undefined) forwardEnvelope.epoch = msg.epoch;
        if (msg.direction !== undefined) forwardEnvelope.direction = msg.direction;
        if (msg.seq !== undefined) forwardEnvelope.seq = msg.seq;
        if (msg.nonce !== undefined) forwardEnvelope.nonce = msg.nonce;
        if (msg.ciphertext !== undefined) forwardEnvelope.ciphertext = msg.ciphertext;
        if (msg.tag !== undefined) forwardEnvelope.tag = msg.tag;

        const delivered = await this.notifyDevice(target, forwardEnvelope);

        if (delivered) {
          this._emit({
            category: 'MESSAGE',
            event: 'MESSAGE_FORWARDED',
            direction: 'outgoing',
            deviceId: target,
            sessionId,
            messageId,
            details: { source, target },
          });
        } else {
          this._emit({
            level: 'WARN',
            category: 'MESSAGE',
            event: 'MESSAGE_UNDELIVERABLE',
            direction: 'internal',
            deviceId: target,
            sessionId,
            messageId,
            details: { source, target, reason: 'target_offline' },
          });
        }
      }

      this.broadcastDashboard({
        type: 'threat_update',
        sessionId,
        messageId,
        threat: result.threat,
        actions: result.actions.map((a) => a.type),
      });
    }
  }

  async _handleHandshakeMessage(ws, msg) {
    const reject = (reason, error, sessionId = null) => {
      this._emit({
        level: 'WARN',
        category: 'SECURITY',
        event: 'HANDSHAKE_REJECTED',
        direction: 'outgoing',
        deviceId: ws.deviceId || null,
        sessionId,
        details: { type: msg.type, reason },
      });
      if (ws.readyState === WebSocket.OPEN) {
        ws.send(JSON.stringify({ type: 'error', session_id: sessionId, reason, error }));
      }
    };

    const sessionId = msg.session_id || msg.sessionId;
    if (!ws.deviceId) {
      reject('unauthenticated_socket', 'Socket is not authenticated', sessionId);
      return;
    }
    if (!sessionId || typeof sessionId !== 'string') {
      reject('missing_session_id', 'session_id is required');
      return;
    }
    if (!this.sessionManager || !this.deviceRegistry) {
      reject('gateway_unavailable', 'SessionManager or DeviceRegistry not configured', sessionId);
      return;
    }
    if (this.sessionManager.isTombstoned && this.sessionManager.isTombstoned(sessionId)) {
      reject('session_permanently_terminated', 'Session is terminated or superseded', sessionId);
      return;
    }

    const session = this.sessionManager.getSession(sessionId);
    if (!session) {
      reject('invalid_or_expired_session', 'Session not found or expired', sessionId);
      return;
    }
    const epoch = Number(msg.epoch);
    if (!Number.isInteger(epoch) || epoch < 1) {
      reject('invalid_epoch', 'epoch must be a positive integer', sessionId);
      return;
    }

    const pendingRot = session.pendingRotation;
    const isPreparingRotation = Boolean(
      pendingRot &&
      (pendingRot.phase === 'PREPARING' || pendingRot.phase === 'AWAITING_PREPARE_ACKS')
    );

    let isRotationHandshake = false;
    let rotationId = null;
    if (epoch === session.committedEpoch) {
      if (msg.rotation_id !== undefined && msg.rotation_id !== null) {
        reject('unexpected_rotation_id', 'rotation_id is only permitted for next-epoch D10 handshakes', sessionId);
        return;
      }
      if (isPreparingRotation) {
        reject('stale_epoch', `Expected rotation epoch ${pendingRot.targetEpoch}`, sessionId);
        return;
      }
    } else if (isPreparingRotation && epoch === pendingRot.targetEpoch) {
      if (typeof msg.rotation_id !== 'string' || msg.rotation_id !== pendingRot.rotationId) {
        reject('rotation_id_mismatch', 'rotation_id does not match active D10 PREPARING rotation', sessionId);
        return;
      }
      isRotationHandshake = true;
      rotationId = pendingRot.rotationId;
      if (!pendingRot.handshake) {
        pendingRot.handshake = { state: 'HANDSHAKING' };
      }
    } else {
      reject('stale_epoch', `Expected epoch ${session.committedEpoch}`, sessionId);
      return;
    }

    // State container: initial epoch-1 handshake uses session.handshakeState;
    // D10 epoch-2+ rotation handshake uses session.pendingRotation.handshake so
    // session.status === 'ROTATING' and session.committedEpoch remain untouched.
    const hsTarget = isRotationHandshake ? pendingRot.handshake : session;
    const getHsState = () => (isRotationHandshake ? hsTarget.state : hsTarget.handshakeState);
    const setHsState = (val) => {
      if (isRotationHandshake) hsTarget.state = val;
      else hsTarget.handshakeState = val;
    };

    const pkEdI = this.deviceRegistry.getPublicKey(session.sourceDevice);
    const pkEdR = this.deviceRegistry.getPublicKey(session.targetDevice);
    if (!pkEdI || !pkEdR) {
      reject('participant_unregistered', 'Session participant is not registered', sessionId);
      return;
    }

    if (msg.type === 'handshake_init') {
      if (ws.deviceId !== session.sourceDevice) {
        reject('unauthorized_sender', 'Only session initiator may send handshake_init', sessionId);
        return;
      }
      if (msg.suite !== session.suite) {
        reject('suite_mismatch', `Expected suite ${session.suite}`, sessionId);
        return;
      }
      if (msg.initiator_id !== session.sourceDevice || msg.responder_id !== session.targetDevice) {
        reject('invalid_participants', 'Participant IDs do not match session', sessionId);
        return;
      }
      const offeredSuites = msg.offered_suites;
      try {
        encodeSuites(offeredSuites);
      } catch (err) {
        reject('invalid_offered_suites', err.message, sessionId);
        return;
      }
      if (!offeredSuites.includes(session.suite)) {
        reject('suite_not_offered', 'Negotiated suite missing from offered_suites', sessionId);
        return;
      }
      const ephPkI = decodeExactBase64(msg.eph_pk_i, BOUNDS.RAW_KEY_LEN);
      const nonceI = decodeExactBase64(msg.nonce_i, BOUNDS.NONCE_LEN);
      const sigI = decodeExactBase64(msg.sig_i, BOUNDS.ED25519_SIG_LEN);
      if (!ephPkI || !nonceI || !sigI) {
        reject('malformed_handshake_fields', 'Invalid base64 or length for eph_pk_i, nonce_i, or sig_i', sessionId);
        return;
      }

      // Idempotent duplicate handling while awaiting response
      if (getHsState() === 'INIT_RELAYED' && hsTarget.pendingHandshake) {
        const same =
          hsTarget.pendingHandshake.ephPkI.equals(ephPkI) &&
          hsTarget.pendingHandshake.nonceI.equals(nonceI) &&
          hsTarget.pendingHandshake.sigI.equals(sigI);
        if (same) return;
        reject('handshake_conflict', 'Conflicting handshake_init for pending session', sessionId);
        return;
      }
      if (getHsState() !== 'HANDSHAKING') {
        reject('unexpected_handshake_state', `Cannot process handshake_init in state ${getHsState()}`, sessionId);
        return;
      }

      const sigInput = buildSigInputInit({
        suite: session.suite,
        offeredSuites,
        sessionId,
        epoch,
        initiatorId: session.sourceDevice,
        responderId: session.targetDevice,
        pkEdI,
        ephPkI,
        nonceI,
        rotationId,
      });
      if (!verifyEd25519Signature(pkEdI, sigInput, sigI)) {
        reject('invalid_signature', 'handshake_init Ed25519 signature verification failed', sessionId);
        return;
      }

      hsTarget.pendingHandshake = {
        epoch,
        rotationId,
        offeredSuites: [...offeredSuites],
        ephPkI,
        nonceI,
        sigI,
      };
      setHsState('INIT_RELAYED');
      session.lastActivity = Date.now();

      await this.notifyDevice(session.targetDevice, {
        ...msg,
        pk_ed_i: extractRawPublicKey(pkEdI, 'ed25519').toString('base64'),
      });
      this._emit({
        category: 'SESSION',
        event: 'HANDSHAKE_INIT_RELAYED',
        direction: 'outgoing',
        deviceId: session.targetDevice,
        sessionId,
        details: { epoch, suite: session.suite, ...(rotationId ? { rotationId } : {}) },
      });
      return;
    }

    if (msg.type === 'handshake_response') {
      if (ws.deviceId !== session.targetDevice) {
        reject('unauthorized_sender', 'Only session responder may send handshake_response', sessionId);
        return;
      }
      if (msg.suite !== session.suite) {
        reject('suite_mismatch', `Expected suite ${session.suite}`, sessionId);
        return;
      }
      const ephPkR = decodeExactBase64(msg.eph_pk_r, BOUNDS.RAW_KEY_LEN);
      const nonceR = decodeExactBase64(msg.nonce_r, BOUNDS.NONCE_LEN);
      const sigR = decodeExactBase64(msg.sig_r, BOUNDS.ED25519_SIG_LEN);
      if (!ephPkR || !nonceR || !sigR) {
        reject('malformed_handshake_fields', 'Invalid base64 or length for eph_pk_r, nonce_r, or sig_r', sessionId);
        return;
      }

      if (getHsState() === 'RESPONSE_RELAYED' && hsTarget.pendingHandshake) {
        const same =
          hsTarget.pendingHandshake.ephPkR &&
          hsTarget.pendingHandshake.ephPkR.equals(ephPkR) &&
          hsTarget.pendingHandshake.nonceR.equals(nonceR) &&
          hsTarget.pendingHandshake.sigR.equals(sigR);
        if (same) return;
        reject('handshake_conflict', 'Conflicting handshake_response for pending session', sessionId);
        return;
      }
      if (getHsState() !== 'INIT_RELAYED' || !hsTarget.pendingHandshake) {
        reject('unexpected_handshake_state', `Cannot process handshake_response in state ${getHsState()}`, sessionId);
        return;
      }

      const transcript = buildCanonicalTranscript({
        suite: session.suite,
        offeredSuites: hsTarget.pendingHandshake.offeredSuites,
        sessionId,
        epoch,
        initiatorId: session.sourceDevice,
        responderId: session.targetDevice,
        pkEdI,
        pkEdR,
        ephPkI: hsTarget.pendingHandshake.ephPkI,
        ephPkR,
        nonceI: hsTarget.pendingHandshake.nonceI,
        nonceR,
        rotationId,
      });
      const transcriptHash = computeTranscriptHash(transcript);
      const sigInputResp = buildSigInputResp(transcriptHash);
      if (!verifyEd25519Signature(pkEdR, sigInputResp, sigR)) {
        reject('invalid_signature', 'handshake_response Ed25519 signature verification failed', sessionId);
        return;
      }

      hsTarget.pendingHandshake.ephPkR = ephPkR;
      hsTarget.pendingHandshake.nonceR = nonceR;
      hsTarget.pendingHandshake.sigR = sigR;
      hsTarget.pendingHandshake.transcriptHash = transcriptHash;
      setHsState('RESPONSE_RELAYED');
      session.lastActivity = Date.now();

      await this.notifyDevice(session.sourceDevice, msg);
      this._emit({
        category: 'SESSION',
        event: 'HANDSHAKE_RESPONSE_RELAYED',
        direction: 'outgoing',
        deviceId: session.sourceDevice,
        sessionId,
        details: { epoch, suite: session.suite, ...(rotationId ? { rotationId } : {}) },
      });
      return;
    }

    if (msg.type === 'handshake_confirm') {
      if (ws.deviceId !== session.sourceDevice) {
        reject('unauthorized_sender', 'Only session initiator may send handshake_confirm', sessionId);
        return;
      }
      const confirmI = decodeExactBase64(msg.confirm_i, 32);
      if (!confirmI || !isValidKeyFp(msg.key_fp)) {
        reject('malformed_handshake_fields', 'Invalid confirm_i or key_fp', sessionId);
        return;
      }
      if (getHsState() === 'CONFIRM_RELAYED' && hsTarget.pendingHandshake) {
        if (hsTarget.pendingHandshake.keyFpI === msg.key_fp.toLowerCase()) return;
        reject('handshake_conflict', 'Conflicting handshake_confirm', sessionId);
        return;
      }
      if (getHsState() !== 'RESPONSE_RELAYED' || !hsTarget.pendingHandshake) {
        reject('unexpected_handshake_state', `Cannot process handshake_confirm in state ${getHsState()}`, sessionId);
        return;
      }

      hsTarget.pendingHandshake.keyFpI = msg.key_fp.toLowerCase();
      setHsState('CONFIRM_RELAYED');
      session.lastActivity = Date.now();
      await this.notifyDevice(session.targetDevice, msg);
      return;
    }

    if (msg.type === 'handshake_ready') {
      if (ws.deviceId !== session.targetDevice) {
        reject('unauthorized_sender', 'Only session responder may send handshake_ready', sessionId);
        return;
      }
      const confirmR = decodeExactBase64(msg.confirm_r, 32);
      if (!confirmR || !isValidKeyFp(msg.key_fp)) {
        reject('malformed_handshake_fields', 'Invalid confirm_r or key_fp', sessionId);
        return;
      }
      const keyFpR = msg.key_fp.toLowerCase();
      if (
        (!isRotationHandshake && session.handshakeState === 'ACTIVE' && session.keyFp === keyFpR) ||
        (isRotationHandshake && hsTarget.state === 'READY_RELAYED' && hsTarget.keyFp === keyFpR)
      ) {
        return; // Idempotent duplicate
      }
      if (getHsState() !== 'CONFIRM_RELAYED' || !hsTarget.pendingHandshake) {
        reject('unexpected_handshake_state', `Cannot process handshake_ready in state ${getHsState()}`, sessionId);
        return;
      }
      // Public equality check ONLY — not key authentication or security boundary
      if (keyFpR !== hsTarget.pendingHandshake.keyFpI) {
        reject('key_fp_mismatch', 'Endpoint public fingerprints do not match', sessionId);
        return;
      }

      if (isRotationHandshake) {
        // Keep session.status === 'ROTATING' and committedEpoch untouched until D10 commit ACKs!
        hsTarget.keyFp = keyFpR;
        hsTarget.state = 'READY_RELAYED';
        hsTarget.pendingHandshake = null;
        session.lastActivity = Date.now();
        await this.notifyDevice(session.sourceDevice, msg);
        this._emit({
          category: 'SESSION',
          event: 'ROTATION_HANDSHAKE_READY_RELAYED',
          direction: 'internal',
          sessionId,
          details: { epoch, rotationId, suite: session.suite, keyFp: keyFpR },
        });
        return;
      }

      session.keyFp = keyFpR;
      session.handshakeState = 'ACTIVE';
      session.status = 'active';
      session.pendingHandshake = null;
      session.lastActivity = Date.now();

      await this.notifyDevice(session.sourceDevice, msg);
      this._emit({
        category: 'SESSION',
        event: 'HANDSHAKE_METADATA_ACTIVE',
        direction: 'internal',
        sessionId,
        details: { epoch, suite: session.suite, keyFp: keyFpR },
      });
    }
  }

  async notifyDevice(deviceId, messageObject) {
    const sockets = this.clients.get(deviceId);
    if (!sockets || sockets.size === 0) {
      return false;
    }
    const serialized = JSON.stringify(messageObject);
    let sent = false;
    for (const ws of sockets) {
      if (ws.readyState === WebSocket.OPEN) {
        ws.send(serialized);
        sent = true;
      }
    }
    return sent;
  }

  async sendError(deviceId, errorObject) {
    return this.notifyDevice(deviceId, {
      type: 'error',
      ...(errorObject || {}),
    });
  }

  broadcastDashboard(event) {
    return this.notifyDevice(DASHBOARD_ID, {
      timestamp: new Date().toISOString(),
      ...(event || {}),
    });
  }

  broadcastMonitor(event) {
    return this.notifyDevice(MONITOR_ID, {
      type: 'gateway_event',
      event,
    });
  }

  getConnectedCount() {
    let count = 0;
    for (const [id, set] of this.clients.entries()) {
      if (id === MONITOR_ID) continue;
      count += set.size;
    }
    return count;
  }

  close() {
    if (this._pingTimer) {
      clearInterval(this._pingTimer);
      this._pingTimer = null;
    }
    if (this.wss) {
      this.wss.close();
      this.wss = null;
    }
    this.clients.clear();
  }
}

module.exports = {
  GatewayWebSocketServer,
  DASHBOARD_ID,
  MONITOR_ID,
};
