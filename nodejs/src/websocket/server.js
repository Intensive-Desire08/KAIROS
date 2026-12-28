'use strict';

const crypto = require('crypto');
const { WebSocketServer, WebSocket } = require('ws');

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
    this.maxPayload = options.maxMessageSizeBytes || 1048576;
    this.pingIntervalMs = (options.pingIntervalSeconds || 30) * 1000;

    this.wss = null;
    this.clients = new Map(); // deviceId -> Set<WebSocket>
    this._pingTimer = null;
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
      server,
      maxPayload: this.maxPayload,
    });

    if (this.eventBus) {
      this.eventBus.on('event', (entry) => {
        this.broadcastMonitor(entry);
      });
    }

    this.wss.on('connection', (ws, req) => {
      const url = new URL(req.url || '/', 'http://127.0.0.1');
      const deviceId = url.searchParams.get('deviceId');
      ws.isAlive = true;

      if (deviceId) {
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
      }

      ws.on('pong', () => {
        ws.isAlive = true;
      });

      ws.on('message', (raw) => {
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

    if (msg.type === 'register' && msg.deviceId) {
      const deviceId = msg.deviceId;
      if (
        deviceId !== MONITOR_ID &&
        deviceId !== DASHBOARD_ID &&
        this.clients.has(deviceId) &&
        Array.from(this.clients.get(deviceId)).some((s) => s !== ws && s.readyState === WebSocket.OPEN)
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
      ws.send(JSON.stringify({ type: 'registered', deviceId }));
      if (
        deviceId !== MONITOR_ID &&
        deviceId !== DASHBOARD_ID &&
        this.pipeline &&
        this.pipeline.actionExecutor &&
        typeof this.pipeline.actionExecutor.reconcileDeviceOnReconnect === 'function'
      ) {
        Promise.resolve(this.pipeline.actionExecutor.reconcileDeviceOnReconnect(deviceId)).catch(() => {});
      }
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
      this._emit({
        category: 'MESSAGE',
        event: 'MESSAGE_ACK',
        direction: 'incoming',
        deviceId: ws.deviceId || null,
        sessionId: msg.session_id || null,
        messageId: msg.message_id,
        details: { from: ws.deviceId || null, to: msg.source_device || null },
      });
      if (msg.source_device) {
        await this.notifyDevice(msg.source_device, {
          type: 'message_ack',
          message_id: msg.message_id,
          session_id: msg.session_id || null,
          acknowledged_by: ws.deviceId || null,
          timestamp: new Date().toISOString(),
        });
      }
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
          ws.send(JSON.stringify({ type: 'error', message_id: messageId, reason: 'invalid_or_expired_session', error: 'Session is invalid, expired, or terminated' }));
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
        const delivered = await this.notifyDevice(target, {
          type: 'device_message',
          message_id: messageId,
          session_id: sessionId,
          source_device: source,
          destination_device: target,
          payload: msg.payload,
          timestamp: new Date().toISOString(),
        });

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
