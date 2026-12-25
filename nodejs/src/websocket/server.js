'use strict';

const { WebSocketServer, WebSocket } = require('ws');

const DASHBOARD_ID = '__dashboard__';

class GatewayWebSocketServer {
  constructor(options = {}) {
    this.server = options.server || null;
    this.logger = options.logger || null;
    this.pipeline = options.pipeline || null;
    this.maxPayload = options.maxMessageSizeBytes || 1048576;
    this.pingIntervalMs = (options.pingIntervalSeconds || 30) * 1000;

    this.wss = null;
    this.clients = new Map(); // deviceId -> Set<WebSocket>
    this._pingTimer = null;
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

    this.wss.on('connection', (ws, req) => {
      const url = new URL(req.url || '/', 'http://127.0.0.1');
      const deviceId = url.searchParams.get('deviceId');
      ws.isAlive = true;

      if (deviceId) {
        this._registerSocket(deviceId, ws);
      }

      ws.on('pong', () => {
        ws.isAlive = true;
      });

      ws.on('message', (raw) => {
        this._handleMessage(ws, raw, req.socket ? req.socket.remoteAddress : null);
      });

      ws.on('close', () => {
        this._unregisterSocket(ws);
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
      this._registerSocket(msg.deviceId, ws);
      ws.send(JSON.stringify({ type: 'registered', deviceId: msg.deviceId }));
      return;
    }

    if (msg.type === 'data' && this.pipeline && msg.sessionId) {
      const result = await this.pipeline.processTraffic({
        sessionId: msg.sessionId,
        source: ws.deviceId || msg.source || 'unknown',
        target: msg.target || 'unknown',
        sourceIP,
        byteLength: raw.length,
        direction: 'inbound',
        protocol: 'websocket',
      });

      if (!result.allowed) {
        ws.send(JSON.stringify({
          type: 'error',
          error: 'Traffic blocked by policy',
          reason: result.reason || 'policy_block',
        }));
        return;
      }

      if (msg.target) {
        await this.notifyDevice(msg.target, {
          type: 'data',
          session_id: msg.sessionId,
          source: ws.deviceId || msg.source,
          payload: msg.payload,
        });
      }

      this.broadcastDashboard({
        type: 'threat_update',
        sessionId: msg.sessionId,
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

  getConnectedCount() {
    let count = 0;
    for (const set of this.clients.values()) {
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
};
