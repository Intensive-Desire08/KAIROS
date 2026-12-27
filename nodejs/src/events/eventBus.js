'use strict';

const { EventEmitter } = require('events');
const crypto = require('crypto');

const MAX_BUFFER = 500;

class GatewayEventBus extends EventEmitter {
  constructor(options = {}) {
    super();
    this.maxBuffer = options.maxBuffer || MAX_BUFFER;
    this.printToConsole = options.printToConsole === true;
    this.buffer = [];
    this.counter = 0;
  }

  emitEvent({
    level = 'INFO',
    category = 'SYSTEM',
    event,
    direction = 'internal',
    deviceId = null,
    sessionId = null,
    messageId = null,
    requestId = null,
    details = {},
  } = {}) {
    this.counter += 1;
    const entry = {
      id: `EVT-${String(this.counter).padStart(6, '0')}`,
      timestamp: new Date().toISOString(),
      level: String(level).toUpperCase(),
      category: String(category).toUpperCase(),
      event: String(event || 'UNKNOWN').toUpperCase(),
      direction,
      requestId: requestId || null,
      deviceId: deviceId || null,
      sessionId: sessionId || null,
      messageId: messageId || null,
      details: details || {},
    };

    this.buffer.push(entry);
    if (this.buffer.length > this.maxBuffer) {
      this.buffer.shift();
    }

    if (this.printToConsole) {
      const t = entry.timestamp.slice(11, 23);
      const parts = [`[${t}] [${entry.category}] ${entry.event}`];
      if (entry.deviceId) parts.push(`  Device   : ${entry.deviceId}`);
      if (entry.sessionId) parts.push(`  Session  : ${entry.sessionId}`);
      if (entry.messageId) parts.push(`  Message  : ${entry.messageId}`);
      if (entry.requestId) parts.push(`  Request  : ${entry.requestId}`);
      console.log(parts.join('\n'));
    }

    this.emit('event', entry);
    return entry;
  }

  nextId(prefix = 'REQ') {
    return `${prefix}-${crypto.randomBytes(3).toString('hex').toUpperCase()}`;
  }

  getRecent({ category, deviceId, sessionId, messageId, level, limit = 100 } = {}) {
    return this.buffer
      .filter((e) => {
        if (category && e.category !== String(category).toUpperCase()) return false;
        if (level && e.level !== String(level).toUpperCase()) return false;
        if (deviceId && e.deviceId !== deviceId) return false;
        if (sessionId && e.sessionId !== sessionId) return false;
        if (messageId && e.messageId !== messageId) return false;
        return true;
      })
      .slice(-Math.max(1, Math.min(Number(limit) || 100, this.maxBuffer)));
  }
}

module.exports = {
  GatewayEventBus,
};
