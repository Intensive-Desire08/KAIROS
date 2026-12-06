'use strict';

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const GENESIS_HASH = '0'.repeat(64);

function canonicalStringify(obj) {
  return JSON.stringify(obj, Object.keys(obj).sort());
}

function computeEntryHash(prevHash, seq, timestamp, action, sessionId, details) {
  const payload = canonicalStringify({
    prevHash,
    seq,
    timestamp,
    action,
    sessionId: sessionId || null,
    details: details || {},
  });
  return crypto.createHash('sha256').update(payload).digest('hex');
}

/**
 * Lightweight, SHA-256-chained, tamper-evident audit ledger for DTRE actions.
 */
class AuditLedger {
  constructor(persistPath = null) {
    this.persistPath = persistPath;
    this.entries = [];
    if (this.persistPath && fs.existsSync(this.persistPath)) {
      this._loadFromFile();
    }
  }

  _loadFromFile() {
    const raw = fs.readFileSync(this.persistPath, 'utf8').trim();
    if (!raw) return;
    this.entries = raw
      .split('\n')
      .filter(Boolean)
      .map((line) => JSON.parse(line));
  }

  append(action, sessionId = null, details = {}) {
    const seq = this.entries.length;
    const prevHash = seq === 0 ? GENESIS_HASH : this.entries[seq - 1].hash;
    const timestamp = new Date().toISOString();
    const hash = computeEntryHash(prevHash, seq, timestamp, action, sessionId, details);
    const entry = { seq, timestamp, action, sessionId, details, prevHash, hash };
    this.entries.push(entry);

    if (this.persistPath) {
      fs.mkdirSync(path.dirname(this.persistPath), { recursive: true });
      fs.appendFileSync(this.persistPath, JSON.stringify(entry) + '\n', 'utf8');
    }
    return entry;
  }

  getEntries() {
    return this.entries.slice();
  }

  verify() {
    for (let i = 0; i < this.entries.length; i++) {
      const e = this.entries[i];
      if (e.seq !== i) {
        return { valid: false, failedAt: i, reason: `Expected seq ${i}, got ${e.seq}` };
      }
      const expectedPrev = i === 0 ? GENESIS_HASH : this.entries[i - 1].hash;
      if (e.prevHash !== expectedPrev) {
        return { valid: false, failedAt: i, reason: 'prevHash mismatch' };
      }
      const expectedHash = computeEntryHash(
        e.prevHash,
        e.seq,
        e.timestamp,
        e.action,
        e.sessionId,
        e.details
      );
      if (e.hash !== expectedHash) {
        return { valid: false, failedAt: i, reason: 'entry hash mismatch' };
      }
    }
    return { valid: true, length: this.entries.length };
  }
}

module.exports = { AuditLedger, GENESIS_HASH };
