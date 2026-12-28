'use strict';

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const GENESIS_HASH = '0'.repeat(64);

function canonicalizeValue(value) {
  if (value === null || typeof value !== 'object') {
    return value;
  }
  if (Array.isArray(value)) {
    return value.map(canonicalizeValue);
  }
  const sorted = {};
  for (const key of Object.keys(value).sort()) {
    if (value[key] !== undefined) {
      sorted[key] = canonicalizeValue(value[key]);
    }
  }
  return sorted;
}

function canonicalStringify(obj) {
  return JSON.stringify(canonicalizeValue(obj));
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
  constructor(persistPath = null, options = {}) {
    this.persistPath = persistPath;
    this.maxEntries = options.maxEntries || 10000;
    this.entries = [];
    this.baseSeq = 0;
    this.basePrevHash = GENESIS_HASH;
    this.evictedCount = 0;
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
    if (this.entries.length > 0) {
      this.baseSeq = this.entries[0].seq;
      this.basePrevHash = this.entries[0].prevHash;
    }
  }

  append(action, sessionId = null, details = {}) {
    const last = this.entries.length > 0 ? this.entries[this.entries.length - 1] : null;
    const seq = last ? last.seq + 1 : this.baseSeq;
    const prevHash = last ? last.hash : this.basePrevHash;
    const timestamp = new Date().toISOString();
    const hash = computeEntryHash(prevHash, seq, timestamp, action, sessionId, details);
    const entry = { seq, timestamp, action, sessionId, details, prevHash, hash };
    this.entries.push(entry);

    // Bounded in-memory retention (only when not backed by persistent ledger file)
    if (!this.persistPath && this.entries.length > this.maxEntries) {
      const removed = this.entries.shift();
      this.baseSeq = this.entries[0].seq;
      this.basePrevHash = removed.hash;
      this.evictedCount += 1;
    }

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
      const expectedSeq = this.baseSeq + i;
      if (e.seq !== expectedSeq) {
        return { valid: false, failedAt: i, reason: `Expected seq ${expectedSeq}, got ${e.seq}` };
      }
      const expectedPrev = i === 0 ? this.basePrevHash : this.entries[i - 1].hash;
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
