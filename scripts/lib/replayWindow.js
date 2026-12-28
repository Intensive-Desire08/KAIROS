'use strict';

/**
 * KAIROS-CLASSIC-01 — Endpoint-ONLY concurrency-safe replay window (B-1.4).
 *
 * CRITICAL OWNERSHIP BOUNDARY:
 * - Replay state is maintained strictly by each receiving ENDPOINT.
 * - The Gateway MUST NEVER import or execute this module.
 * - Implements W = 64 sliding bitmap (RFC 6479 principles) with three-phase
 *   processing: (1) read-only pre-check, (2) authentication OUTSIDE the lock,
 *   (3) atomic recheck (including active epoch revalidation) & commit before
 *   delivering plaintext.
 */

const WINDOW_SIZE = 64n;
const WINDOW_MASK = 0xffffffffffffffffn;

class AsyncMutex {
  constructor() {
    this._queue = Promise.resolve();
  }

  run(fn) {
    const next = this._queue.then(fn, fn);
    this._queue = next.catch(() => {});
    return next;
  }
}

class RateLimitedAuthFailureTracker {
  constructor({ windowMs = 10000, maxEventsPerWindow = 5, onAlert = null } = {}) {
    this.windowMs = windowMs;
    this.maxEventsPerWindow = maxEventsPerWindow;
    this.onAlert = onAlert;
    this.totalFailures = 0;
    this.suppressedInWindow = 0;
    this.windowStart = Date.now();
    this.eventsInWindow = 0;
  }

  recordFailure(now = Date.now(), meta = {}) {
    this.totalFailures += 1;
    if (now - this.windowStart >= this.windowMs) {
      this.windowStart = now;
      this.eventsInWindow = 0;
      this.suppressedInWindow = 0;
    }

    if (this.eventsInWindow < this.maxEventsPerWindow) {
      this.eventsInWindow += 1;
      if (typeof this.onAlert === 'function') {
        this.onAlert({
          type: 'decrypt_auth_failure',
          totalFailures: this.totalFailures,
          windowFailures: this.eventsInWindow,
          suppressedInWindow: this.suppressedInWindow,
          ...meta,
        });
      }
      return { logged: true, suppressed: false, totalFailures: this.totalFailures };
    }

    this.suppressedInWindow += 1;
    return { logged: false, suppressed: true, totalFailures: this.totalFailures };
  }
}

class ReplayWindow {
  constructor({ epoch, windowSize = WINDOW_SIZE, failureTracker = null } = {}) {
    if (epoch === undefined || epoch === null) {
      throw new Error('epoch is required');
    }
    this.activeEpoch = BigInt(epoch);
    this.windowSize = BigInt(windowSize);
    this.windowMask = (1n << this.windowSize) - 1n;
    this.initialized = false;
    this.highestSeq = 0n;
    this.bitmap = 0n;
    this._mutex = new AsyncMutex();
    this.failureTracker = failureTracker || new RateLimitedAuthFailureTracker();
  }

  /**
   * Read-only replay/epoch check. NEVER mutates window state.
   */
  precheck(epoch, seq) {
    const epochBig = BigInt(epoch);
    const seqBig = typeof seq === 'bigint' ? seq : BigInt(seq);
    if (epochBig !== this.activeEpoch) {
      return { ok: false, reason: 'epoch_mismatch' };
    }
    if (seqBig < 0n || seqBig > WINDOW_MASK) {
      return { ok: false, reason: 'seq_out_of_range' };
    }
    if (!this.initialized) {
      return { ok: true };
    }
    if (seqBig > this.highestSeq) {
      return { ok: true };
    }
    const diff = this.highestSeq - seqBig;
    if (diff >= this.windowSize) {
      return { ok: false, reason: 'seq_too_old' };
    }
    if (((this.bitmap >> diff) & 1n) === 1n) {
      return { ok: false, reason: 'replay_detected' };
    }
    return { ok: true };
  }

  /**
   * Three-phase concurrency-safe receive pipeline:
   *   1. Read-only pre-check (never mutates state)
   *   2. Run `authenticateFn()` (AES-256-GCM decrypt) OUTSIDE the lock
   *   3. Under per-direction mutex: re-verify activeEpoch & duplicate/window
   *      bounds, commit window update atomically, then return plaintext.
   */
  async receiveAndCommit(epoch, seq, authenticateFn) {
    // Phase 1: Read-only pre-check
    const pre = this.precheck(epoch, seq);
    if (!pre.ok) {
      return { accepted: false, reason: pre.reason };
    }

    // Phase 2: Authentication / decryption OUTSIDE the lock
    let plaintext;
    try {
      plaintext = await authenticateFn();
    } catch (err) {
      this.failureTracker.recordFailure(Date.now(), {
        epoch: String(epoch),
        seq: String(seq),
        error: err && err.message ? err.message : 'auth_failed',
      });
      return { accepted: false, reason: 'auth_failed' };
    }

    // Phase 3: Atomic recheck-and-commit
    return this._mutex.run(() => {
      const recheck = this.precheck(epoch, seq);
      if (!recheck.ok) {
        return { accepted: false, reason: recheck.reason === 'replay_detected' ? 'concurrent_replay_rejected' : recheck.reason };
      }

      const seqBig = typeof seq === 'bigint' ? seq : BigInt(seq);
      if (!this.initialized) {
        this.initialized = true;
        this.highestSeq = seqBig;
        this.bitmap = 1n;
      } else if (seqBig > this.highestSeq) {
        const shift = seqBig - this.highestSeq;
        this.bitmap = shift >= this.windowSize ? 1n : ((this.bitmap << shift) | 1n) & this.windowMask;
        this.highestSeq = seqBig;
      } else {
        const diff = this.highestSeq - seqBig;
        this.bitmap |= 1n << diff;
      }

      return { accepted: true, plaintext };
    });
  }

  /**
   * Atomically advance to a new epoch (invalidating any in-flight Phase 2
   * decrypts for the old epoch when they enter Phase 3).
   */
  async transitionToEpoch(newEpoch) {
    return this._mutex.run(() => {
      const next = BigInt(newEpoch);
      if (next <= this.activeEpoch) {
        throw new Error(`New epoch ${next} must be > active epoch ${this.activeEpoch}`);
      }
      this.activeEpoch = next;
      this.initialized = false;
      this.highestSeq = 0n;
      this.bitmap = 0n;
    });
  }
}

module.exports = {
  WINDOW_SIZE,
  AsyncMutex,
  RateLimitedAuthFailureTracker,
  ReplayWindow,
};
