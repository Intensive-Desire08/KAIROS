'use strict';

/**
 * Gateway CryptoEngine (KAIROS-CLASSIC-01).
 *
 * Legacy public-input SHA-256 `hybridEncrypt()` / `hybridDecrypt()` (Defect D3)
 * and simplified `deriveSessionKey()` have been retired in B-1.5.
 * The Gateway MUST NOT generate, derive, store, or decrypt endpoint E2E keys.
 */

const { SUITE_CLASSIC_01 } = require('./classicProtocol');

class CryptoEngine {
  constructor(options = {}) {
    this.entropyClient = options.entropyClient || null;
    this.suite = options.suite || SUITE_CLASSIC_01;
  }

  async _randomBytes(n) {
    if (!this.entropyClient) {
      throw new Error('EntropyClient is required for Gateway random bytes (fail-closed C2)');
    }
    return this.entropyClient.getRandomBytes(n);
  }
}

module.exports = {
  CryptoEngine,
  SUITE_CLASSIC_01,
};
