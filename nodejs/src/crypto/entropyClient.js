'use strict';

const crypto = require('crypto');

class EntropyClient {
  constructor(options = {}) {
    this.baseUrl = (options.url || 'http://127.0.0.1:8080').replace(/\/+$/, '');
    this.timeoutMs = options.timeoutMs || 3000;
    this.allowFallback = options.allowFallback === true;
    this.logger = options.logger || null;
  }

  async _request(path, { method = 'GET', body } = {}) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);

    try {
      const headers = { Accept: 'application/json' };
      const init = {
        method,
        headers,
        signal: controller.signal,
      };

      if (body !== undefined) {
        headers['Content-Type'] = 'application/json';
        init.body = JSON.stringify(body);
      }

      const response = await fetch(`${this.baseUrl}${path}`, init);
      const text = await response.text();
      let json = null;
      try {
        json = text ? JSON.parse(text) : {};
      } catch (err) {
        throw new Error(`Entropy service returned invalid JSON (${response.status})`);
      }

      if (!response.ok) {
        const message = json.error || `Entropy service HTTP ${response.status}`;
        throw new Error(message);
      }

      return json;
    } finally {
      clearTimeout(timer);
    }
  }

  async getHealth() {
    return this._request('/health');
  }

  async getStatus() {
    return this._request('/status');
  }

  async getRandomBytes(length = 32) {
    if (!Number.isInteger(length) || length <= 0) {
      throw new Error('length must be a positive integer');
    }

    try {
      const data = await this._request(`/entropy?bytes=${encodeURIComponent(length)}`);
      const b64 = (typeof data.base64 === 'string' && data.base64.length > 0)
        ? data.base64
        : (typeof data.bytes === 'string' && data.bytes.length > 0 ? data.bytes : null);
      if (!b64) {
        throw new Error('Entropy response missing bytes payload');
      }
      if (b64.length % 4 !== 0 || !/^[A-Za-z0-9+/]+={0,2}$/.test(b64)) {
        throw new Error('Entropy response contains invalid base64 payload');
      }
      const buf = Buffer.from(b64, 'base64');
      if (buf.length !== length) {
        throw new Error(`Entropy response byte length mismatch: expected ${length}, got ${buf.length}`);
      }
      return buf;
    } catch (err) {
      if (this.allowFallback) {
        if (this.logger) {
          this.logger.warn('Entropy service unavailable; using Node crypto fallback', {
            error: err.message,
            bytes: length,
          });
        }
        return crypto.randomBytes(length);
      }
      throw err;
    }
  }

  async generateKey(options = { type: 'random' }) {
    return this._request('/keygen', { method: 'POST', body: options });
  }

  async encrypt(dataBase64, keyHex) {
    return this._request('/encrypt', {
      method: 'POST',
      body: { data: dataBase64, key: keyHex },
    });
  }

  async decrypt(ciphertextBase64, keyHex, iv, tag) {
    return this._request('/decrypt', {
      method: 'POST',
      body: { ciphertext: ciphertextBase64, key: keyHex, iv, tag },
    });
  }

  async reseed() {
    return this._request('/reseed', { method: 'POST', body: {} });
  }
}

module.exports = {
  EntropyClient,
};
