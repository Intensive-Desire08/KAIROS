'use strict';

const crypto = require('crypto');

const HYBRID_SUITE = 'KAIROS-HYBRID-01';
const AES_ALGO = 'aes-256-gcm';
const IV_BYTES = 12;

function toKeyBuffer(key) {
  if (Buffer.isBuffer(key)) {
    return key;
  }
  if (typeof key === 'string') {
    if (/^[0-9a-fA-F]{64}$/.test(key)) {
      return Buffer.from(key, 'hex');
    }
    return Buffer.from(key, 'base64');
  }
  throw new Error('Key must be a Buffer, 64-char hex string, or base64 string');
}

class CryptoEngine {
  constructor(options = {}) {
    this.entropyClient = options.entropyClient || null;
    this.suite = options.suite || HYBRID_SUITE;
  }

  async _randomBytes(n) {
    if (this.entropyClient) {
      return this.entropyClient.getRandomBytes(n);
    }
    return crypto.randomBytes(n);
  }

  deriveSessionKey(sharedSecret, salt = Buffer.alloc(0), info = this.suite) {
    const ikm = Buffer.isBuffer(sharedSecret) ? sharedSecret : Buffer.from(String(sharedSecret));
    const saltBuf = Buffer.isBuffer(salt) ? salt : Buffer.from(String(salt));
    const prk = crypto.createHmac('sha256', saltBuf.length ? saltBuf : Buffer.alloc(32, 0)).update(ikm).digest();
    return crypto.createHmac('sha256', prk).update(`${info}\x01`).digest();
  }

  async aesEncrypt(plaintext, key) {
    const keyBuf = toKeyBuffer(key);
    const dataBuf = Buffer.isBuffer(plaintext) ? plaintext : Buffer.from(String(plaintext), 'utf8');
    const iv = await this._randomBytes(IV_BYTES);

    const cipher = crypto.createCipheriv(AES_ALGO, keyBuf, iv);
    const ciphertext = Buffer.concat([cipher.update(dataBuf), cipher.final()]);
    const tag = cipher.getAuthTag();

    return {
      ciphertext: ciphertext.toString('base64'),
      iv: iv.toString('base64'),
      tag: tag.toString('base64'),
    };
  }

  aesDecrypt(payload, key) {
    if (!payload || !payload.ciphertext || !payload.iv || !payload.tag) {
      throw new Error('Encrypted payload must include ciphertext, iv, and tag');
    }
    const keyBuf = toKeyBuffer(key);
    const iv = Buffer.from(payload.iv, 'base64');
    const tag = Buffer.from(payload.tag, 'base64');
    const ciphertext = Buffer.from(payload.ciphertext, 'base64');

    const decipher = crypto.createDecipheriv(AES_ALGO, keyBuf, iv);
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  }

  /**
   * KAIROS-HYBRID-01 envelope wrapper matching DTRE ActionExecutor's contract:
   *   cryptoEngine.hybridEncrypt(newKey, recipientPublicKey, { suite, nonce })
   */
  async hybridEncrypt(plaintextBuf, recipientPublicKey, options = {}) {
    if (!plaintextBuf || !Buffer.isBuffer(plaintextBuf)) {
      throw new Error('plaintextBuf must be a Buffer');
    }

    const suite = options.suite || this.suite;
    const nonce = options.nonce || (await this._randomBytes(IV_BYTES)).toString('hex');
    const recipientMaterial = recipientPublicKey ? String(recipientPublicKey) : 'ephemeral-recipient';

    const wrappingKey = crypto
      .createHash('sha256')
      .update(`${suite}|${recipientMaterial}|${nonce}`)
      .digest();

    const encrypted = await this.aesEncrypt(plaintextBuf, wrappingKey);

    return {
      suite,
      nonce,
      ciphertext: encrypted.ciphertext,
      iv: encrypted.iv,
      tag: encrypted.tag,
    };
  }

  hybridDecrypt(envelope, recipientPublicKey) {
    if (!envelope || !envelope.nonce || !envelope.ciphertext || !envelope.iv || !envelope.tag) {
      throw new Error('Invalid hybrid envelope');
    }
    const suite = envelope.suite || this.suite;
    const recipientMaterial = recipientPublicKey ? String(recipientPublicKey) : 'ephemeral-recipient';

    const wrappingKey = crypto
      .createHash('sha256')
      .update(`${suite}|${recipientMaterial}|${envelope.nonce}`)
      .digest();

    return this.aesDecrypt(envelope, wrappingKey);
  }
}

module.exports = {
  CryptoEngine,
  HYBRID_SUITE,
};
