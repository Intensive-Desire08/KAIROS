'use strict';

/**
 * KAIROS-CLASSIC-01 — Endpoint-ONLY cryptographic primitives (B-1.2 & B-1.3).
 *
 * CRITICAL OWNERSHIP BOUNDARY:
 * - This module executes strictly on ENDPOINTS (VirtualIoTSim / IoT devices).
 * - The Gateway MUST NEVER import or execute this module.
 * - Imports only Node.js built-in `crypto` and Gateway-safe canonical encoders.
 */

const crypto = require('crypto');
const {
  lp,
  CONFIRM_DOMAIN_I2R,
  CONFIRM_DOMAIN_R2I,
  BOUNDS,
  extractRawPublicKey,
} = require('../../nodejs/src/crypto/classicProtocol');

const X25519_SPKI_PREFIX = Buffer.from('302a300506032b656e032100', 'hex');
const X25519_ZERO_SECRET = Buffer.alloc(32, 0);

const HKDF_LABELS = Object.freeze({
  KEY_I2R: 'kairos/v1/key/i2r',
  KEY_R2I: 'kairos/v1/key/r2i',
  IV_I2R: 'kairos/v1/iv/i2r',
  IV_R2I: 'kairos/v1/iv/r2i',
  CONFIRM_I2R: 'kairos/v1/confirm/i2r',
  CONFIRM_R2I: 'kairos/v1/confirm/r2i',
  FINGERPRINT: 'kairos/v1/fingerprint',
});

// Conservative KAIROS V1 engineering policy limits (informed by NIST SP 800-38D & RFC 8446;
// NOT literal NIST-mandated thresholds).
const USAGE_POLICY = Object.freeze({
  TAG_LENGTH_BYTES: 16,               // Full 128-bit GCM auth tag
  NONCE_LENGTH_BYTES: 12,             // 96-bit GCM nonce
  MAX_PLAINTEXT_BYTES: BOUNDS.MAX_PLAINTEXT_BYTES, // 65,536 B (64 KiB)
  MAX_AAD_BYTES: BOUNDS.MAX_AAD_BYTES,             // 512 B
  SOFT_MAX_MESSAGES: 2n ** 20n,       // 1,048,576 msgs
  SOFT_MAX_BLOCKS: 2n ** 32n,         // ~64.0 GiB PT relevant blocks
  HARD_MAX_MESSAGES: 2n ** 22n,       // 4,194,304 msgs
  HARD_MAX_BLOCKS: 2n ** 34n,         // ~256.0 GiB PT relevant blocks
});

function zeroize(buf) {
  if (Buffer.isBuffer(buf)) {
    buf.fill(0);
  }
}

function generateEphemeralX25519() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('x25519');
  const rawPublicKey = extractRawPublicKey(
    publicKey.export({ type: 'spki', format: 'der' }),
    'x25519'
  );
  return { rawPublicKey, publicKey, privateKey };
}

/**
 * Compute X25519 shared secret with mandatory RFC 7748 §6.1 constant-time
 * all-zero shared-secret rejection.
 */
function computeX25519SharedSecret(localPrivateKey, peerPublicKeyInput) {
  const rawPeer = extractRawPublicKey(peerPublicKeyInput, 'x25519');
  const peerDer = Buffer.concat([X25519_SPKI_PREFIX, rawPeer]);
  const peerKeyObj = crypto.createPublicKey({ key: peerDer, format: 'der', type: 'spki' });

  const ss = crypto.diffieHellman({
    privateKey: localPrivateKey,
    publicKey: peerKeyObj,
  });

  if (ss.length !== 32 || crypto.timingSafeEqual(ss, X25519_ZERO_SECRET)) {
    zeroize(ss);
    throw new Error('X25519_ZERO_SHARED_SECRET: rejected per RFC 7748 §6.1');
  }
  return ss;
}

// RFC 5869 §2.2
function hkdfExtract(salt, ikm) {
  const s = Buffer.isBuffer(salt) && salt.length > 0 ? salt : Buffer.alloc(32, 0);
  return crypto.createHmac('sha256', s).update(ikm).digest();
}

// RFC 5869 §2.3
function hkdfExpand(prk, info, length) {
  if (!Buffer.isBuffer(prk) || prk.length !== 32) {
    throw new Error('PRK must be a 32-byte Buffer');
  }
  if (!Number.isInteger(length) || length < 1 || length > 255 * 32) {
    throw new Error(`Invalid HKDF-Expand output length: ${length}`);
  }
  const okm = [];
  let prev = Buffer.alloc(0);
  let total = 0;
  let counter = 1;
  while (total < length) {
    prev = crypto
      .createHmac('sha256', prk)
      .update(prev)
      .update(info)
      .update(Buffer.from([counter]))
      .digest();
    okm.push(prev);
    total += prev.length;
    counter += 1;
  }
  return Buffer.concat(okm).subarray(0, length);
}

function deriveSaltFromNonces(nonceI, nonceR) {
  if (!Buffer.isBuffer(nonceI) || nonceI.length !== 32 || !Buffer.isBuffer(nonceR) || nonceR.length !== 32) {
    throw new Error('nonceI and nonceR must each be 32-byte Buffers');
  }
  return crypto.createHash('sha256').update(nonceI).update(nonceR).digest();
}

function deriveEpochSecrets({ sharedSecret, nonceI, nonceR, transcriptHash }) {
  if (!Buffer.isBuffer(sharedSecret) || sharedSecret.length !== 32) {
    throw new Error('sharedSecret must be a 32-byte Buffer');
  }
  if (crypto.timingSafeEqual(sharedSecret, X25519_ZERO_SECRET)) {
    throw new Error('X25519_ZERO_SHARED_SECRET: rejected per RFC 7748 §6.1');
  }
  if (!Buffer.isBuffer(transcriptHash) || transcriptHash.length !== 32) {
    throw new Error('transcriptHash must be a 32-byte Buffer');
  }

  const salt = deriveSaltFromNonces(nonceI, nonceR);
  const prk = hkdfExtract(salt, sharedSecret);

  const expandLabel = (label, len) => hkdfExpand(prk, Buffer.concat([lp(label), transcriptHash]), len);
  const kI2R = expandLabel(HKDF_LABELS.KEY_I2R, 32);
  const kR2I = expandLabel(HKDF_LABELS.KEY_R2I, 32);
  const ivI2R = expandLabel(HKDF_LABELS.IV_I2R, 12);
  const ivR2I = expandLabel(HKDF_LABELS.IV_R2I, 12);
  const kcI2R = expandLabel(HKDF_LABELS.CONFIRM_I2R, 32);
  const kcR2I = expandLabel(HKDF_LABELS.CONFIRM_R2I, 32);
  const keyFpBuf = expandLabel(HKDF_LABELS.FINGERPRINT, 8);

  zeroize(prk);

  return {
    kI2R,
    kR2I,
    ivI2R,
    ivR2I,
    kcI2R,
    kcR2I,
    keyFp: keyFpBuf.toString('hex'),
  };
}

function computeConfirmTag(confirmKey, direction, transcriptHash) {
  const domain = direction === 'i2r' ? CONFIRM_DOMAIN_I2R : CONFIRM_DOMAIN_R2I;
  return crypto
    .createHmac('sha256', confirmKey)
    .update(lp(domain))
    .update(transcriptHash)
    .digest();
}

function verifyConfirmTag(confirmKey, direction, transcriptHash, receivedTag) {
  if (!Buffer.isBuffer(receivedTag) || receivedTag.length !== 32) {
    return false;
  }
  const expected = computeConfirmTag(confirmKey, direction, transcriptHash);
  return crypto.timingSafeEqual(expected, receivedTag);
}

/**
 * RFC 8446 §5.3 per-record deterministic 96-bit nonce construction:
 *   nonce = iv_base_dir XOR (0x00000000 || uint64be(seq))
 */
function computeNonce(ivBase12, seq) {
  if (!Buffer.isBuffer(ivBase12) || ivBase12.length !== USAGE_POLICY.NONCE_LENGTH_BYTES) {
    throw new Error('ivBase12 must be a 12-byte Buffer');
  }
  const seqBig = typeof seq === 'bigint' ? seq : BigInt(seq);
  if (seqBig < 0n || seqBig > 0xffffffffffffffffn) {
    throw new Error(`seq out of uint64 range: ${seqBig}`);
  }
  const seqBuf = Buffer.alloc(12, 0);
  seqBuf.writeBigUInt64BE(seqBig, 4);
  const nonce = Buffer.allocUnsafe(12);
  for (let i = 0; i < 12; i += 1) {
    nonce[i] = ivBase12[i] ^ seqBuf[i];
  }
  return nonce;
}

/**
 * Exact per-message AES-256-GCM block accounting:
 * - AES-CTR invocations = ceil(len(PT) / 16) + 1 (J0 tag mask)
 * - GHASH blocks        = ceil(len(AAD) / 16) + ceil(len(CT) / 16) + 1 (length block)
 */
function computeGcmBlockUsage(plaintextLen, aadLen) {
  const ptBlocks = BigInt(Math.ceil(plaintextLen / 16));
  const aadBlocks = BigInt(Math.ceil(aadLen / 16));
  return {
    ctrInvocations: ptBlocks + 1n,
    ghashBlocks: aadBlocks + ptBlocks + 1n,
  };
}

function aes256GcmEncrypt({ key, ivBase, seq, plaintext, aad }) {
  if (!Buffer.isBuffer(key) || key.length !== 32) {
    throw new Error('key must be a 32-byte Buffer');
  }
  const ptBuf = Buffer.isBuffer(plaintext) ? plaintext : Buffer.from(plaintext);
  if (ptBuf.length > USAGE_POLICY.MAX_PLAINTEXT_BYTES) {
    throw new Error(`PLAINTEXT_TOO_LARGE: ${ptBuf.length} > ${USAGE_POLICY.MAX_PLAINTEXT_BYTES}`);
  }
  if (!Buffer.isBuffer(aad) || aad.length > USAGE_POLICY.MAX_AAD_BYTES) {
    throw new Error(`INVALID_AAD: must be Buffer <= ${USAGE_POLICY.MAX_AAD_BYTES} bytes`);
  }

  const nonce = computeNonce(ivBase, seq);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, nonce, {
    authTagLength: USAGE_POLICY.TAG_LENGTH_BYTES,
  });
  cipher.setAAD(aad);
  const ciphertext = Buffer.concat([cipher.update(ptBuf), cipher.final()]);
  const tag = cipher.getAuthTag();
  return { nonce, ciphertext, tag, usage: computeGcmBlockUsage(ptBuf.length, aad.length) };
}

function aes256GcmDecrypt({ key, ivBase, seq, ciphertext, tag, aad }) {
  if (!Buffer.isBuffer(key) || key.length !== 32) {
    throw new Error('key must be a 32-byte Buffer');
  }
  if (!Buffer.isBuffer(tag) || tag.length !== USAGE_POLICY.TAG_LENGTH_BYTES) {
    throw new Error('AUTH_TAG_INVALID_LENGTH: expected 16 bytes (128 bits)');
  }
  if (!Buffer.isBuffer(ciphertext) || ciphertext.length > USAGE_POLICY.MAX_PLAINTEXT_BYTES) {
    throw new Error(`CIPHERTEXT_TOO_LARGE: exceeds ${USAGE_POLICY.MAX_PLAINTEXT_BYTES}`);
  }
  if (!Buffer.isBuffer(aad) || aad.length > USAGE_POLICY.MAX_AAD_BYTES) {
    throw new Error(`INVALID_AAD: must be Buffer <= ${USAGE_POLICY.MAX_AAD_BYTES} bytes`);
  }

  const nonce = computeNonce(ivBase, seq);
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, nonce, {
    authTagLength: USAGE_POLICY.TAG_LENGTH_BYTES,
  });
  decipher.setAAD(aad);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
}

class DirectionalSenderState {
  constructor({ key, ivBase, limits = USAGE_POLICY }) {
    this.key = key;
    this.ivBase = ivBase;
    this.limits = limits;
    this.nextSeq = 0n;
    this.messagesSent = 0n;
    this.ctrBlocks = 0n;
    this.ghashBlocks = 0n;
    this.zeroized = false;
  }

  encrypt(plaintext, aad) {
    if (this.zeroized) {
      throw new Error('KEY_ZEROIZED: directional sender key is no longer usable');
    }
    const ptBuf = Buffer.isBuffer(plaintext) ? plaintext : Buffer.from(plaintext);
    const est = computeGcmBlockUsage(ptBuf.length, aad.length);
    const nextMsgs = this.messagesSent + 1n;
    const nextCtr = this.ctrBlocks + est.ctrInvocations;
    const nextGhash = this.ghashBlocks + est.ghashBlocks;

    if (
      nextMsgs > this.limits.HARD_MAX_MESSAGES ||
      nextCtr > this.limits.HARD_MAX_BLOCKS ||
      nextGhash > this.limits.HARD_MAX_BLOCKS ||
      this.nextSeq > 0xffffffffffffffffn
    ) {
      throw new Error('USAGE_LIMIT_EXCEEDED: hard stop reached; D10 key rotation required');
    }

    const seq = this.nextSeq;
    const result = aes256GcmEncrypt({ key: this.key, ivBase: this.ivBase, seq, plaintext: ptBuf, aad });

    this.nextSeq += 1n;
    this.messagesSent = nextMsgs;
    this.ctrBlocks = nextCtr;
    this.ghashBlocks = nextGhash;

    const rotationRecommended =
      this.messagesSent >= this.limits.SOFT_MAX_MESSAGES ||
      this.ctrBlocks >= this.limits.SOFT_MAX_BLOCKS ||
      this.ghashBlocks >= this.limits.SOFT_MAX_BLOCKS;

    return { seq, ciphertext: result.ciphertext, tag: result.tag, nonce: result.nonce, rotationRecommended };
  }

  destroy() {
    zeroize(this.key);
    zeroize(this.ivBase);
    this.zeroized = true;
  }
}

module.exports = {
  HKDF_LABELS,
  USAGE_POLICY,
  zeroize,
  generateEphemeralX25519,
  computeX25519SharedSecret,
  hkdfExtract,
  hkdfExpand,
  deriveSaltFromNonces,
  deriveEpochSecrets,
  computeConfirmTag,
  verifyConfirmTag,
  computeNonce,
  computeGcmBlockUsage,
  aes256GcmEncrypt,
  aes256GcmDecrypt,
  DirectionalSenderState,
};
