'use strict';

/**
 * KAIROS-CLASSIC-01 — Gateway-safe canonical protocol utilities (B-1.1).
 *
 * PERMITTED HERE:
 * - Canonical binary length-prefixed encoding & validation
 * - Sorted, deduplicated binary suite-list encoding (no CSV)
 * - ASCII device ID validation (no case-folding)
 * - Raw 32-byte Ed25519 / X25519 key extraction & length validation
 * - Transcript construction, SHA-256 hashing & Ed25519 signature inputs
 * - Ed25519 signature verification against registered public keys
 * - Canonical AAD byte serialization (metadata only)
 *
 * PROHIBITED HERE (belongs strictly in endpoint-only modules):
 * - X25519 key agreement or shared-secret derivation
 * - HKDF traffic-key derivation
 * - AES-256-GCM encryption/decryption of application payloads
 * - Endpoint nonce generation or replay-window mutation
 */

const crypto = require('crypto');

const SUITE_CLASSIC_01 = 'KAIROS-CLASSIC-01';
const TRANSCRIPT_DOMAIN = 'KAIROS-CLASSIC-01-TRANSCRIPT-V1';
const SIG_DOMAIN_INIT = 'KAIROS-HS-INIT-V1';
const SIG_DOMAIN_RESP = 'KAIROS-HS-RESP-V1';
const CONFIRM_DOMAIN_I2R = 'KAIROS-KC-I2R-V1';
const CONFIRM_DOMAIN_R2I = 'KAIROS-KC-R2I-V1';
const MSG_AAD_DOMAIN = 'KAIROS-MSG-V1';

const DEVICE_ID_RE = /^[A-Za-z0-9._:-]+$/;
const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex'); // RFC 8410 DER header (12 B)
const X25519_SPKI_PREFIX = Buffer.from('302a300506032b656e032100', 'hex');  // RFC 8410 DER header (12 B)

const BOUNDS = Object.freeze({
  DOMAIN_MIN: 1,
  DOMAIN_MAX: 64,
  SUITE_MIN: 1,
  SUITE_MAX: 32,
  SUITES_COUNT_MIN: 1,
  SUITES_COUNT_MAX: 8,
  ID_MIN: 1,
  ID_MAX: 64,
  RAW_KEY_LEN: 32,
  NONCE_LEN: 32,
  ED25519_SIG_LEN: 64,
  MAX_PLAINTEXT_BYTES: 65536, // 64 KiB
  MAX_AAD_BYTES: 512,
});

function toAsciiBuffer(value, fieldName, minLen, maxLen) {
  if (typeof value !== 'string') {
    throw new Error(`${fieldName} must be a string`);
  }
  const buf = Buffer.from(value, 'utf8');
  // Ensure strict printable ASCII (0x21..0x7E for identifiers/domains)
  for (let i = 0; i < buf.length; i += 1) {
    if (buf[i] < 0x20 || buf[i] > 0x7e) {
      throw new Error(`${fieldName} must contain only printable ASCII characters`);
    }
  }
  if (buf.length < minLen || buf.length > maxLen) {
    throw new Error(`${fieldName} length ${buf.length} outside bounds [${minLen}, ${maxLen}]`);
  }
  return buf;
}

function validateDeviceId(deviceId, fieldName = 'device_id') {
  if (typeof deviceId !== 'string') {
    throw new Error(`${fieldName} must be a string`);
  }
  if (deviceId.length < BOUNDS.ID_MIN || deviceId.length > BOUNDS.ID_MAX) {
    throw new Error(`${fieldName} length ${deviceId.length} outside bounds [${BOUNDS.ID_MIN}, ${BOUNDS.ID_MAX}]`);
  }
  if (!DEVICE_ID_RE.test(deviceId)) {
    throw new Error(`${fieldName} contains disallowed characters (allowed: [A-Za-z0-9._:-])`);
  }
  return Buffer.from(deviceId, 'ascii');
}

function lp(input) {
  const buf = Buffer.isBuffer(input) ? input : Buffer.from(String(input), 'utf8');
  if (buf.length > 0xffff) {
    throw new Error(`Length-prefixed field exceeds uint16 max (${buf.length})`);
  }
  const header = Buffer.allocUnsafe(2);
  header.writeUInt16BE(buf.length, 0);
  return Buffer.concat([header, buf]);
}

function uint64be(value, fieldName = 'uint64') {
  const big = typeof value === 'bigint' ? value : BigInt(value);
  if (big < 0n || big > 0xffffffffffffffffn) {
    throw new Error(`${fieldName} out of uint64 range: ${big}`);
  }
  const buf = Buffer.allocUnsafe(8);
  buf.writeBigUInt64BE(big, 0);
  return buf;
}

function encodeSuites(suites) {
  if (!Array.isArray(suites)) {
    throw new Error('offered_suites must be an array');
  }
  if (suites.length < BOUNDS.SUITES_COUNT_MIN || suites.length > BOUNDS.SUITES_COUNT_MAX) {
    throw new Error(`offered_suites count ${suites.length} outside bounds [${BOUNDS.SUITES_COUNT_MIN}, ${BOUNDS.SUITES_COUNT_MAX}]`);
  }
  const bufs = suites.map((s) => toAsciiBuffer(s, 'offered_suites[]', BOUNDS.SUITE_MIN, BOUNDS.SUITE_MAX));
  for (let i = 1; i < bufs.length; i += 1) {
    const cmp = Buffer.compare(bufs[i - 1], bufs[i]);
    if (cmp === 0) {
      throw new Error(`offered_suites contains duplicate entry: ${suites[i]}`);
    }
    if (cmp > 0) {
      throw new Error('offered_suites must be sorted in strict lexicographic ASCII byte order');
    }
  }
  const countBuf = Buffer.allocUnsafe(2);
  countBuf.writeUInt16BE(bufs.length, 0);
  return Buffer.concat([countBuf, ...bufs.map(lp)]);
}

function assertExactBytes(buf, expectedLen, fieldName) {
  if (!Buffer.isBuffer(buf) || buf.length !== expectedLen) {
    const actual = Buffer.isBuffer(buf) ? buf.length : typeof buf;
    throw new Error(`${fieldName} must be a ${expectedLen}-byte Buffer (got ${actual})`);
  }
  return buf;
}

/**
 * Extract canonical raw 32-byte public key from a raw Buffer, base64 string,
 * or SPKI PEM (RFC 8410). Never returns PEM text.
 */
function extractRawPublicKey(keyInput, kind = 'ed25519') {
  const prefix = kind === 'x25519' ? X25519_SPKI_PREFIX : ED25519_SPKI_PREFIX;
  if (Buffer.isBuffer(keyInput)) {
    if (keyInput.length === BOUNDS.RAW_KEY_LEN) {
      return Buffer.from(keyInput);
    }
    if (keyInput.length === prefix.length + BOUNDS.RAW_KEY_LEN && keyInput.subarray(0, prefix.length).equals(prefix)) {
      return Buffer.from(keyInput.subarray(prefix.length));
    }
    throw new Error(`Invalid raw ${kind} public key Buffer length: ${keyInput.length}`);
  }
  if (typeof keyInput === 'string' && keyInput.includes('BEGIN PUBLIC KEY')) {
    const keyObj = crypto.createPublicKey(keyInput);
    if (keyObj.asymmetricKeyType !== kind) {
      throw new Error(`Expected ${kind} public key, got ${keyObj.asymmetricKeyType}`);
    }
    const der = keyObj.export({ type: 'spki', format: 'der' });
    if (der.length !== prefix.length + BOUNDS.RAW_KEY_LEN || !der.subarray(0, prefix.length).equals(prefix)) {
      throw new Error(`Unexpected DER encoding for ${kind} public key`);
    }
    return Buffer.from(der.subarray(prefix.length));
  }
  throw new Error(`Unsupported ${kind} public key representation`);
}

function rawEd25519ToKeyObject(rawPub32) {
  assertExactBytes(rawPub32, BOUNDS.RAW_KEY_LEN, 'ed25519_public_key');
  const der = Buffer.concat([ED25519_SPKI_PREFIX, rawPub32]);
  return crypto.createPublicKey({ key: der, format: 'der', type: 'spki' });
}

function buildCanonicalTranscript({
  suite,
  offeredSuites,
  sessionId,
  epoch,
  initiatorId,
  responderId,
  pkEdI,
  pkEdR,
  ephPkI,
  ephPkR,
  nonceI,
  nonceR,
  rotationId = null,
}) {
  const epochBig = BigInt(epoch);
  if (epochBig < 1n) {
    throw new Error('epoch must be >= 1');
  }
  const parts = [
    lp(toAsciiBuffer(TRANSCRIPT_DOMAIN, 'domain', BOUNDS.DOMAIN_MIN, BOUNDS.DOMAIN_MAX)),
    lp(toAsciiBuffer(suite, 'suite', BOUNDS.SUITE_MIN, BOUNDS.SUITE_MAX)),
    encodeSuites(offeredSuites),
    lp(toAsciiBuffer(sessionId, 'session_id', BOUNDS.ID_MIN, BOUNDS.ID_MAX)),
    uint64be(epochBig, 'epoch'),
    lp(validateDeviceId(initiatorId, 'initiator_id')),
    lp(validateDeviceId(responderId, 'responder_id')),
    lp(extractRawPublicKey(pkEdI, 'ed25519')),
    lp(extractRawPublicKey(pkEdR, 'ed25519')),
    lp(extractRawPublicKey(ephPkI, 'x25519')),
    lp(extractRawPublicKey(ephPkR, 'x25519')),
    lp(assertExactBytes(nonceI, BOUNDS.NONCE_LEN, 'nonce_i')),
    lp(assertExactBytes(nonceR, BOUNDS.NONCE_LEN, 'nonce_r')),
  ];

  if (epochBig >= 2n) {
    if (!rotationId) {
      throw new Error('rotation_id is required in transcript for epoch >= 2');
    }
    parts.push(lp(toAsciiBuffer(rotationId, 'rotation_id', BOUNDS.ID_MIN, BOUNDS.ID_MAX)));
  } else if (rotationId !== null && rotationId !== undefined) {
    throw new Error('rotation_id must not be present in transcript for epoch 1');
  }

  return Buffer.concat(parts);
}

function computeTranscriptHash(transcriptBytes) {
  if (!Buffer.isBuffer(transcriptBytes)) {
    throw new Error('transcriptBytes must be a Buffer');
  }
  return crypto.createHash('sha256').update(transcriptBytes).digest();
}

function buildSigInputInit({
  suite,
  offeredSuites,
  sessionId,
  epoch,
  initiatorId,
  responderId,
  pkEdI,
  ephPkI,
  nonceI,
  rotationId = null,
}) {
  const epochBig = BigInt(epoch);
  if (epochBig < 1n) {
    throw new Error('epoch must be >= 1');
  }
  const parts = [
    lp(toAsciiBuffer(SIG_DOMAIN_INIT, 'domain', BOUNDS.DOMAIN_MIN, BOUNDS.DOMAIN_MAX)),
    lp(toAsciiBuffer(suite, 'suite', BOUNDS.SUITE_MIN, BOUNDS.SUITE_MAX)),
    encodeSuites(offeredSuites),
    lp(toAsciiBuffer(sessionId, 'session_id', BOUNDS.ID_MIN, BOUNDS.ID_MAX)),
    uint64be(epochBig, 'epoch'),
    lp(validateDeviceId(initiatorId, 'initiator_id')),
    lp(validateDeviceId(responderId, 'responder_id')),
    lp(extractRawPublicKey(pkEdI, 'ed25519')),
    lp(extractRawPublicKey(ephPkI, 'x25519')),
    lp(assertExactBytes(nonceI, BOUNDS.NONCE_LEN, 'nonce_i')),
  ];
  if (epochBig >= 2n) {
    if (!rotationId) {
      throw new Error('rotation_id is required in sig_input_init for epoch >= 2');
    }
    parts.push(lp(toAsciiBuffer(rotationId, 'rotation_id', BOUNDS.ID_MIN, BOUNDS.ID_MAX)));
  }
  return Buffer.concat(parts);
}

function buildSigInputResp(transcriptHash) {
  assertExactBytes(transcriptHash, 32, 'transcript_hash');
  return Buffer.concat([
    lp(toAsciiBuffer(SIG_DOMAIN_RESP, 'domain', BOUNDS.DOMAIN_MIN, BOUNDS.DOMAIN_MAX)),
    transcriptHash,
  ]);
}

function verifyEd25519Signature(publicKeyInput, messageBuf, sigBuf) {
  if (!Buffer.isBuffer(messageBuf) || !Buffer.isBuffer(sigBuf)) {
    return false;
  }
  if (sigBuf.length !== BOUNDS.ED25519_SIG_LEN) {
    return false;
  }
  try {
    const raw = extractRawPublicKey(publicKeyInput, 'ed25519');
    const keyObj = rawEd25519ToKeyObject(raw);
    return crypto.verify(null, messageBuf, keyObj, sigBuf);
  } catch (_err) {
    return false;
  }
}

function buildCanonicalAad({
  suite = SUITE_CLASSIC_01,
  sessionId,
  epoch,
  direction,
  senderId,
  recipientId,
  seq,
}) {
  if (direction !== 0 && direction !== 1) {
    throw new Error('direction must be 0 (i2r) or 1 (r2i)');
  }
  const aad = Buffer.concat([
    lp(toAsciiBuffer(MSG_AAD_DOMAIN, 'domain', BOUNDS.DOMAIN_MIN, BOUNDS.DOMAIN_MAX)),
    lp(toAsciiBuffer(suite, 'suite', BOUNDS.SUITE_MIN, BOUNDS.SUITE_MAX)),
    lp(toAsciiBuffer(sessionId, 'session_id', BOUNDS.ID_MIN, BOUNDS.ID_MAX)),
    uint64be(epoch, 'epoch'),
    Buffer.from([direction]),
    lp(validateDeviceId(senderId, 'sender_id')),
    lp(validateDeviceId(recipientId, 'recipient_id')),
    uint64be(seq, 'seq'),
  ]);
  if (aad.length > BOUNDS.MAX_AAD_BYTES) {
    throw new Error(`AAD length ${aad.length} exceeds MAX_AAD_BYTES (${BOUNDS.MAX_AAD_BYTES})`);
  }
  return aad;
}

function makePairKey(deviceA, deviceB) {
  const a = validateDeviceId(deviceA, 'device_a').toString('ascii');
  const b = validateDeviceId(deviceB, 'device_b').toString('ascii');
  if (a === b) {
    throw new Error('device_a and device_b must be distinct');
  }
  return a < b ? `${a}\0${b}` : `${b}\0${a}`;
}

module.exports = {
  SUITE_CLASSIC_01,
  TRANSCRIPT_DOMAIN,
  SIG_DOMAIN_INIT,
  SIG_DOMAIN_RESP,
  CONFIRM_DOMAIN_I2R,
  CONFIRM_DOMAIN_R2I,
  MSG_AAD_DOMAIN,
  BOUNDS,
  lp,
  uint64be,
  validateDeviceId,
  encodeSuites,
  extractRawPublicKey,
  buildCanonicalTranscript,
  computeTranscriptHash,
  buildSigInputInit,
  buildSigInputResp,
  verifyEd25519Signature,
  buildCanonicalAad,
  makePairKey,
};
