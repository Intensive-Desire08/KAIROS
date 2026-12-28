'use strict';

/**
 * KAIROS-CLASSIC-01 — Endpoint-ONLY session, handshake & epoch state manager.
 *
 * Uses ONLY:
 * - scripts/lib/endpointCrypto.js (X25519, HKDF-SHA-256, AES-256-GCM, zeroize)
 * - scripts/lib/replayWindow.js   (W=64 3-phase concurrency-safe replay window)
 * - nodejs/src/crypto/classicProtocol.js (Gateway-safe canonical encoders)
 *
 * The Gateway MUST NEVER import or execute this module.
 */

const crypto = require('crypto');
const {
  SUITE_CLASSIC_01,
  extractRawPublicKey,
  buildCanonicalTranscript,
  computeTranscriptHash,
  buildSigInputInit,
  buildSigInputResp,
  verifyEd25519Signature,
  buildCanonicalAad,
} = require('../../nodejs/src/crypto/classicProtocol');
const {
  zeroize,
  generateEphemeralX25519,
  computeX25519SharedSecret,
  deriveEpochSecrets,
  computeConfirmTag,
  verifyConfirmTag,
  aes256GcmDecrypt,
  DirectionalSenderState,
} = require('./endpointCrypto');
const { ReplayWindow } = require('./replayWindow');

class EndpointSession {
  constructor({ sessionId, deviceId, peerId, ed25519PrivateKey, ed25519PublicKey, peerEd25519PublicKey = null }) {
    this.sessionId = sessionId;
    this.deviceId = deviceId;
    this.peerId = peerId;
    this.ed25519PrivateKey = ed25519PrivateKey;
    this.ed25519PublicKey = ed25519PublicKey;
    this.peerEd25519PublicKey = peerEd25519PublicKey;

    this.suite = SUITE_CLASSIC_01;
    this.role = null; // 'initiator' | 'responder'
    this.state = 'IDLE'; // IDLE | INIT_SENT | RESPONSE_SENT | CONFIRM_SENT | ACTIVE | TERMINATED
    this.activeEpoch = 0;
    this.activeKeyFp = null;
    this.sender = null; // DirectionalSenderState
    this.receiver = null; // ReplayWindow
    this.recvKey = null;
    this.recvIvBase = null;

    this.pendingHandshake = null; // active initial handshake or staged D10 rotation
    this.lastCommittedRotationId = null;
    this.lastAbortedRotationId = null;
  }

  _zeroizePending(pending = this.pendingHandshake) {
    if (!pending) return;
    if (pending.ephPriv) pending.ephPriv = null;
    if (pending.secrets) {
      zeroize(pending.secrets.kI2R);
      zeroize(pending.secrets.kR2I);
      zeroize(pending.secrets.ivI2R);
      zeroize(pending.secrets.ivR2I);
      zeroize(pending.secrets.kcI2R);
      zeroize(pending.secrets.kcR2I);
    }
    if (pending.stagedSender) {
      pending.stagedSender.destroy();
    }
    if (pending.stagedRecvKey) zeroize(pending.stagedRecvKey);
    if (pending.stagedRecvIvBase) zeroize(pending.stagedRecvIvBase);
  }

  _zeroizeActive() {
    if (this.sender) {
      this.sender.destroy();
      this.sender = null;
    }
    if (this.recvKey) {
      zeroize(this.recvKey);
      this.recvKey = null;
    }
    if (this.recvIvBase) {
      zeroize(this.recvIvBase);
      this.recvIvBase = null;
    }
    this.receiver = null;
  }

  zeroizeAll() {
    this._zeroizePending();
    this.pendingHandshake = null;
    this._zeroizeActive();
    this.state = 'TERMINATED';
  }

  _stageEpoch(pending) {
    const isInit = pending.role === 'initiator';
    const sendKey = isInit ? pending.secrets.kI2R : pending.secrets.kR2I;
    const sendIv = isInit ? pending.secrets.ivI2R : pending.secrets.ivR2I;
    const recvKey = isInit ? pending.secrets.kR2I : pending.secrets.kI2R;
    const recvIv = isInit ? pending.secrets.ivR2I : pending.secrets.ivI2R;

    // Copy into staged directional slots and wipe confirmation keys & unused refs
    pending.stagedSender = new DirectionalSenderState({
      key: Buffer.from(sendKey),
      ivBase: Buffer.from(sendIv),
    });
    pending.stagedRecvKey = Buffer.from(recvKey);
    pending.stagedRecvIvBase = Buffer.from(recvIv);
    pending.keyFp = pending.secrets.keyFp;

    // Zeroize raw shared/derived buffers immediately
    zeroize(pending.secrets.kI2R);
    zeroize(pending.secrets.kR2I);
    zeroize(pending.secrets.ivI2R);
    zeroize(pending.secrets.ivR2I);
    // Keep confirmation keys until confirm check completes
  }

  _activatePending(pending) {
    const oldSender = this.sender;
    const oldRecvKey = this.recvKey;
    const oldRecvIv = this.recvIvBase;

    this.role = pending.role;
    this.activeEpoch = pending.epoch;
    this.activeKeyFp = pending.keyFp;
    this.sender = pending.stagedSender;
    this.recvKey = pending.stagedRecvKey;
    this.recvIvBase = pending.stagedRecvIvBase;
    this.receiver = new ReplayWindow({ epoch: pending.epoch });
    this.state = 'ACTIVE';

    // Immediately wipe confirmation keys & ephemeral ref
    if (pending.secrets) {
      zeroize(pending.secrets.kcI2R);
      zeroize(pending.secrets.kcR2I);
    }
    pending.ephPriv = null;
    pending.stagedSender = null;
    pending.stagedRecvKey = null;
    pending.stagedRecvIvBase = null;
    if (pending.rotationId) {
      this.lastCommittedRotationId = pending.rotationId;
    }
    this.pendingHandshake = null;

    // Zeroize old epoch keys immediately after activation
    if (oldSender) oldSender.destroy();
    if (oldRecvKey) zeroize(oldRecvKey);
    if (oldRecvIv) zeroize(oldRecvIv);
  }

  startHandshake({ epoch = 1, rotationId = null, offeredSuites = [SUITE_CLASSIC_01] } = {}) {
    if (this.state === 'TERMINATED') {
      throw new Error('SESSION_TERMINATED');
    }
    const eph = generateEphemeralX25519();
    const nonceI = crypto.randomBytes(32);
    const sigInput = buildSigInputInit({
      suite: SUITE_CLASSIC_01,
      offeredSuites,
      sessionId: this.sessionId,
      epoch,
      initiatorId: this.deviceId,
      responderId: this.peerId,
      pkEdI: this.ed25519PublicKey,
      ephPkI: eph.rawPublicKey,
      nonceI,
      rotationId,
    });
    const privObj = typeof this.ed25519PrivateKey === 'string'
      ? crypto.createPrivateKey(this.ed25519PrivateKey)
      : this.ed25519PrivateKey;
    const sigI = crypto.sign(null, sigInput, privObj);

    this.pendingHandshake = {
      role: 'initiator',
      epoch,
      rotationId,
      offeredSuites: [...offeredSuites],
      initiatorId: this.deviceId,
      responderId: this.peerId,
      ephPriv: eph.privateKey,
      ephPkI: eph.rawPublicKey,
      nonceI,
      isRotation: epoch >= 2,
      staged: false,
    };
    if (epoch === 1) this.state = 'INIT_SENT';

    const msg = {
      type: 'handshake_init',
      session_id: this.sessionId,
      epoch,
      suite: SUITE_CLASSIC_01,
      offered_suites: [...offeredSuites],
      initiator_id: this.deviceId,
      responder_id: this.peerId,
      eph_pk_i: eph.rawPublicKey.toString('base64'),
      nonce_i: nonceI.toString('base64'),
      sig_i: sigI.toString('base64'),
    };
    if (rotationId) msg.rotation_id = rotationId;
    return msg;
  }

  handleHandshakeInit(msg, peerEd25519Pub = this.peerEd25519PublicKey) {
    if (this.state === 'TERMINATED') throw new Error('SESSION_TERMINATED');
    if (!msg || typeof msg !== 'object') throw new Error('invalid_handshake_init');
    const epoch = Number(msg.epoch);
    const rotationId = msg.rotation_id || null;

    // C3-01: Enforce legal initial (IDLE, epoch=1) vs rotation (ACTIVE, epoch > activeEpoch, rotation_id) states
    if (epoch === 1) {
      if (this.state !== 'IDLE') {
        throw new Error(`unexpected_handshake_init_state: ${this.state}`);
      }
      if (rotationId !== null) {
        throw new Error('unexpected_rotation_id');
      }
    } else if (Number.isInteger(epoch) && epoch >= 2) {
      if (this.state !== 'ACTIVE') {
        throw new Error(`unexpected_rotation_init_state: ${this.state}`);
      }
      if (this.pendingHandshake) {
        throw new Error('pending_handshake_exists');
      }
      if (epoch <= this.activeEpoch) {
        throw new Error('stale_epoch');
      }
      if (typeof rotationId !== 'string' || rotationId.length === 0) {
        throw new Error('missing_rotation_id');
      }
      // C3-B-01: Reject reuse of last aborted or last committed rotation ID before any mutation
      if (rotationId === this.lastAbortedRotationId || rotationId === this.lastCommittedRotationId) {
        throw new Error('rotation_id_reused');
      }
    } else {
      throw new Error('invalid_epoch');
    }

    // C3-01 / C3-A-R: Require explicit valid session_id, suite, and participant bindings
    if (typeof msg.session_id !== 'string' || msg.session_id.length === 0 || msg.session_id !== this.sessionId) {
      throw new Error('session_id_mismatch');
    }
    if (msg.suite !== this.suite) {
      throw new Error('suite_mismatch');
    }
    if (msg.initiator_id !== this.peerId || msg.responder_id !== this.deviceId) {
      throw new Error('participant_mismatch');
    }

    const pkEdI = peerEd25519Pub || msg.pk_ed_i;
    if (!pkEdI) throw new Error('missing_peer_ed25519_key');
    const ephPkI = Buffer.from(msg.eph_pk_i, 'base64');
    const nonceI = Buffer.from(msg.nonce_i, 'base64');
    const sigI = Buffer.from(msg.sig_i, 'base64');

    const sigInput = buildSigInputInit({
      suite: msg.suite,
      offeredSuites: msg.offered_suites,
      sessionId: this.sessionId,
      epoch,
      initiatorId: msg.initiator_id,
      responderId: msg.responder_id,
      pkEdI,
      ephPkI,
      nonceI,
      rotationId,
    });
    if (!verifyEd25519Signature(pkEdI, sigInput, sigI)) {
      throw new Error('invalid_initiator_signature');
    }

    const ephR = generateEphemeralX25519();
    const nonceR = crypto.randomBytes(32);
    const transcript = buildCanonicalTranscript({
      suite: msg.suite,
      offeredSuites: msg.offered_suites,
      sessionId: this.sessionId,
      epoch,
      initiatorId: msg.initiator_id,
      responderId: msg.responder_id,
      pkEdI,
      pkEdR: this.ed25519PublicKey,
      ephPkI,
      ephPkR: ephR.rawPublicKey,
      nonceI,
      nonceR,
      rotationId,
    });
    const transcriptHash = computeTranscriptHash(transcript);
    const ss = computeX25519SharedSecret(ephR.privateKey, ephPkI);
    const secrets = deriveEpochSecrets({ sharedSecret: ss, nonceI, nonceR, transcriptHash });
    zeroize(ss);

    const privObj = typeof this.ed25519PrivateKey === 'string'
      ? crypto.createPrivateKey(this.ed25519PrivateKey)
      : this.ed25519PrivateKey;
    const sigR = crypto.sign(null, buildSigInputResp(transcriptHash), privObj);

    this.peerEd25519PublicKey = pkEdI;
    this.pendingHandshake = {
      role: 'responder',
      epoch,
      rotationId,
      offeredSuites: [...msg.offered_suites],
      initiatorId: msg.initiator_id,
      responderId: msg.responder_id,
      ephPriv: null, // already consumed
      ephPkI,
      ephPkR: ephR.rawPublicKey,
      nonceI,
      nonceR,
      transcriptHash,
      secrets,
      isRotation: epoch >= 2,
      staged: false,
    };
    this._stageEpoch(this.pendingHandshake);
    if (epoch === 1) this.state = 'RESPONSE_SENT';

    const resp = {
      type: 'handshake_response',
      session_id: this.sessionId,
      epoch,
      suite: msg.suite,
      initiator_id: msg.initiator_id,
      responder_id: msg.responder_id,
      eph_pk_r: ephR.rawPublicKey.toString('base64'),
      nonce_r: nonceR.toString('base64'),
      sig_r: sigR.toString('base64'),
    };
    if (rotationId) resp.rotation_id = rotationId;
    return resp;
  }

  handleHandshakeResponse(msg, peerEd25519Pub = this.peerEd25519PublicKey) {
    if (this.state === 'TERMINATED') throw new Error('SESSION_TERMINATED');
    const pending = this.pendingHandshake;
    if (!pending || pending.role !== 'initiator') throw new Error('unexpected_handshake_response');
    // C3-01 / C3-A-R: Require explicit session_id and validate bindings against session & pending handshake
    if (typeof msg.session_id !== 'string' || msg.session_id.length === 0 || msg.session_id !== this.sessionId) {
      throw new Error('session_id_mismatch');
    }
    if (msg.epoch !== undefined && Number(msg.epoch) !== pending.epoch) {
      throw new Error('epoch_mismatch');
    }
    if ((msg.rotation_id || null) !== (pending.rotationId || null)) {
      throw new Error('rotation_id_mismatch');
    }
    if (msg.suite !== undefined && msg.suite !== this.suite) {
      throw new Error('suite_mismatch');
    }
    if (msg.initiator_id !== undefined && msg.initiator_id !== pending.initiatorId) {
      throw new Error('participant_mismatch');
    }
    if (msg.responder_id !== undefined && msg.responder_id !== pending.responderId) {
      throw new Error('participant_mismatch');
    }
    const pkEdR = peerEd25519Pub;
    if (!pkEdR) throw new Error('missing_peer_ed25519_key');

    const ephPkR = Buffer.from(msg.eph_pk_r, 'base64');
    const nonceR = Buffer.from(msg.nonce_r, 'base64');
    const sigR = Buffer.from(msg.sig_r, 'base64');
    const transcript = buildCanonicalTranscript({
      suite: msg.suite,
      offeredSuites: pending.offeredSuites,
      sessionId: this.sessionId,
      epoch: pending.epoch,
      initiatorId: pending.initiatorId,
      responderId: pending.responderId,
      pkEdI: this.ed25519PublicKey,
      pkEdR,
      ephPkI: pending.ephPkI,
      ephPkR,
      nonceI: pending.nonceI,
      nonceR,
      rotationId: pending.rotationId,
    });
    const transcriptHash = computeTranscriptHash(transcript);
    if (!verifyEd25519Signature(pkEdR, buildSigInputResp(transcriptHash), sigR)) {
      this._zeroizePending(pending);
      this.pendingHandshake = null;
      throw new Error('invalid_responder_signature');
    }

    const ss = computeX25519SharedSecret(pending.ephPriv, ephPkR);
    pending.ephPriv = null;
    const secrets = deriveEpochSecrets({ sharedSecret: ss, nonceI: pending.nonceI, nonceR, transcriptHash });
    zeroize(ss);

    pending.transcriptHash = transcriptHash;
    pending.secrets = secrets;
    this._stageEpoch(pending);
    if (pending.epoch === 1) this.state = 'CONFIRM_SENT'; // Initiator MUST NOT become ACTIVE yet!

    const confirmI = computeConfirmTag(secrets.kcI2R, 'i2r', transcriptHash);
    const out = {
      type: 'handshake_confirm',
      session_id: this.sessionId,
      epoch: pending.epoch,
      confirm_i: confirmI.toString('base64'),
      key_fp: pending.keyFp,
    };
    if (pending.rotationId) out.rotation_id = pending.rotationId;
    return out;
  }

  handleHandshakeConfirm(msg) {
    if (this.state === 'TERMINATED') throw new Error('SESSION_TERMINATED');
    const pending = this.pendingHandshake;
    if (!pending || pending.role !== 'responder') throw new Error('unexpected_handshake_confirm');
    // C3-01 / C3-A-R: Require explicit session_id and validate bindings (do not mutate state on mismatch)
    if (typeof msg.session_id !== 'string' || msg.session_id.length === 0 || msg.session_id !== this.sessionId) {
      throw new Error('session_id_mismatch');
    }
    if (msg.epoch !== undefined && Number(msg.epoch) !== pending.epoch) {
      throw new Error('epoch_mismatch');
    }
    if ((msg.rotation_id || null) !== (pending.rotationId || null)) {
      throw new Error('rotation_id_mismatch');
    }
    // C3-B-02: Distinguish duplicate confirm on an already-staged D10 rotation
    // from a failed initial confirm — do NOT zeroize or clear the valid staged rotation!
    if (pending.staged === true) {
      throw new Error('already_staged');
    }
    const received = Buffer.from(msg.confirm_i, 'base64');
    if (!verifyConfirmTag(pending.secrets.kcI2R, 'i2r', pending.transcriptHash, received)) {
      this._zeroizePending(pending);
      this.pendingHandshake = null;
      throw new Error('invalid_initiator_confirmation');
    }

    const confirmR = computeConfirmTag(pending.secrets.kcR2I, 'r2i', pending.transcriptHash);
    const ready = {
      type: 'handshake_ready',
      session_id: this.sessionId,
      epoch: pending.epoch,
      confirm_r: confirmR.toString('base64'),
      key_fp: pending.keyFp,
    };
    if (pending.rotationId) ready.rotation_id = pending.rotationId;

    if (pending.isRotation) {
      // For D10 rotation, stay STAGED until Gateway emits irrevocable key_rotate_commit!
      pending.staged = true;
      zeroize(pending.secrets.kcI2R);
      zeroize(pending.secrets.kcR2I);
    } else {
      // Responder becomes locally ACTIVE after verifying confirm_I and emitting handshake_ready
      this._activatePending(pending);
    }
    return ready;
  }

  handleHandshakeReady(msg) {
    if (this.state === 'TERMINATED') throw new Error('SESSION_TERMINATED');
    const pending = this.pendingHandshake;
    if (!pending || pending.role !== 'initiator') throw new Error('unexpected_handshake_ready');
    // C3-01 / C3-A-R: Require explicit session_id and validate bindings (do not mutate state on mismatch)
    if (typeof msg.session_id !== 'string' || msg.session_id.length === 0 || msg.session_id !== this.sessionId) {
      throw new Error('session_id_mismatch');
    }
    if (msg.epoch !== undefined && Number(msg.epoch) !== pending.epoch) {
      throw new Error('epoch_mismatch');
    }
    if ((msg.rotation_id || null) !== (pending.rotationId || null)) {
      throw new Error('rotation_id_mismatch');
    }
    // C3-B-03: Validate supplied key_fp format and equality against pending.keyFp
    // (consistency check only; confirm_r HMAC remains the cryptographic proof)
    if (msg.key_fp !== undefined && msg.key_fp !== null) {
      if (typeof msg.key_fp !== 'string' || !/^[0-9a-f]{16}$/i.test(msg.key_fp)) {
        throw new Error('invalid_key_fp');
      }
      if (msg.key_fp.toLowerCase() !== pending.keyFp) {
        throw new Error('key_fp_mismatch');
      }
    }
    const received = Buffer.from(msg.confirm_r, 'base64');
    if (!verifyConfirmTag(pending.secrets.kcR2I, 'r2i', pending.transcriptHash, received)) {
      this._zeroizePending(pending);
      this.pendingHandshake = null;
      throw new Error('invalid_responder_confirmation');
    }

    if (pending.isRotation) {
      pending.staged = true;
      zeroize(pending.secrets.kcI2R);
      zeroize(pending.secrets.kcR2I);
      return { staged: true, keyFp: pending.keyFp, epoch: pending.epoch, rotationId: pending.rotationId };
    }
    // Initiator becomes locally ACTIVE ONLY after verifying confirm_R
    this._activatePending(pending);
    return { active: true, keyFp: this.activeKeyFp, epoch: this.activeEpoch };
  }

  activateStagedEpoch(rotationId, epoch) {
    if (this.lastCommittedRotationId === rotationId && this.activeEpoch === Number(epoch)) {
      return { ok: true, duplicate: true };
    }
    const pending = this.pendingHandshake;
    if (!pending || !pending.staged || pending.rotationId !== rotationId || pending.epoch !== Number(epoch)) {
      return { ok: false, reason: 'missing_matching_staged_rotation' };
    }
    this._activatePending(pending);
    return { ok: true, epoch: this.activeEpoch };
  }

  abortPendingRotation(rotationId) {
    if (this.lastAbortedRotationId === rotationId) return;
    if (this.pendingHandshake && this.pendingHandshake.rotationId === rotationId) {
      this._zeroizePending(this.pendingHandshake);
      this.pendingHandshake = null;
    }
    this.lastAbortedRotationId = rotationId;
  }

  encryptApplicationMessage(plaintext) {
    if (this.state !== 'ACTIVE' || !this.sender) {
      throw new Error('SESSION_NOT_ACTIVE');
    }
    const direction = this.role === 'initiator' ? 0 : 1;
    const seq = this.sender.nextSeq;
    const aad = buildCanonicalAad({
      suite: this.suite,
      sessionId: this.sessionId,
      epoch: this.activeEpoch,
      direction,
      senderId: this.deviceId,
      recipientId: this.peerId,
      seq,
    });
    const out = this.sender.encrypt(plaintext, aad);
    return {
      suite: this.suite,
      epoch: this.activeEpoch,
      direction,
      seq: Number(out.seq),
      nonce: out.nonce.toString('base64'),
      ciphertext: out.ciphertext.toString('base64'),
      tag: out.tag.toString('base64'),
      rotationRecommended: out.rotationRecommended,
    };
  }

  async decryptApplicationMessage(envelope) {
    if (this.state !== 'ACTIVE' || !this.receiver || !this.recvKey) {
      return { accepted: false, reason: 'session_not_active' };
    }
    // C3-02 / C3-A-R: Pre-decrypt session_id / sessionId binding check & alias consistency
    const hasSnake = envelope.session_id !== undefined;
    const hasCamel = envelope.sessionId !== undefined;
    if (hasSnake && hasCamel && envelope.session_id !== envelope.sessionId) {
      return { accepted: false, reason: 'session_mismatch' };
    }
    const envSessionId = hasSnake ? envelope.session_id : envelope.sessionId;
    if (envSessionId !== undefined && envSessionId !== this.sessionId) {
      return { accepted: false, reason: 'session_mismatch' };
    }
    const expectedDir = this.role === 'initiator' ? 1 : 0;
    if (Number(envelope.direction) !== expectedDir) {
      return { accepted: false, reason: 'direction_mismatch' };
    }
    const seq = BigInt(envelope.seq);
    const epoch = Number(envelope.epoch);
    const aad = buildCanonicalAad({
      suite: envelope.suite || this.suite,
      sessionId: this.sessionId,
      epoch,
      direction: expectedDir,
      senderId: this.peerId,
      recipientId: this.deviceId,
      seq,
    });
    const ct = Buffer.from(envelope.ciphertext, 'base64');
    const tag = Buffer.from(envelope.tag, 'base64');

    return this.receiver.receiveAndCommit(epoch, seq, () => aes256GcmDecrypt({
      key: this.recvKey,
      ivBase: this.recvIvBase,
      seq,
      ciphertext: ct,
      tag,
      aad,
    }));
  }
}

module.exports = {
  EndpointSession,
};
