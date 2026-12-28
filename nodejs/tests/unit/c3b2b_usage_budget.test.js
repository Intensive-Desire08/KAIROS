'use strict';

/**
 * Phase C / C3-B2b (B2b-04) — Exact GHASH / CTR & Message-Count Budget Boundary Tests.
 * Uses controlled DirectionalSenderState counters (zero production changes, no secret logs).
 */

const { USAGE_POLICY, DirectionalSenderState } = require('../../../scripts/lib/endpointCrypto');
const { buildCanonicalAad } = require('../../src/crypto/classicProtocol');

function makeAad(seq = 0n) {
  return buildCanonicalAad({
    sessionId: 'KRS-BUDGET',
    epoch: 1,
    direction: 0,
    senderId: 'dev-a',
    recipientId: 'dev-b',
    seq,
  });
}

function makeSender() {
  return new DirectionalSenderState({
    key: Buffer.alloc(32, 0x42),
    ivBase: Buffer.alloc(12, 0x11),
  });
}

describe('B2b-04: Frozen V1 GHASH, CTR & message-count usage-budget boundaries', () => {
  test('message-count soft cap (2^20) transitions just below, at, and above', () => {
    const sender = makeSender();
    const aad = makeAad();
    sender.messagesSent = USAGE_POLICY.SOFT_MAX_MESSAGES - 2n;

    expect(sender.encrypt('a', aad).rotationRecommended).toBe(false); // 2^20 - 1
    expect(sender.encrypt('b', aad).rotationRecommended).toBe(true);  // exactly 2^20
    expect(sender.encrypt('c', aad).rotationRecommended).toBe(true);  // 2^20 + 1
    sender.destroy();
  });

  test('message-count hard stop (2^22) allows just-below and exact limit, blocks above without advancing counters', () => {
    const sender = makeSender();
    const aad = makeAad();
    sender.messagesSent = USAGE_POLICY.HARD_MAX_MESSAGES - 2n;

    const below = sender.encrypt('second-to-last', aad);
    expect(below.rotationRecommended).toBe(true);
    expect(sender.messagesSent).toBe(USAGE_POLICY.HARD_MAX_MESSAGES - 1n);

    const ok = sender.encrypt('last-msg', aad);
    expect(ok.rotationRecommended).toBe(true);
    expect(sender.messagesSent).toBe(USAGE_POLICY.HARD_MAX_MESSAGES);

    const ctrBefore = sender.ctrBlocks;
    const ghashBefore = sender.ghashBlocks;
    const seqBefore = sender.nextSeq;

    expect(() => sender.encrypt('one-too-many', aad)).toThrow(/USAGE_LIMIT_EXCEEDED/);
    // Rejected call MUST NOT advance any counter
    expect(sender.messagesSent).toBe(USAGE_POLICY.HARD_MAX_MESSAGES);
    expect(sender.ctrBlocks).toBe(ctrBefore);
    expect(sender.ghashBlocks).toBe(ghashBefore);
    expect(sender.nextSeq).toBe(seqBefore);
    sender.destroy();
  });

  test('relevant-block soft cap (2^32) for CTR and GHASH independently (below, exact, above)', () => {
    const aad = makeAad();
    // 1-byte PT -> 1 PT block -> ctrInvocations = 2n, ghashBlocks = ceil(aad/16) + 2n
    const sCtr = makeSender();
    sCtr.ctrBlocks = USAGE_POLICY.SOFT_MAX_BLOCKS - 4n;
    expect(sCtr.encrypt('x', aad).rotationRecommended).toBe(false); // 2^32 - 2
    expect(sCtr.ctrBlocks).toBe(USAGE_POLICY.SOFT_MAX_BLOCKS - 2n);
    expect(sCtr.encrypt('y', aad).rotationRecommended).toBe(true);  // exactly 2^32
    expect(sCtr.ctrBlocks).toBe(USAGE_POLICY.SOFT_MAX_BLOCKS);
    expect(sCtr.encrypt('z', aad).rotationRecommended).toBe(true);  // 2^32 + 2
    sCtr.destroy();

    const sGhash = makeSender();
    const aadBlocks = BigInt(Math.ceil(aad.length / 16));
    const perMsgGhash = aadBlocks + 1n + 1n;
    sGhash.ghashBlocks = USAGE_POLICY.SOFT_MAX_BLOCKS - (perMsgGhash * 2n);
    expect(sGhash.encrypt('x', aad).rotationRecommended).toBe(false); // 2^32 - perMsgGhash
    expect(sGhash.encrypt('y', aad).rotationRecommended).toBe(true);  // exactly 2^32
    expect(sGhash.ghashBlocks).toBe(USAGE_POLICY.SOFT_MAX_BLOCKS);
    expect(sGhash.encrypt('z', aad).rotationRecommended).toBe(true);  // 2^32 + perMsgGhash
    sGhash.destroy();
  });

  test('relevant-block hard stop (2^34) covers just-below, exact, and blocks overflow without advancing counters', () => {
    const aad = makeAad();
    const pt = Buffer.alloc(16, 0xaa); // 1 PT block -> ctr=2n
    const sCtr = makeSender();
    sCtr.ctrBlocks = USAGE_POLICY.HARD_MAX_BLOCKS - 4n;
    expect(() => sCtr.encrypt(pt, aad)).not.toThrow(); // 2^34 - 2 (just below)
    expect(sCtr.ctrBlocks).toBe(USAGE_POLICY.HARD_MAX_BLOCKS - 2n);
    expect(() => sCtr.encrypt(pt, aad)).not.toThrow(); // hits exact 2^34
    expect(sCtr.ctrBlocks).toBe(USAGE_POLICY.HARD_MAX_BLOCKS);
    const msgsAtLimit = sCtr.messagesSent;
    expect(() => sCtr.encrypt(pt, aad)).toThrow(/USAGE_LIMIT_EXCEEDED/);
    expect(sCtr.ctrBlocks).toBe(USAGE_POLICY.HARD_MAX_BLOCKS);
    expect(sCtr.messagesSent).toBe(msgsAtLimit);
    sCtr.destroy();

    const sGhash = makeSender();
    const aadBlocks = BigInt(Math.ceil(aad.length / 16));
    const perMsgGhash = aadBlocks + 1n + 1n;
    sGhash.ghashBlocks = USAGE_POLICY.HARD_MAX_BLOCKS - (perMsgGhash * 2n);
    expect(() => sGhash.encrypt(pt, aad)).not.toThrow(); // just below 2^34
    expect(sGhash.ghashBlocks).toBe(USAGE_POLICY.HARD_MAX_BLOCKS - perMsgGhash);
    expect(() => sGhash.encrypt(pt, aad)).not.toThrow(); // hits exact 2^34
    expect(sGhash.ghashBlocks).toBe(USAGE_POLICY.HARD_MAX_BLOCKS);
    const seqAtLimit = sGhash.nextSeq;
    expect(() => sGhash.encrypt(pt, aad)).toThrow(/USAGE_LIMIT_EXCEEDED/);
    expect(sGhash.ghashBlocks).toBe(USAGE_POLICY.HARD_MAX_BLOCKS);
    expect(sGhash.nextSeq).toBe(seqAtLimit);
    sGhash.destroy();
  });
});
