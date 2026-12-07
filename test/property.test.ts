import * as fc from '@paulmillr/jsbt/random.js';
import { describe, it, should } from '@paulmillr/jsbt/test.js';
import { deepStrictEqual as eql, ok } from 'node:assert';
import { Buffer } from 'node:buffer';
import {
  createECDH,
  createPrivateKey,
  createPublicKey,
  getCurves,
  sign as nodeSign,
  verify as nodeVerify,
} from 'node:crypto';
import { bytesToNumberBE, numberToBytesBE, schnorr, secp } from './secp256k1.helpers.ts';

const isDeno = 'deno' in process.versions;
const HAS_NODE_SECP = !isDeno && getCurves().includes('secp256k1');
const ORDER = secp.Point.CURVE().n;
const CANARY_BEFORE = 0xa5;
const CANARY_AFTER = 0x5a;

function b64(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString('base64url');
}

function damagedMessage(msg: Uint8Array): Uint8Array {
  if (msg.length === 0) return Uint8Array.of(1);
  const out = msg.slice();
  out[0] ^= 1;
  return out;
}

function normSecret(bytes: Uint8Array): Uint8Array {
  return numberToBytesBE((bytesToNumberBE(bytes) % (ORDER - 1n)) + 1n, 32);
}

type WrappedBytes = {
  view: Uint8Array;
  backing: Uint8Array;
  start: number;
  snapshot: Uint8Array;
};

function wrapBytes(bytes: Uint8Array, offset: number, asBuffer: boolean): WrappedBytes {
  const padBefore = 8 + (offset & 3);
  const backing = new Uint8Array(padBefore + bytes.length + 8);
  backing.fill(CANARY_BEFORE, 0, padBefore);
  backing.set(bytes, padBefore);
  backing.fill(CANARY_AFTER, padBefore + bytes.length);
  const view = asBuffer
    ? Buffer.from(backing.buffer, padBefore, bytes.length)
    : backing.subarray(padBefore, padBefore + bytes.length);
  return { view, backing, start: padBefore, snapshot: bytes.slice() };
}

function assertUnmodified(w: WrappedBytes, label: string) {
  for (let i = 0; i < w.start; i++) eql(w.backing[i], CANARY_BEFORE, `${label}: leading canary`);
  for (let i = 0; i < w.snapshot.length; i++)
    eql(w.backing[w.start + i], w.snapshot[i], `${label}: input mutated`);
  for (let i = w.start + w.snapshot.length; i < w.backing.length; i++)
    eql(w.backing[i], CANARY_AFTER, `${label}: trailing canary`);
}

function assertOwnedOutput(out: Uint8Array, inputs: WrappedBytes[], label: string) {
  ok(out instanceof Uint8Array, `${label}: expected Uint8Array`);
  eql(out.byteOffset, 0, `${label}: non-zero byteOffset`);
  eql(out.buffer.byteLength, out.byteLength, `${label}: oversized backing buffer`);
  for (const inp of inputs) ok(out.buffer !== inp.backing.buffer, `${label}: aliases input`);
}

function attempt<T>(fn: () => T): { ok: true; value: T } | { ok: false } {
  try {
    return { ok: true, value: fn() };
  } catch {
    return { ok: false };
  }
}

function nodeKeyPair(secret: Uint8Array, pub: Uint8Array) {
  const affine = secp.Point.fromBytes(pub).toAffine();
  const jwk = {
    kty: 'EC' as const,
    crv: 'secp256k1',
    x: b64(numberToBytesBE(affine.x, 32)),
    y: b64(numberToBytesBE(affine.y, 32)),
    d: b64(secret),
  };
  const privateKey = createPrivateKey({ key: jwk, format: 'jwk' });
  return { privateKey, publicKey: createPublicKey(privateKey) };
}

describe('property', () => {
  it('ECDSA recover/sync-async parity, Schnorr raw corruption, and buffer layout invariants', async () => {
    await fc.assert(
      fc.asyncProperty(
        fc.bytes({ minLength: 32, maxLength: 32 }),
        fc.bytes({ minLength: 32, maxLength: 32 }),
        fc.bytes({ minLength: 0, maxLength: 128 }),
        fc.int({ min: 0, max: 3 }),
        fc.constantFrom(false, true),
        async (rawSk, aux, msg, offset, asBuffer) => {
          const sk = normSecret(rawSk);
          const skW = wrapBytes(sk, offset, asBuffer);
          const msgW = wrapBytes(msg, (offset + 1) & 3, !asBuffer);
          const auxW = wrapBytes(aux, (offset + 2) & 3, asBuffer);

          const pub = secp.getPublicKey(skW.view, true);
          assertOwnedOutput(pub, [skW], 'getPublicKey');

          // ECDSA compact + recovered + sync/async parity
          const sig = secp.sign(msgW.view, skW.view);
          const sigAsync = await secp.signAsync(msgW.view, skW.view);
          eql(sigAsync, sig, 'signAsync parity');
          assertOwnedOutput(sig, [skW, msgW], 'sign');
          ok(secp.verify(sig, msgW.view, pub));
          ok(await secp.verifyAsync(sig, msgW.view, pub));
          ok(!secp.verify(sig, damagedMessage(msg), pub));

          const recSig = secp.sign(msgW.view, skW.view, { format: 'recovered' });
          const recovered = secp.recoverPublicKey(recSig, msgW.view);
          const recoveredAsync = await secp.recoverPublicKeyAsync(recSig, msgW.view);
          eql(recovered, pub, 'recoverPublicKey');
          eql(recoveredAsync, pub, 'recoverPublicKeyAsync');
          assertOwnedOutput(recovered, [skW, msgW], 'recoverPublicKey');

          // BIP-340 Schnorr round-trip + structure-aware raw corruption
          const xPub = schnorr.getPublicKey(skW.view);
          const sSig = schnorr.sign(msgW.view, skW.view, auxW.view);
          const sSigAsync = await schnorr.signAsync(msgW.view, skW.view, auxW.view);
          eql(sSigAsync, sSig, 'schnorr.signAsync parity');
          ok(schnorr.verify(sSig, msgW.view, xPub));
          ok(await schnorr.verifyAsync(sSig, msgW.view, xPub));
          ok(!schnorr.verify(sSig, damagedMessage(msg), xPub));

          // Corrupt r or s to all-0, all-ff, or 1-bit flip
          const badFlip = sSig.slice();
          badFlip[aux[0] % badFlip.length] ^= 1;
          ok(!schnorr.verify(badFlip, msg, xPub));
          const badZeroR = sSig.slice();
          badZeroR.fill(0, 0, 32);
          ok(!schnorr.verify(badZeroR, msg, xPub));
          const badMaxS = sSig.slice();
          badMaxS.fill(0xff, 32, 64);
          ok(!schnorr.verify(badMaxS, msg, xPub));

          assertUnmodified(skW, 'sk');
          assertUnmodified(msgW, 'msg');
          assertUnmodified(auxW, 'aux');
        }
      ),
      { numRuns: 25 }
    );
  });

  if (HAS_NODE_SECP) {
    it('Node node:crypto differential: ECDH, raw SEC1 pubkey parity, and compact ECDSA', () => {
      fc.assert(
        fc.property(
          fc.bytes({ minLength: 32, maxLength: 32 }),
          fc.bytes({ minLength: 32, maxLength: 32 }),
          fc.bytes({ minLength: 0, maxLength: 128 }),
          fc.constantFrom(0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0xff),
          fc.constantFrom(0, 1, 2, 3),
          (rawA, rawB, msg, badPrefix, sigMutMode) => {
            const skA = normSecret(rawA);
            const skB = normSecret(rawB);
            const pubA = secp.getPublicKey(skA, true);
            const pubB = secp.getPublicKey(skB, true);

            const ecdhA = createECDH('secp256k1');
            ecdhA.setPrivateKey(skA);
            eql(Uint8Array.from(ecdhA.getPublicKey(undefined, 'compressed')), pubA);
            eql(
              secp.getSharedSecret(skA, pubB).subarray(1),
              Uint8Array.from(ecdhA.computeSecret(pubB))
            );
            eql(secp.getSharedSecret(skA, pubB), secp.getSharedSecret(skB, pubA));

            // Raw mutated SEC1 pubkey parity + fail-closed ECDH
            const mutPub = pubB.slice();
            mutPub[0] = badPrefix;
            if (badPrefix === 0x02 || badPrefix === 0x03) mutPub[mutPub.length - 1] ^= 1;
            const nobleValid = secp.utils.isValidPublicKey(mutPub);
            const nodeValid = attempt(() => ecdhA.computeSecret(mutPub)).ok;
            eql(nobleValid, nodeValid, 'raw SEC1 pubkey parity');
            if (!nodeValid) ok(!attempt(() => secp.getSharedSecret(skA, mutPub)).ok);

            // Bidirectional compact (IEEE-P1363) ECDSA interop (when OpenSSL supports JWK secp256k1)
            const kp = attempt(() => nodeKeyPair(skA, pubA));
            if (!kp.ok) return;
            const compact = secp.sign(msg, skA);
            ok(
              nodeVerify(
                'sha256',
                msg,
                { key: kp.value.publicKey, dsaEncoding: 'ieee-p1363' },
                compact
              )
            );
            const nCompact = Uint8Array.from(
              nodeSign('sha256', msg, { key: kp.value.privateKey, dsaEncoding: 'ieee-p1363' })
            );
            ok(secp.verify(nCompact, msg, pubA, { lowS: false }));

            // Raw compact signature corruption: lowS: false matches OpenSSL, lowS: true never false-accepts
            const badSig = compact.slice();
            if (sigMutMode === 0) badSig[0] ^= 1;
            else if (sigMutMode === 1) badSig[32] ^= 1;
            else if (sigMutMode === 2) badSig.fill(0, 0, 32);
            else badSig.fill(0xff, 32, 64);
            const nodeBad = nodeVerify(
              'sha256',
              msg,
              { key: kp.value.publicKey, dsaEncoding: 'ieee-p1363' },
              badSig
            );
            eql(secp.verify(badSig, msg, pubA, { lowS: false }), nodeBad, 'raw compact parity');
            if (!nodeBad) ok(!secp.verify(badSig, msg, pubA, { lowS: true }));
          }
        ),
        { numRuns: 25 }
      );
    });
  }
});

should.runWhen(import.meta.url);
