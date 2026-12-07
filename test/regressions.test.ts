import { describe, it } from '@paulmillr/jsbt/test.js';
import { deepStrictEqual as eql, rejects, throws } from 'node:assert';
import { numberToBytesBE, schnorr, secp } from './secp256k1.helpers.ts';

const { p: P, n: N } = secp.Point.CURVE();
const { bytesToHex, concatBytes, hexToBytes } = secp.etc;

// Targeted regressions for size-golf refactors whose safety rests on
// equivalence arguments rather than structure: hex parsing, SEC1 branch
// returns, low-S algebra, positional option tuples, and fail-closed
// handling of degenerate double-scalar results.
describe('golf regressions', () => {
  it('hexToBytes accepts exactly ASCII hex across all 256 char codes', () => {
    for (let c = 0; c < 256; c++) {
      const ch = String.fromCharCode(c);
      if (/^[0-9a-fA-F]$/.test(ch)) {
        // exercise the nibble arithmetic in both positions
        eql(hexToBytes('0' + ch)[0], Number.parseInt(ch, 16));
        eql(hexToBytes(ch + '0')[0], Number.parseInt(ch, 16) * 16);
      } else {
        throws(() => hexToBytes('0' + ch), RangeError);
        throws(() => hexToBytes(ch + '0'), RangeError);
      }
    }
    eql(hexToBytes(''), Uint8Array.of());
    throws(() => hexToBytes('abc'), RangeError); // odd length
  });

  it('randomBytes validates length instead of relying on Uint8Array coercion', () => {
    const { randomBytes } = secp.etc;
    eql(randomBytes().length, 32);
    eql(randomBytes(undefined).length, 32);
    eql(randomBytes(0).length, 0);
    eql(randomBytes(16).length, 16);
    for (const len of [NaN, 0.5, 2.5, -1, Infinity, 2 ** 53])
      throws(() => randomBytes(len), RangeError);
    for (const len of [null, '', '16', true, {}, [16], new ArrayBuffer(16), 16n] as any[])
      throws(() => randomBytes(len), TypeError);
  });

  it('Point.fromBytes handles every SEC1 branch strictly', () => {
    const G = secp.Point.BASE;
    // Round-trip both compressed prefixes (0x02 even / 0x03 odd) and uncompressed.
    let seen2 = false;
    let seen3 = false;
    for (let p = G, i = 0; i < 20 && !(seen2 && seen3); i++, p = p.add(G)) {
      const c = p.toBytes(true);
      if (c[0] === 0x02) seen2 = true;
      else seen3 = true;
      eql(secp.Point.fromBytes(c).equals(p), true);
      eql(secp.Point.fromBytes(p.toBytes(false)).equals(p), true);
    }
    eql(seen2 && seen3, true);

    const bad = (b: Uint8Array) => throws(() => secp.Point.fromBytes(b), /bad point/);
    const comp = G.toBytes(true);
    const uncomp = G.toBytes(false);
    bad(Uint8Array.of(0x00)); // SEC1 infinity encoding stays rejected
    bad(new Uint8Array(33)); // zero prefix, zero x
    bad(new Uint8Array(65));
    let t = comp.slice(); // wrong prefix for the length
    t[0] = 0x04;
    bad(t);
    t = comp.slice();
    t[0] = 0x01;
    bad(t);
    t = uncomp.slice();
    t[0] = 0x02;
    bad(t);
    bad(comp.subarray(0, 32)); // truncated / padded
    bad(concatBytes(comp, Uint8Array.of(0)));
    bad(uncomp.subarray(0, 64));
    bad(concatBytes(Uint8Array.of(0x02), new Uint8Array(32))); // x = 0
    bad(concatBytes(Uint8Array.of(0x02), numberToBytesBE(P))); // x = p
    t = uncomp.slice(); // off-curve y in the uncompressed branch
    t[64] ^= 1;
    bad(t);

    // Small-x sweep: non-residues throw, residues honor the requested parity.
    let residues = 0;
    let nonresidues = 0;
    for (let x = 1n; x <= 20n; x++) {
      for (const prefix of [0x02, 0x03]) {
        const b = concatBytes(Uint8Array.of(prefix), numberToBytesBE(x));
        // Only the decode may throw: a failed assertion must not be counted as a non-residue.
        let pt;
        try {
          pt = secp.Point.fromBytes(b);
        } catch (e) {
          eql(e.message, 'bad point: not on curve');
          nonresidues++;
          continue;
        }
        eql(pt.x, x);
        eql(pt.y & 1n, BigInt(prefix - 2)); // 0x02 => even y, 0x03 => odd y
        residues++;
      }
    }
    eql(residues > 0 && nonresidues > 0, true);
  });

  it('__TEST.lift_x returns the canonical even-y point', () => {
    eql(secp.__TEST.lift_x(secp.Point.BASE.x).equals(secp.Point.BASE), true);
  });

  it('specialized point-add matches the reference RCB formula', () => {
    // Reference: unspecialized Renes-Costello-Batina algo 1 (2015/1060) with a=0, b3=21,
    // kept verbatim here so any future edit to the specialized Point.add is checked
    // against the published step sequence, including its complete-formula edge cases.
    const M = (a: bigint) => secp.etc.mod(a);
    type Proj = [bigint, bigint, bigint];
    // prettier-ignore
    const refAdd = ([X1, Y1, Z1]: Proj, [X2, Y2, Z2]: Proj): Proj => {
      const a = 0n, b3 = 21n;
      let X3 = 0n, Y3 = 0n, Z3 = 0n;
      let t0 = M(X1 * X2), t1 = M(Y1 * Y2), t2 = M(Z1 * Z2), t3 = M(X1 + Y1); // step 1
      let t4 = M(X2 + Y2); // step 5
      t3 = M(t3 * t4); t4 = M(t0 + t1); t3 = M(t3 - t4); t4 = M(X1 + Z1);
      let t5 = M(X2 + Z2); // step 10
      t4 = M(t4 * t5); t5 = M(t0 + t2); t4 = M(t4 - t5); t5 = M(Y1 + Z1);
      X3 = M(Y2 + Z2); // step 15
      t5 = M(t5 * X3); X3 = M(t1 + t2); t5 = M(t5 - X3); Z3 = M(a * t4);
      X3 = M(b3 * t2); // step 20
      Z3 = M(X3 + Z3); X3 = M(t1 - Z3); Z3 = M(t1 + Z3); Y3 = M(X3 * Z3);
      t1 = M(t0 + t0); // step 25
      t1 = M(t1 + t0); t2 = M(a * t2); t4 = M(b3 * t4); t1 = M(t1 + t2);
      t2 = M(t0 - t2); // step 30
      t2 = M(a * t2); t4 = M(t4 + t2); t0 = M(t1 * t4); Y3 = M(Y3 + t0);
      t0 = M(t5 * t4); // step 35
      X3 = M(t3 * X3); X3 = M(X3 - t0); t0 = M(t3 * t1); Z3 = M(t5 * Z3);
      Z3 = M(Z3 + t0); // step 40
      return [X3, Y3, Z3];
    };
    const projEq = ([X1, Y1, Z1]: Proj, [X2, Y2, Z2]: Proj): boolean => {
      if ((Z1 === 0n) !== (Z2 === 0n)) return false;
      if (Z1 === 0n) return M(X1 * Y2) === M(X2 * Y1); // compare (X:Y) ray at infinity
      return M(X1 * Z2) === M(X2 * Z1) && M(Y1 * Z2) === M(Y2 * Z1);
    };
    const randScalar = () => (secp.etc.bytesToNumberBE(secp.etc.randomBytes(40)) % (N - 1n)) + 1n;
    const randFp = () => (secp.etc.bytesToNumberBE(secp.etc.randomBytes(40)) % (P - 1n)) + 1n;
    const scaled = (p: InstanceType<typeof secp.Point>, l: bigint) =>
      new secp.Point(M(p.X * l), M(p.Y * l), M(p.Z * l));
    const check = (p: InstanceType<typeof secp.Point>, q: InstanceType<typeof secp.Point>) => {
      const r = p.add(q);
      eql(projEq([r.X, r.Y, r.Z], refAdd([p.X, p.Y, p.Z], [q.X, q.Y, q.Z])), true);
    };
    const G = secp.Point.BASE;
    const I = secp.Point.ZERO;
    // complete-formula edge cases: identity, doubling, inverse (result at infinity)
    check(I, I);
    check(G, I);
    check(I, G);
    check(G, G);
    check(G, G.negate());
    for (let i = 0; i < 250; i++) {
      const p = scaled(G.multiply(randScalar(), false), randFp());
      const q = scaled(G.multiply(randScalar(), false), randFp());
      check(p, q); // random projective pair
      check(p, p); // doubling via add
      check(p, scaled(p.negate(), randFp())); // P + (-P) -> infinity
      check(p, secp.Point.fromAffine(q.toAffine())); // mixed projective/affine (Z2=1)
    }
  });

  it('ECDSA low-S uses N - s; verify honors the lowS option slot', () => {
    const sk = secp.utils.randomSecretKey();
    const pub = secp.getPublicKey(sk);
    const msg = new TextEncoder().encode('golf medium risk');
    const sig = secp.sign(msg, sk);
    const { r, s } = secp.Signature.fromBytes(sig);
    eql(s <= N >> 1n, true);
    const hiS = new secp.Signature(r, N - s).toBytes(); // malleated high-S twin
    eql(secp.verify(sig, msg, pub), true);
    eql(secp.verify(hiS, msg, pub), false); // default lowS: true rejects it
    eql(secp.verify(hiS, msg, pub, { lowS: false }), true); // still a valid signature
    eql(secp.verify(sig, msg, pub, { lowS: false }), true);
  });

  it('ECDSA prehash option slot: digest path equals hashed path', () => {
    const sk = secp.utils.randomSecretKey();
    const pub = secp.getPublicKey(sk);
    const msg = new TextEncoder().encode('golf medium risk');
    const digest = secp.hash(msg);
    eql(secp.sign(digest, sk, { prehash: false }), secp.sign(msg, sk));
    eql(secp.verify(secp.sign(msg, sk), digest, pub, { prehash: false }), true);
  });

  it('ECDSA format and extraEntropy option slots', () => {
    const sk = secp.utils.randomSecretKey();
    const pub = secp.getPublicKey(sk);
    const msg = new TextEncoder().encode('golf medium risk');
    const sig = secp.sign(msg, sk);
    const rec = secp.sign(msg, sk, { format: 'recovered' });
    eql(rec.length, 65);
    eql(rec.subarray(1), sig); // recovered = recovery byte || compact
    const wrongRecovery = rec.slice();
    wrongRecovery[0] ^= 1;
    eql(
      secp.verify(wrongRecovery, msg, pub, { format: 'recovered' }),
      false,
      'recovered signatures bind the recovery id'
    );
    eql(secp.verify(wrongRecovery.subarray(1), msg, pub), true, 'compact r/s remains valid');
    throws(() => secp.sign(msg, sk, { format: 'der' }), /not supported/);
    throws(() => secp.verify(sig, msg, pub, { format: 'der' }), /not supported/);
    eql(secp.recoverPublicKey(rec, msg), pub);
    eql(secp.recoverPublicKey(rec, secp.hash(msg), { prehash: false }), pub);
    const badRec = rec.slice();
    badRec[0] = 4;
    throws(() => secp.recoverPublicKey(badRec, msg), /invalid recovery/);

    eql(secp.sign(msg, sk, { extraEntropy: false }), sig);
    eql(secp.sign(msg, sk, { extraEntropy: undefined }), sig);
    const ent = new Uint8Array(32).fill(7);
    const sigE = secp.sign(msg, sk, { extraEntropy: ent });
    eql(sigE, secp.sign(msg, sk, { extraEntropy: ent })); // deterministic per entropy
    eql(bytesToHex(sigE) !== bytesToHex(sig), true); // entropy actually entered the DRBG seed
    eql(secp.verify(sigE, msg, pub), true);
    eql(secp.verify(secp.sign(msg, sk, { extraEntropy: true }), msg, pub), true);
    throws(() => secp.sign(msg, sk, { extraEntropy: 'nope' as any }), TypeError);
  });

  it('ECDSA options ignore Object.prototype pollution', async () => {
    const key = numberToBytesBE(12n);
    const msg = Uint8Array.of(1, 2, 3);
    const pk = secp.getPublicKey(key);
    const sig = secp.sign(msg, key);
    const rec = secp.sign(msg, key, { format: 'recovered' });
    const inherited = {
      lowS: false,
      prehash: false,
      format: 'der',
      extraEntropy: true,
      isCompressed: false,
    };
    const fields = Object.keys(inherited);
    const previous = fields.map((field) =>
      Object.getOwnPropertyDescriptor(Object.prototype, field)
    );
    for (const [field, value] of Object.entries(inherited))
      Object.defineProperty(Object.prototype, field, { configurable: true, writable: true, value });
    let signing: Promise<Uint8Array>;
    let verifying: Promise<boolean>;
    let recovering: Promise<Uint8Array>;
    try {
      eql(secp.sign(msg, key), sig);
      eql(secp.verify(sig, msg, pk), true);
      eql(secp.recoverPublicKey(rec, msg), pk);
      signing = secp.signAsync(msg, key);
      verifying = secp.verifyAsync(sig, msg, pk);
      recovering = secp.recoverPublicKeyAsync(rec, msg);
    } finally {
      for (let i = 0; i < fields.length; i++) {
        if (previous[i]) Object.defineProperty(Object.prototype, fields[i], previous[i]!);
        else delete (Object.prototype as Record<string, unknown>)[fields[i]];
      }
    }
    eql(await signing, sig);
    eql(await verifying, true);
    eql(await recovering, pk);
    eql(secp.sign(msg, key, Object.create(null)), sig);
  });

  it('ECDSA options: inherited keys throw unless from Object.prototype; any object realm', async () => {
    const vm = await import('node:vm');
    const key = numberToBytesBE(12n);
    const msg = Uint8Array.of(1, 2, 3);
    const pk = secp.getPublicKey(key);
    const sig = secp.sign(msg, key);
    const rec = secp.sign(msg, key, { format: 'recovered' });
    const unhashed = secp.sign(msg.slice(), key, { prehash: false, format: 'recovered' });
    const own = /option must be an own property/;
    // (b) inherited from a non-Object.prototype object -> TypeError, for every option key
    for (const k of ['lowS', 'prehash', 'format', 'extraEntropy'] as const) {
      const o = Object.create({ [k]: undefined });
      throws(() => secp.sign(msg, key, o), own);
      await rejects(() => secp.signAsync(msg, key, o), own);
      throws(() => secp.verify(sig, msg, pk, o), own);
      await rejects(() => secp.verifyAsync(sig, msg, pk, o), own);
      throws(() => secp.recoverPublicKey(rec, msg, o), own);
      await rejects(() => secp.recoverPublicKeyAsync(rec, msg, o), own);
    }
    const ic = Object.create({ isCompressed: false });
    throws(() => secp.recoverPublicKey(rec, msg, ic), own);
    await rejects(() => secp.recoverPublicKeyAsync(rec, msg, ic), own);
    // polluted intermediate prototype also throws
    class Base {}
    (Base.prototype as any).lowS = false;
    throws(() => secp.sign(msg, key, new Base() as any), own);
    // class prototype getter throws
    class Getter {
      get prehash() {
        return false;
      }
    }
    throws(() => secp.sign(msg, key, new Getter() as any), own);
    // (c) class instance with own fields: honoured
    class Opts {
      prehash = false;
      format = 'recovered' as const;
    }
    eql(secp.sign(msg.slice(), key, new Opts()), unhashed);
    class RecOpts {
      isCompressed = false;
    }
    eql(secp.recoverPublicKey(rec, msg, new RecOpts()), secp.getPublicKey(key, false));
    eql(await secp.recoverPublicKeyAsync(rec, msg, new RecOpts()), secp.getPublicKey(key, false));
    // (d) other-realm object: honoured
    const foreign = vm.runInNewContext('({ prehash: false, format: "recovered" })');
    eql(secp.sign(msg.slice(), key, foreign), unhashed);
    eql(await secp.signAsync(msg.slice(), key, foreign), unhashed);
    eql(secp.verify(sig, msg, pk, vm.runInNewContext('({ lowS: true })')), true);
    // exotic built-ins (any realm) are not empty option bags
    for (const o of [
      new Date(),
      new Map(),
      new Set(),
      /x/,
      new Error('x'),
      Promise.resolve(),
      Object(1),
      Object('s'),
      new ArrayBuffer(1),
      (function () {
        return arguments;
      })(),
      vm.runInNewContext('new Map()'),
    ]) {
      throws(() => secp.sign(msg.slice(), key, o as any), TypeError);
      throws(() => secp.verify(sig, msg, pk, o as any), TypeError);
    }
    // (e) null-prototype object with own fields: honoured
    const nullProto = Object.assign(Object.create(null), { prehash: false, format: 'recovered' });
    eql(secp.sign(msg.slice(), key, nullProto), unhashed);
    eql(await secp.verifyAsync(unhashed, msg, pk, nullProto), true);
    // own getter is fine
    eql(
      secp.sign(msg.slice(), key, {
        get prehash() {
          return false;
        },
        format: 'recovered',
      }),
      unhashed
    );
  });

  it('ECDSA option flags require booleans and options require an object', async () => {
    const key = numberToBytesBE(12n);
    const msg = Uint8Array.of(1, 2, 3);
    const pk = secp.getPublicKey(key);
    const rec = secp.sign(msg, key, { format: 'recovered' });
    const sig = rec.subarray(1);
    for (const value of [null, 0, '', 'false', 1, []]) {
      const prehash = { prehash: value as unknown as boolean };
      const lowS = { lowS: value as unknown as boolean };
      const compression = { isCompressed: value as unknown as boolean };
      throws(() => secp.sign(msg, key, prehash), TypeError);
      await rejects(() => secp.signAsync(msg, key, lowS), TypeError);
      throws(() => secp.verify(sig, msg, pk, lowS), TypeError);
      await rejects(() => secp.verifyAsync(sig, msg, pk, prehash), TypeError);
      throws(() => secp.recoverPublicKey(rec, msg, compression), TypeError);
      await rejects(() => secp.recoverPublicKeyAsync(rec, msg, compression), TypeError);
    }
    for (const opts of [null, [], Uint8Array.of(), 'false', false, 1] as any[]) {
      throws(() => secp.sign(msg, key, opts), /expected valid options object/);
      await rejects(() => secp.verifyAsync(sig, msg, pk, opts), /expected valid options object/);
    }
    eql(secp.sign(msg, key, { prehash: undefined, lowS: undefined }), sig);
    eql(secp.recoverPublicKey(rec, msg, { isCompressed: false }), secp.getPublicKey(key, false));
  });

  it('ECDH safe multiplication starts both accumulators at the identity', () => {
    const { Point } = secp;
    const add = Point.prototype.add;
    const key = numberToBytesBE(12n);
    for (const scalar of [3n, 5n, 19n]) {
      const peer = Point.BASE.multiply(scalar);
      const expected = peer.multiply(12n, false).toBytes();
      let fromIdentity = 0;
      Point.prototype.add = function (other) {
        if (this.is0()) fromIdentity++;
        return add.call(this, other);
      };
      try {
        eql(secp.getSharedSecret(key, peer.toBytes()), expected);
        eql(fromIdentity, 2);
      } finally {
        Point.prototype.add = add;
      }
    }
  });

  it('ECDSA signature parsing requires a real Uint8Array', () => {
    const sk = secp.utils.randomSecretKey();
    const msg = new Uint8Array(32).fill(7);
    const pub = secp.getPublicKey(sk);
    const sig = secp.sign(msg, sk, { prehash: false });
    const fake = {
      length: sig.length,
      subarray: (from: number, to?: number) => sig.subarray(from, to),
    };
    throws(
      () => secp.Signature.fromBytes(fake as unknown as Uint8Array),
      /"signature" expected Uint8Array/
    );
    throws(
      () => secp.verify(fake as unknown as Uint8Array, msg, pub, { prehash: false }),
      /"signature" expected Uint8Array/
    );
  });

  it('verify/recover fail closed when the double-scalar result is infinity', () => {
    // verify: Q = -G and h ≡ r (mod n) give R = (h - r)·s⁻¹·G = O.
    const Qb = secp.Point.BASE.negate().toBytes();
    const sig = new secp.Signature(2n, 5n).toBytes();
    eql(secp.verify(sig, numberToBytesBE(2n), Qb, { prehash: false }), false);
    // recover: r = G.x with even-y recovery bit makes R = G; h ≡ s gives O.
    const sigRec = concatBytes(
      Uint8Array.of(0),
      numberToBytesBE(secp.Point.BASE.x),
      numberToBytesBE(5n)
    );
    throws(() => secp.recoverPublicKey(sigRec, numberToBytesBE(5n), { prehash: false }));
  });

  it('argument errors use the TypeError / RangeError split and name the cause', async () => {
    const sk = secp.utils.randomSecretKey();
    const msg = new Uint8Array(32).fill(7);
    const pub = secp.getPublicKey(sk);
    const sig = secp.sign(msg, sk);
    const sigObj = secp.Signature.fromBytes(sig);
    // non-bigint scalar is a type problem, not "out of range"
    throws(
      () => secp.Point.BASE.multiply(5 as any),
      new TypeError('bad number: expected bigint, got number')
    );
    throws(() => new secp.Signature(1 as any, 2n), TypeError);
    throws(() => secp.Point.BASE.multiply(0n), new RangeError('bad number: out of range'));
    // identity is reported as a point problem
    const zeroErr = { name: 'RangeError', message: /bad point: ZERO/ };
    throws(() => secp.Point.ZERO.toBytes(), zeroErr);
    throws(() => secp.Point.ZERO.assertValidity(), zeroErr);
    throws(() => secp.Point.BASE.subtract(secp.Point.BASE).toHex(), zeroErr);
    const sigRec = concatBytes(
      Uint8Array.of(0),
      numberToBytesBE(secp.Point.BASE.x),
      numberToBytesBE(5n)
    );
    throws(() => secp.recoverPublicKey(sigRec, numberToBytesBE(5n), { prehash: false }), zeroErr);
    // wrong ECDSA signature length is a RangeError, like Schnorr and every other length check
    throws(() => secp.verify(sig.subarray(1), msg, pub), RangeError);
    throws(() => secp.Signature.fromBytes(sig, 'recovered'), RangeError);
    await rejects(() => secp.verifyAsync(sig.subarray(1), msg, pub), RangeError);
    // Signature instance where bytes are expected: same TypeError with the hint on every path
    const useBytes = { name: 'TypeError', message: /use \.toBytes\(\)/ };
    throws(() => secp.verify(sigObj as any, msg, pub), useBytes);
    await rejects(() => secp.verifyAsync(sigObj as any, msg, pub), useBytes);
    throws(() => secp.recoverPublicKey(sigObj as any, msg), useBytes);
    throws(() => secp.Signature.fromBytes(sigObj as any), useBytes);
  });

  it('schnorr verify bounds the 32-byte public key to x in [1, p-1]', () => {
    const sk = secp.utils.randomSecretKey();
    const pk = schnorr.getPublicKey(sk);
    const msg = new TextEncoder().encode('bip340');
    const sig = schnorr.sign(msg, sk, new Uint8Array(32));
    eql(schnorr.verify(sig, msg, pk), true);
    eql(schnorr.verify(sig, msg, new Uint8Array(32)), false); // x = 0
    eql(schnorr.verify(sig, msg, numberToBytesBE(P)), false); // x = p
    eql(schnorr.verify(sig, msg, numberToBytesBE(P + 1n)), false);
    const flip = pk.slice();
    flip[31] ^= 1;
    eql(schnorr.verify(sig, msg, flip), false); // challenge is bound to the exact key bytes
  });

  it('positional boolean parameters require real booleans', () => {
    const key = numberToBytesBE(12n);
    const peer = secp.getPublicKey(numberToBytesBE(13n));
    const P = secp.Point.BASE;
    for (const value of [null, 0, 1, '', 'false', [], {}] as any[]) {
      throws(() => secp.getPublicKey(key, value), TypeError);
      throws(() => secp.getSharedSecret(key, peer, value), TypeError);
      throws(() => P.toBytes(value), TypeError);
      throws(() => P.toHex(value), TypeError);
      throws(() => P.multiply(3n, value), TypeError);
      throws(() => secp.utils.isValidPublicKey(peer, value), TypeError);
    }
    // undefined still means the default (compressed)
    eql(secp.getPublicKey(key, undefined), secp.getPublicKey(key, true));
    eql(secp.getSharedSecret(key, peer, undefined).length, 33);
    eql(P.toHex(), P.toHex(true));
    eql(secp.getPublicKey(key, false).length, 65);
    eql(secp.utils.isValidPublicKey(peer), true);
    eql(secp.utils.isValidPublicKey(peer, false), false);
  });

  it('extraEntropy and format options reject null and wrong types', async () => {
    const key = numberToBytesBE(12n);
    const msg = Uint8Array.of(1, 2, 3);
    const pk = secp.getPublicKey(key);
    const sig = secp.sign(msg, key);
    throws(() => secp.sign(msg, key, { extraEntropy: null as any }), TypeError);
    await rejects(() => secp.signAsync(msg, key, { extraEntropy: null as any }), TypeError);
    for (const format of [null, 1, false] as any[]) {
      throws(() => secp.sign(msg, key, { format }), TypeError);
      throws(() => secp.verify(sig, msg, pk, { format }), TypeError);
      await rejects(() => secp.verifyAsync(sig, msg, pk, { format }), TypeError);
      throws(() => secp.recoverPublicKey(sig, msg, { format } as any), TypeError);
      throws(() => secp.Signature.fromBytes(sig, format), TypeError);
      throws(() => secp.Signature.fromBytes(sig).toBytes(format), TypeError);
    }
    for (const format of ['der', 'DER', ''] as any[]) {
      throws(() => secp.sign(msg, key, { format }), RangeError);
      throws(() => secp.verify(sig, msg, pk, { format }), RangeError);
      await rejects(() => secp.verifyAsync(sig, msg, pk, { format }), RangeError);
      throws(() => secp.Signature.fromBytes(sig, format), RangeError);
      throws(() => secp.Signature.fromBytes(sig).toBytes(format), RangeError);
    }
    // correctly-sized but undecodable signatures still return false on every verify path
    const bad = new Uint8Array(64).fill(0xff);
    eql(secp.verify(bad, msg, pk), false);
    eql(await secp.verifyAsync(bad, msg, pk), false);
    const badRec = new Uint8Array(65).fill(0xff);
    eql(secp.verify(badRec, msg, pk, { format: 'recovered' }), false);
    eql(await secp.verifyAsync(badRec, msg, pk, { format: 'recovered' }), false);
    // wrong total length throws for each format, sync and async
    throws(() => secp.verify(badRec, msg, pk), RangeError);
    await rejects(() => secp.verifyAsync(badRec, msg, pk), RangeError);
    throws(() => secp.verify(bad, msg, pk, { format: 'recovered' }), RangeError);
    await rejects(() => secp.verifyAsync(bad, msg, pk, { format: 'recovered' }), RangeError);
  });

  it('schnorr verify throws on wrong lengths and returns false on undecodable input', async () => {
    const msg = Uint8Array.of(1, 2, 3);
    const bad = new Uint8Array(64).fill(0xff);
    const badPub = new Uint8Array(32).fill(0xff);
    eql(schnorr.verify(bad, msg, badPub), false);
    eql(await schnorr.verifyAsync(bad, msg, badPub), false);
    throws(() => schnorr.verify(bad.subarray(1), msg, badPub), RangeError);
    await rejects(() => schnorr.verifyAsync(bad, msg, badPub.subarray(1)), RangeError);
    throws(() => schnorr.verify(bad, 'ab' as any, badPub), TypeError);
  });
});
