# noble-secp256k1

Fastest 5KB JS implementation of secp256k1 signatures & ECDH.

- ✍️ ECDSA
  signatures compliant with [RFC6979](https://www.rfc-editor.org/rfc/rfc6979)
- ➰ Schnorr
  signatures compliant with [BIP340](https://github.com/bitcoin/bips/blob/master/bip-0340.mediawiki)
- 🤝 Elliptic Curve Diffie-Hellman [ECDH](https://en.wikipedia.org/wiki/Elliptic-curve_Diffie–Hellman)
- 🔒 Supports [hedged signatures](https://paulmillr.com/posts/deterministic-signatures/) guarding against fault attacks
- 🪶 4.8KB (gzipped)

The module is a sister project of [noble-curves](https://github.com/paulmillr/noble-curves).
Switch to drop-in noble-curves, if you need features like DER encoding or improved side-channel resistance.

### This library belongs to _noble_ cryptography

> **noble-cryptography** — high-security, easily auditable set of contained cryptographic libraries and tools.

- Zero or minimal dependencies
- PGP-signed releases and transparent NPM builds
- All libraries:
  [ciphers](https://github.com/paulmillr/noble-ciphers),
  [curves](https://github.com/paulmillr/noble-curves),
  [hashes](https://github.com/paulmillr/noble-hashes),
  [post-quantum](https://github.com/paulmillr/noble-post-quantum),
  5kb [secp256k1](https://github.com/paulmillr/noble-secp256k1) /
  [ed25519](https://github.com/paulmillr/noble-ed25519), wasm [awasm-noble](https://github.com/paulmillr/awasm-noble)
- [Check out the homepage](https://paulmillr.com/noble/)
  for reading resources, documentation, and apps built with noble

## Usage

> `npm install @noble/secp256k1`

```js
import * as secp from '@noble/secp256k1';
(async () => {
  const { secretKey, publicKey } = secp.keygen();
  // const publicKey = secp.getPublicKey(secretKey);
  const msg = new TextEncoder().encode('hello noble');
  const sig = await secp.signAsync(msg, secretKey);
  const isValid = await secp.verifyAsync(sig, msg, publicKey);
})();

// ECDH, key recovery
(async () => {
  const alice = secp.keygen();
  const bob = secp.keygen();
  const shared = secp.getSharedSecret(alice.secretKey, bob.publicKey);
  const msg = new TextEncoder().encode('hello noble');

  // recovery
  const sigr = await secp.signAsync(msg, alice.secretKey, { format: 'recovered' });
  const publicKey2 = await secp.recoverPublicKeyAsync(sigr, msg);
})();

// Schnorr signatures from BIP340
(async () => {
  const schnorr = secp.schnorr;
  const { secretKey, publicKey } = schnorr.keygen();
  const msg = new TextEncoder().encode('hello noble');
  const sig = await schnorr.signAsync(msg, secretKey);
  const isValid = await schnorr.verifyAsync(sig, msg, publicKey);
})();
```

### Enabling synchronous methods

Only async methods are available by default, to keep the library dependency-free.
To enable sync methods:

> `npm install @noble/hashes`

```ts
import * as secp from '@noble/secp256k1';
import { hmac } from '@noble/hashes/hmac.js';
import { sha256 } from '@noble/hashes/sha2.js';
secp.hashes.hmacSha256 = (key, msg) => hmac(sha256, key, msg);
secp.hashes.sha256 = sha256;
```

### React Native: polyfill getRandomValues and sha256

React Native does not provide secure getRandomValues by default.
This can't be securely polyfilled from our end, so one will need a RN-specific compile-time dep.

```ts
import 'react-native-get-random-values';
import * as secp from '@noble/secp256k1';
import { hmac } from '@noble/hashes/hmac.js';
import { sha256 } from '@noble/hashes/sha2.js';
secp.hashes.hmacSha256 = (key, msg) => hmac(sha256, key, msg);
secp.hashes.sha256 = sha256;
secp.hashes.hmacSha256Async = async (key, msg) => hmac(sha256, key, msg);
secp.hashes.sha256Async = async (msg) => sha256(msg);
```

## API

There are 4 main methods, which accept Uint8Array-s:

* `keygen()`
* `getPublicKey(secretKey)`
* `sign(messageHash, secretKey)` and `signAsync(messageHash, secretKey)`
* `verify(signature, messageHash, publicKey)` and `verifyAsync(signature, messageHash, publicKey)`

### keygen

```ts
import * as secp from '@noble/secp256k1';
(async () => {
  const keys = secp.keygen();
  const { secretKey, publicKey } = keys;
})();
```

### getPublicKey

```ts
import * as secp from '@noble/secp256k1';
const secretKey = secp.utils.randomSecretKey();
const pubKey33b = secp.getPublicKey(secretKey);

// Variants
const pubKey65b = secp.getPublicKey(secretKey, false);
const pubKeyPoint = secp.Point.fromBytes(pubKey65b);
const samePoint = pubKeyPoint.toBytes();
```

Generates 33-byte compressed (default) or 65-byte public key from 32-byte private key.

### sign

```ts
import * as secp from '@noble/secp256k1';
import { hmac } from '@noble/hashes/hmac.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { keccak_256 } from '@noble/hashes/sha3.js';
secp.hashes.hmacSha256 = (key, msg) => hmac(sha256, key, msg);
secp.hashes.sha256 = sha256;
const { secretKey } = secp.keygen();
const msg = new TextEncoder().encode('hello noble');
const sig = secp.sign(msg, secretKey);

// async
const sigB = await secp.signAsync(msg, secretKey);

// recovered, allows `recoverPublicKey(sigR, msg)`
const sigR = secp.sign(msg, secretKey, { format: 'recovered' });
const sigH = secp.sign(keccak_256(msg), secretKey, { prehash: false });
// hedged sig
const sigC = secp.sign(msg, secretKey, { extraEntropy: true });
const sigC2 = secp.sign(msg, secretKey, { extraEntropy: Uint8Array.from([0xca, 0xfe]) });
// malleable sig
const sigD = secp.sign(msg, secretKey, { lowS: false });
```

Generates low-s deterministic-k RFC6979 ECDSA signature.

- Message will be hashed with sha256. If you want to use a different hash function,
make sure to use `{ prehash: false }`.
- `extraEntropy: true` enables hedged signatures. They incorporate
extra randomness into RFC6979 (described in section 3.6),
to provide additional protection against fault attacks.
Check out blog post [Deterministic signatures are not your friends](https://paulmillr.com/posts/deterministic-signatures/).
Even if their RNG is broken, they will fall back to determinism.
- Default behavior `lowS: true` prohibits signatures which have (sig.s >= CURVE.n/2n) and is compatible with BTC/ETH. Setting `lowS: false` allows to create malleable signatures, which is default openssl behavior. Non-malleable signatures can still be successfully verified in openssl.

### verify

```ts
import * as secp from '@noble/secp256k1';
import { hmac } from '@noble/hashes/hmac.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { keccak_256 } from '@noble/hashes/sha3.js';
secp.hashes.hmacSha256 = (key, msg) => hmac(sha256, key, msg);
secp.hashes.sha256 = sha256;
const { secretKey, publicKey } = secp.keygen();
const msg = new TextEncoder().encode('hello noble');
const sig = secp.sign(msg, secretKey);
const isValid = secp.verify(sig, msg, publicKey);

const sigH = secp.sign(keccak_256(msg), secretKey, { prehash: false });
```

Verifies ECDSA signature.

- Message will be hashed with sha256. If you want to use a different hash function,
make sure to use `{ prehash: false }`.
- Default behavior `lowS: true` prohibits malleable signatures which have (`sig.s >= CURVE.n/2n`) and
  is compatible with BTC / ETH.
  Setting `lowS: false` allows to create signatures, which is default openssl behavior.

### getSharedSecret

```ts
import * as secp from '@noble/secp256k1';
const alice = secp.keygen();
const bob = secp.keygen();
const shared33b = secp.getSharedSecret(alice.secretKey, bob.publicKey);
const shared65b = secp.getSharedSecret(bob.secretKey, alice.publicKey, false);
const sharedPoint = secp.Point.fromBytes(bob.publicKey).multiply(
  secp.etc.secretKeyToScalar(alice.secretKey)
);
```

Computes ECDH (Elliptic Curve Diffie-Hellman) shared secret between
key A and different key B.

### recoverPublicKey

```ts
import * as secp from '@noble/secp256k1';
import { hmac } from '@noble/hashes/hmac.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { keccak_256 } from '@noble/hashes/sha3.js';
secp.hashes.hmacSha256 = (key, msg) => hmac(sha256, key, msg);
secp.hashes.sha256 = sha256;

const { secretKey, publicKey } = secp.keygen();
const msg = new TextEncoder().encode('hello noble');
const sigR = secp.sign(msg, secretKey, { format: 'recovered' });
const publicKey2 = secp.recoverPublicKey(sigR, msg);

const sigRH = secp.sign(keccak_256(msg), secretKey, { format: 'recovered', prehash: false });
const publicKeyH = secp.recoverPublicKey(sigRH, keccak_256(msg), { prehash: false });
```

Recover public key from Signature instance with `recovery` bit set.

### schnorr

```ts
import * as secp from '@noble/secp256k1';
import { schnorr } from '@noble/secp256k1';
import { hmac } from '@noble/hashes/hmac.js';
import { sha256 } from '@noble/hashes/sha2.js';
secp.hashes.hmacSha256 = (key, msg) => hmac(sha256, key, msg);
secp.hashes.sha256 = sha256;
const { secretKey, publicKey } = schnorr.keygen();
const msg = new TextEncoder().encode('hello noble');
const sig = schnorr.sign(msg, secretKey);
const isValid = schnorr.verify(sig, msg, publicKey);
```

Async methods work without extra setup:

```ts
import { schnorr } from '@noble/secp256k1';
const { secretKey, publicKey } = schnorr.keygen();
const msg = new TextEncoder().encode('hello noble');
const sigA = await schnorr.signAsync(msg, secretKey);
const isValidA = await schnorr.verifyAsync(sigA, msg, publicKey);
```

Schnorr
signatures compliant with [BIP340](https://github.com/bitcoin/bips/blob/master/bip-0340.mediawiki)
are supported.

### utils

A bunch of useful **utilities** are also exposed:

```ts
import * as secp from '@noble/secp256k1';

const { bytesToHex, hexToBytes, concatBytes, mod, invert, randomBytes } = secp.etc;
const { isValidSecretKey, isValidPublicKey, randomSecretKey } = secp.utils;
const { Point } = secp;
console.log(Point.CURVE(), Point.BASE);
```

## Security

The module was initially audited at v1 by cure53 in Apr 2021:
[PDF](https://cure53.de/pentest-report_noble-lib.pdf) (funded by [Umbra.cash](https://umbra.cash) & community).

We cross-test against sister project [noble-curves](https://github.com/paulmillr/noble-curves), which was audited and provides improved security.

Since 3.3.0, it's being scanned by [Anthropic OSS Scanner](https://github.com/anthropics/oss-scanner).

### Constant-timeness

We're targeting algorithmic constant time. In JavaScript, the JIT compiler
(and, to a lesser degree, the garbage collector) make it impossible to *guarantee*
[timing attack](https://en.wikipedia.org/wiki/Timing_attack) resistance:
the engine may introduce secret-dependent branches or representation changes
regardless of how the source is written. This applies to every pure-JS
implementation, including this one. Even compiled languages without GC, such as Rust,
[can have constant-time code undone by the optimizer](https://www.chosenplaintext.ca/open-source/rust-timing-shield/security).
If you need strong side-channel guarantees, use audited native implementations
and keep in mind that JS cannot reliably zeroize secrets in memory.

### Supply chain security

- **Commits** are signed with PGP keys to prevent forgery.
- **Releases** are made transparently through token-less GitHub CI and Trusted Publishing.
- **Rare releasing** is practiced to minimize the need for re-audits by end-users.
- **Dependencies** are minimized and strictly pinned to reduce supply-chain risk.
- **Dev dependencies** are excluded from end-user installs; they’re only used for development and build steps.

### Randomness

We rely on the built-in
[`crypto.getRandomValues`](https://developer.mozilla.org/en-US/docs/Web/API/Crypto/getRandomValues),
which is considered a cryptographically secure PRNG.

Browsers have had weaknesses in the past - and could again - but implementing a userspace CSPRNG is even worse, as there’s no reliable userspace source of high-quality entropy.

### Testing

`npm install && npm run build && npm test` builds the code and runs the main suite.

- **Reference vectors:** BIP-340 Schnorr, Wycheproof (`ecdsa_secp256k1_sha256`,
  `ecdh_secp256k1`), RFC 6979 deterministic ECDSA and DER vectors, static vectors for points,
  secret-key validity, tweaks (add / negate) and public-key recovery
- **Daily coverage-guided fuzzing:** every day,
  [noblefuzz](https://github.com/paulmillr/cryptofuzz/)
  fuzzes the latest commit for ~2 hours. It is guided by branch coverage plus algorithm,
  operation-combination and length-bucket features, mutates encoded keys, points and
  signatures, and checks results against tiny-secp256k1 (WASM).
  The corpus persists between runs; failures are saved as replayable reproducers
- **Property-based tests:** seeded random keys, messages and aux randomness for
  sign / verify / recover round-trips; BIP-340 signatures with bit flips, all-zero r or
  all-ff s must fail; inputs wrapped in offset views with canary bytes to catch input
  mutation and output aliasing
- **Cross-checks:** against `node:crypto`: ECDH shared secrets, compressed public keys,
  compact (IEEE-P1363) ECDSA both directions, accept/reject parity for mutated SEC1 public
  keys and corrupted signatures
- **Misuse & hardening:** prototype pollution of options, cross-realm (`node:vm`) objects,
  typed-array subclasses spoofing `Uint8Array`, detached buffers, non-boolean flags,
  TypeError / RangeError split, SHA-256 / HMAC providers returning wrong-length or reused
  digests, async APIs copying inputs before the first `await`
- **Regression tests:** strict SEC1 decoding for every prefix, low-S normalization,
  `lift_x` bounds, Schnorr `s = 0`, recovery ids 2/3, verify / recover fail closed when the
  double-scalar result is infinity
- **Algebraic invariants:** group laws (identity, commutativity, doubling, mul by order,
  inversion), ECDH commutativity, affine / bytes / hex point round-trips
- **Sync/async parity:** `signAsync`, `verifyAsync`, `recoverPublicKeyAsync` and
  `schnorr.signAsync` must match their sync versions

## Speed

    npm run bench

Benchmarks measured with Apple M4.

```
keygen x 7,267 ops/sec @ 137μs/op
sign x 6,888 ops/sec @ 145μs/op
verify x 788 ops/sec @ 1ms/op
getSharedSecret x 654 ops/sec @ 1ms/op
recoverPublicKey x 766 ops/sec @ 1ms/op

signAsync x 4,353 ops/sec @ 229μs/op
verifyAsync x 773 ops/sec @ 1ms/op

Point.fromBytes x 13,322 ops/sec @ 75μs/op
```

## License

The MIT License (MIT)

Copyright (c) 2019 Paul Miller [(https://paulmillr.com)](https://paulmillr.com)

See LICENSE file.
