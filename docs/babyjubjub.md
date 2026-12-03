# Baby Jubjub and Semaphore on Keycard

Working proof of concept in [`poc/babyjubjub`](../poc/babyjubjub), measured on the same JCOP 4 card as
[ed25519](ed25519.md). The card performs Semaphore's EdDSA over Baby Jubjub — circomlib's
`signPoseidon`, the scheme Semaphore's identity is built on — end to end in **8.8 s in one command**,
and the signatures verify against a reference that itself verifies circomlib's own signatures. 7.7 s
of that 8.8 s is a single Poseidon hash over six field elements. A laptop does the same hash in 4 ms.

## Verdict

The card has the curve, the hash and the arithmetic. What the engine gives: Baby Jubjub's
short-Weierstrass image is accepted as domain parameters over a 254-bit field with arbitrary `a` and
`b` and cofactor 8, so a Semaphore point multiplication is one native multiplication of 56 ms.
Everything else is field arithmetic through `BigNumberMath`, at about 1.6 ms an operation, and the
scheme's cost is dominated by Poseidon: Semaphore's challenge is 2 772 multiplications.

| route | card time | host code | verdict |
| --- | --- | --- | --- |
| **everything on card**, one command | **8.8 s** | none | what the PoC does; verifies against the reference |
| challenge hash on the host | ~0.12 s | Poseidon-6, ~10 lines | recovers the secret scalar if a nonce is ever answered twice |
| the hash on card, in several commands | 7.7 s + transport | none | the state has to survive deselect, and it is still 7.7 s |

The second row is the tempting one and the trap is arithmetic rather than subtle. If the host supplies
the challenge, the card answers `S = r + c·s` for a `c` it did not compute. Two answers with the same
nonce and different challenges give `S₁ − S₂ = (c₁ − c₂)·s`, so `s = (S₁ − S₂)/(c₁ − c₂)`. Semaphore's
nonce is `blake512(prune[32..64] ‖ msg)`, a function of the message, so a host that asks about the
same message twice gets exactly that — and a secret scalar buys every identity in the tree. A card
that hands out `S` must compute `c` itself, or draw a fresh nonce for every answer, which is no longer
Semaphore's scheme. The PoC computes `c` on card, and 87% of the time is that decision.

RAILGUN's spend authorisation is the same scheme: its engine calls circomlib's `signPoseidon` over
`poseidon([merkleRoot, boundParamsHash, ...nullifiers, ...commitmentsOut])`. The card's answer is
identical to what RAILGUN's own fork of circomlibjs produces, and that fork's verifier accepts the
card's signatures, including over a message built the way a transaction's is. Where the two protocols
differ is the width of the message hash and where the scalar comes from, neither of which changes the
arithmetic above.

## The curve the engine accepts

Baby Jubjub as ERC-2494 defines it: `p = 21888…617`, `l = 2736…041`, cofactor 8, `A = 168700`,
`D = 168696`. The twisted Edwards curve is birational to the Montgomery form and both map to the
short Weierstrass image `y² = x³ + ax² + x` the card's engine speaks, and `poc/babyjubjub/bjj.py`
checks those maps point by point as well as ERC-2494's own published addition, doubling and
base-point vectors.

What the card adds to that picture:

- **The generator has order `l`, not `8l`.** Semaphore's `Base8` is the cofactor-cleared point, which
  is what the engine is given, so scalars are taken mod `l` and the cofactor never appears in a scalar
  — it appears in the verification equation instead, as `S·B = R + (8c)·A`: the public key carries the
  `>>3` of the secret and the response does not.
- **The engine insists on a reduced scalar.** A scalar of exactly `l`, or of zero, comes back `6F00`
  rather than the identity; a scalar of the right byte length but `≥ l` is refused too. So reduction
  is applet work, and `FieldR.reduce` (one `modRed`) is what does it — measured correct for `l + 7`
  and `2l + 9`.
- **Edwards coordinates cost an inversion.** The challenge is defined over Edwards coordinates while
  the engine works in Weierstrass ones, so a signature pays the map twice: 513 ms each. A signer that
  could take the challenge in Weierstrass coordinates would save a second of the 8.8 — and would not
  be Semaphore.

## Measured on this card

| Operation | Time |
| --- | --- |
| one native multiplication on the Baby Jubjub image | 56 ms |
| the same plus the map to Edwards coordinates | 565 ms |
| Poseidon t=6, Semaphore's challenge, on card | 7.68 s |
| Poseidon t=3, two inputs: a nullifier, a commitment, one Merkle level | 2.14 s |
| 16 t=3 hashes in one command — the arithmetic of a RAILGUN inclusion proof, not its tree logic | 33.8 s |
| Poseidon t=6 in Python on a laptop | 4 ms |
| `SIGN`: two multiplications, two maps, one hash, three scalar operations | 8.78 s |
| `SIGN_MSG`: the same with `s` and `r` derived on card from the stored identity | 10.70 s |
| `IDENTITY` with P1 = 2: the identity's public key, BLAKE plus one multiplication | 1.48 s |
| the same `SIGN` minus its hash, which is what the four arithmetic steps and two maps cost | 1.10 s |
| upload of the 14 208-byte round-constant table, once, not per session | 4.3 s |

4 812 field operations — 2 772 multiplications and 2 040 additions, counted by
`python3 poseidon.py --ops` — run in 7.68 s, so a field operation in this shape costs about 1.6 ms.
The ed25519 measurements put `modMul` at 1.93 ms and `modAdd` at 1.70 ms over `2^255−19`, so the hash
is paying roughly the arithmetic it should and there is nothing structural left to remove from it:
of the 2 772 multiplications, 2 448 are the MDS product (68 rounds × 6 × 6) and 324 the S-box.
Circomlib also ships a sparse-matrix form of the same permutation that is much cheaper per round; this
is deliberately the reference form, the one whose outputs were checked against the published circomlib
values, so that an optimisation has something to be checked against.

8.8 s in one command is fine, and longer than that is too: `APDU.waitExtension()` called every eight
rounds of the hash keeps the reader waiting, and four hashes in one command — **30.4 s** — came back
correct on this ACS reader. Without it, commands in the 11-15 s range have taken the reader down
(`SCARD_E_NOT_TRANSACTED`, physical re-insertion required). So the wait, not the reader, is the limit:
an applet that intends to be slow has to say so, once per second of work.

## Which card API the two halves need

The hash and the point multiply are different dependencies, and the wrapper package makes the split
visible. `BigNumberMath` — four modular operations — is available wherever the package is. `CurveMath`,
the curve multiplication, needs a point arithmetic of some kind from the platform; where there is none,
the package's `CurveMath` is the variant whose constructor throws `SW_FUNC_NOT_SUPPORTED`, which
is a runtime answer rather than a link failure and can be handled by the applet and by a host.

Measured rather than inferred: with the **software** math package on the card, the probe
answered Poseidon t=6 correctly on three vectors (7.62 s each) and on four hashes in one 30.3 s command,
while `PUBKEY` and `SIGN` answered `6A81`. So the hash needs nothing that package lacks, and the Baby
Jubjub multiplication is the half that has to come from somewhere. Without a point arithmetic it is
double-and-add over `modMul` and `modAdd` — the shape measured for ed25519 at 11.6 s — which makes a slow
signature rather than an impossible one, now that a command can hold a reader for 30 s. `INS INFO`
reports the two halves separately, so a host can tell which one a card lacks.

That is API level, not silicon, and both builds have now been measured on their own hardware. The second
card is a JCOP 4 on SCP02 with 3DES keys, whose build is the JCOP4 one: `the four modular operations` —
the four modular operations — and nothing else. No `a point engine`, no ed25519 or X25519 module, no
`Signature.ALG_HMAC_SHA_512`. Every probe here passes on it with the applet CAPs unchanged — 20/20 curve,
12/12 RAILGUN, 11/11 t=3, 51/51 BLAKE, 36/36 identity — because `CurveMath` built for that target gets
its multiplication out of a key agreement: the scalar goes into an `ECPrivateKey` carrying the caller's
explicit parameters, the point is handed over as the peer's public value, and
`a point-returning key agreement` answers both coordinates rather than the digest of one that a DH
secret is made of. The platform is asked to agree a key on a curve it has never heard of, which is all
the JCOP45 build asks of it too.

| | JCOP45 card | JCOP4 card |
| --- | --- | --- |
| one multiplication on the Baby Jubjub image | 56 ms | 153 ms |
| the same plus the map to Edwards coordinates | 565 ms | 660 ms |
| Poseidon t=6 | 7.68 s | 6.77 s |
| `SIGN` | 8.78 s | 7.96 s |
| `SIGN_MSG` | 10.70 s | 9.97 s |
| `IDENTITY` with P1 = 2 | 1.48 s | 1.45 s |
| BLAKE-512, one block | 0.88 s | 0.95 s |

The older card is the faster signer, which is worth pausing on: its multiplication costs 2.7x what the
newer one's costs and arrives through a key agreement instead of a curve engine, but its modular
arithmetic is quicker — the hash, which is nothing but modular arithmetic, is 12% faster — and the hash
is nine tenths of a Semaphore signature. Bitwise work goes the other way, 8% slower per BLAKE block.
Deriving `s` and the nonce on the card costs the same 2.0 s on both, which is what it should be: BLAKE
of 32 bytes twice, measured at 1 271 ms on the newer card and 2 018 ms on the older one in the same
command as the signature it feeds.

A card with neither a curve engine nor a point-returning key agreement still signs, just slowly: a probe
build of the applet that replaced `CurveMath` with double-and-add in extended Edwards coordinates — the
shape the ed25519 side measures at 11.6 s — took 11.7 s for one Baby Jubjub multiplication and answered
bit-identically to the engine, 20.0 s for `SIGN_MSG` once the identity's point is cached at load time and
30.9 s if it is recomputed every signature, which is past what this reader waits for. That build is not
what ships; the number is here because it sets the floor for a card that has only `BigNumberMath`, and
because caching one public key per identity is what keeps such a card inside the reader's patience.

The `keycard-math.jar` and `.cap` committed in this repository are the **software** build, because that
is the one with nothing vendor about it: it compiles and installs anywhere and answers
`SW_FUNC_NOT_SUPPORTED` where `CurveMath` would otherwise be called. Every number here was measured with
the build for these cards loaded instead, which is what the Status cards run — so a clone that installs
only the software package gets `6A81` from `PUBKEY` and `SIGN` and correct answers from the hash.
`INS INFO` says which halves the card in the reader has.

## BLAKE-512, on the card too

An identity is BLAKE-512 of the private key: `s = prune(blake512(prv))[0..32]`, and the nonce is
`blake512(blake512(prv)[32..64] ‖ le(msg)) mod l`. `MessageDigest` stops at SHA and RIPEMD, and the plan
had been to leave that on the host and derive something else instead. That would have meant the card
could never hold a Semaphore identity without the host holding the key, so it is on the card: **0.88 s a
block**, which is about a second for the two hashes an identity needs, against the 8.7 s of the signature
they feed. `probe_blake.py` compares it with `blake512.py` at every length that changes the padding — the
final block changes shape at 111 and 112 bytes, and a message whose length is an exact multiple of the
block gets a padding block of its own carrying no counter — and then compares the derived scalar, the
public key and the nonce with what RAILGUN's fork computes.

Writing it produced the `0x6A80` story of this whole project three times over, because a hash has a great
many constants and none of them are checked until the digest is wrong: BLAKE-512 rotates by 32, 25, 16 and
11 (24 and 63 are BLAKE-2b's); it is BLAKE-1, so π's digits are mixed into the message words as
`m[σ[2i]] ^ u[σ[2i+1]]` and `v8..v15` are π rather than SHA's IV; and the padding ends with a **second
`1` bit** after the length. `blake512.py` is the specification and is checked against the same Oracle hash
the signer uses.

What the card actually charges for 64-bit words came out of `bench_blake.py`, which times one primitive
`N` times inside one APDU (`INS FB`) rather than guessing. Quote it in ratios, not milliseconds: one op
(`copy 8 native`) measured 0.15 ms in one run and 0.29 ms in another an hour later, at the same iteration
count and the same build, while its neighbours were within a percent of themselves. Some of what the
absolute number depends on is not visible from here. The ratios came back every time.

| relative cost of one operation | measured |
| --- | --- |
| int or short arithmetic on locals | below the timer's resolution, both runs |
| one array cell touched (hand-rolled 8-byte copy ÷ 16 cells) | tens of microseconds |
| a word add: eight bytes over four shorts | 1.6 to 2.1 times dearer |
| a word's add, xor and rotate: in an array over in the frame | about 3 times dearer |
| an 8-byte copy: byte loop over `Util.arrayCopyNonAtomic` | 4 to 7 times dearer |

Arithmetic is free; memory is the cost. Everything measured costs what it costs in array cells touched, so
a 64-bit word is four shorts, and a word's arithmetic happens in locals held across the operation and is
stored back once. That inverts the usual instinct to pack into wide types and unroll: **minimise traffic,
not instruction count**. It also says why a whole BLAKE round sits in one method with `a b c d` in locals
rather than in a `short[]`, and why `Util.arrayCopyNonAtomic` is worth writing.

Three rules about this compiler came out of it, each worth more than the number next to it:

- The converter **narrows an `int` sum it believes is narrow**, so reading a carry out of the sign of
  `(a ^ BIAS) + (b ^ BIAS)` reports a carry for `1 + 1`. Unsigned overflow has to be a biased *compare*:
  `(short)(sum ^ BIAS) < (short)(a ^ BIAS)`. The host emulator runs such a sum correctly, so the bug
  appears only on the card.
- `short >>> n` **does promote to int**: shifting `0xFFFF...` right by 8 leaked sign bits into the result,
  which is why the rotations mask after shifting (`(x >>> 8) & 0xFF`) rather than before.
- `java.lang.Short` does not exist here; `-32768` is the bias.

And one about memory that is easy to miss: BLAKE's state and schedule are 344 bytes of transient, and
asking for them `CLEAR_ON_RESET` made **install itself fail with `6F00`** — the transient-reset pool was
gone, as the ed25519 probe's `INS MEM` already said (247 bytes left, of which this needed 344). Nothing in
a hash outlives the command that used it, so `CLEAR_ON_DESELECT` is both the fix and the right thing.

## The scalar and the nonce, derived inside

`INS IDENTITY` takes the 32-byte Semaphore private key once, `INS SIGN_MSG` takes the message, and the
card produces the signature: `s = int_le(prune(blake512(prv)[0..32]))` and
`r = int_le(blake512(blake512(prv)[32..64] ‖ le(msg))) mod l`, the same two hashes the signer computes, for
two blocks — **2.0 s** on top of the 8.7 s. `IDENTITY` with P1 = 2 answers the point that goes with the
key, which the host cannot compute for itself and which nothing else in the exchange reveals. Wiping the
identity closes the command again, with `6985`.

Two traps in that, both worth more than the code that fixed them:

- **The nonce reads the whole 64-byte digest little-endian**, which is a number the modular engine cannot
  reduce in one go — its operands are 32 bytes. Split it at 2^256: reduce each half, then
  `lo + (2^256 mod l) · hi`. Taking the first 32 bytes instead gives a scalar that is wrong and
  *entirely self-consistent*: `A`, `R`, `c` and `S` agree with each other, and the RAILGUN fork's
  `verifyPoseidon` **accepts** the result, because it is a correct signature for a different key. No check
  inside a signature can tell you that the key is not the one the identity implies; the comparison that
  catches it is the card's own public key against the host's, which is why `probe_identity.py` starts
  there.
- `prune` is defined on the little-endian array, so in a big-endian copy circomlib's byte 0 is the **last**
  byte and its byte 31 the first. And clearing the three low bits cannot change `s >> 3` — the public key
  is the same with or without it — so a prune that sets bit 254 on one identity and finds it already set
  on another fails on one key and passes on the next. That is how the host side of this probe was wrong
  first, and it looked like the card disagreeing about one identity out of two.

## Why this is a package of its own, and where the table lives

`INS MEM` on the ed25519 probe reports what its own applet has left: **247 bytes of transient-reset
heap, 240 of transient-deselect**, and 32 767 bytes of persistent — the largest number a `short` can
say, which is the honest resolution of that figure: the transient pool here is measured in hundreds of
bytes and the persistent one is not measurable from the applet. The two Poseidon tables are 14 208 and
6 528 bytes, so they go to persistent memory, where they work, and the probe gets its own package —
`im.status.keycard.bjjpoc`, AID `A000000804000B` — the same reason the ed25519 probe has a package of its own.

Allocating it at install is not an option: a transient allocation that fails during install does not
reliably reach a `catch` in `install()`. One build answered a marker thrown from its own handler,
another answered `6F00` before the handler ran and the applet did not exist afterwards. The table is
therefore allocated by the first `CONSTS` command and that width's hash refuses with `6985` until its
whole table has arrived. Because the arrays are persistent, the upload is provisioning: 4.3 s for the
t=6 table, once, and a table is still there after deselect, with `P1 = 1` on `CONSTS` to start over.
Both widths live at the same time, which `probe_t3.py` checks by re-hashing t=6 after loading t=3.

| INS | P1 | in | out |
| --- | --- | --- | --- |
| `A0` INFO | | | version, whether the curve and each width were built, whether the t=6 table is loaded, free memory |
| `A2` MEM | | | free transient-reset, transient-deselect, persistent |
| `F2` CONSTS | 1 restarts, P2 the state width | a piece of that width's table | |
| `F4` POSEIDON | P1 repeats if nonzero, P2 the state width | (P2−1) × 32 bytes | the hash |
| `F0` PUBKEY | 1 appends Edwards | 32-byte scalar | `04‖X‖Y`, then `x‖y` |
| `F6` SIGN | | secret scalar ‖ nonce ‖ message | `Rx‖Ry‖Ax‖Ay‖c‖S`, 192 bytes |
| `F7` IDENTITY | 1 stores the key, 2 answers its public key, 0 wipes it | 32-byte Semaphore private key | P1 2: `Ax‖Ay` |
| `F8` DIGEST | | up to 190 bytes | the 64-byte BLAKE-512 digest |
| `F9` DIGEST_BLOCK | | one 128-byte block ‖ 2-byte counter | the compression of that block from the IV |
| `FA` SIGN_MSG | | 32-byte message | the same 192 bytes as SIGN, from the stored identity |
| `FB` BENCH | the primitive | repeat count | its checksum |

`SIGN` takes the secret scalar and the nonce as inputs, which is a probe's convenience and not a
design: it is what lets the probe check the card's answer against `semaphore.py`. The message is
reduced into `F_r` as circomlib reduces its hash inputs — not mod `l`, which is four bits smaller and
differs for any message above about 2^251; the probe signs a 253-bit message for exactly that reason.

## Verifying the hash on card

The circuit signs nothing: `joinsplit.circom` takes `merkleRoot`, `boundParamsHash`,
`nullifiers[nInputs]` and `commitmentsOut[nOutputs]` as public signals, hashes them with
`Poseidon(nInputs + nOutputs + 2)` and verifies an EdDSA-Poseidon signature over the result. The obvious
card-side improvement is to be handed the public inputs instead of the hash, recompute it, and thereby
refuse a host that described the transaction wrongly. It does not work, and it is worth writing down why
because it looks like a defence.

The host that would lie about the hash is the same host that chooses the public inputs. A card handed
`merkleRoot`, `boundParamsHash`, nullifiers and commitments re-hashes exactly what the liar assembled, and
signs it with a straight face. Recomputation cannot detect a wrong transaction because "wrong" is what the
user meant, and the user's intent is not in any of those fields. What it detects is a wallet whose hash
construction disagrees with its own inputs — a real class of bug, and a version-skew guard between engine
and circuit — which is a correctness check that the probe does better by comparing against the RAILGUN
fork's own signer rather than against the card.

What enforces a RAILGUN transaction is the circuit and the chain: a nullifier that has been seen before is
rejected, a note that is not under the published root does not satisfy the proof, and a spend whose note
keys do not derive from the spending key's `pkD` does not verify. A dishonest host cannot cheat that. It
can only cheat the user, and only by getting the user to approve something — which is the same exposure
every RAILGUN client has with its own UI, and no amount of card arithmetic closes it, because the card has
no screen and whatever it could display arrives over the interface it is being asked to trust.

So the card's contribution is the two things only it can decide: the spending key never leaves, and the
signature needs a verified PIN on an authenticated secure channel, which fixes *who may ask*. Within that,
the one arithmetic rule that actually protects the key is about the **challenge**, not the message hash:
`S` must never be answered for a `c` the host supplies, because `S₁ − S₂ = (c₁ − c₂)·s` and Semaphore's
nonce is a function of the message, so two answers about one message hand out the scalar. That rule is
what the 7.7 s of on-card Poseidon buys, and it stays.

## The viewing path

A RAILGUN note is addressed with ed25519, not Baby Jubjub, and the viewing key is the one thing in the
scheme that is meant to be shareable. `keys-utils.ts` in the engine is short enough to read whole, and
three of its functions are the arithmetic a card holding a viewing key would have to do:

```
getNoteBlindingKeys    Point.fromHex(pk).multiply(b)              b = SHA-512(sharedRandom ^ senderRandom) mod n
unblindNoteKey         multiply by utils.invert(b, CURVE.n)
getSharedSymmetricKey  multiply by the private scalar, then SHA-256 the point
                       the private scalar = SHA-512(key)[0..31] clamped little-endian, mod n
```

The multiplication is an Edwards one in all three: `Point.fromHex(...).multiply(...)` on the JS path,
and the WASM path (`@railgun-community/curve25519-scalarmult-wasm`) refuses an input with an "invalid y
coordinate", which is an ed25519 decompression error. It is worth being explicit, because the private
scalar is derived with exactly the clamp `X25519.setPrivate` applies and the same SHA-512 `Ed25519.sign`
applies, and from there it is tempting to conclude the ladder is the operation. It is not: the ladder
multiplies a Montgomery u and returns one, with the sign of x thrown away, and this path needs the sign
kept — it takes 32 bytes naming an Edwards point and returns 32 bytes naming another. `CURVE.n` and
`CURVE.l` in noble are the same number, so there is one scalar modulus, `n`.

What that needed, which the card did not have:

- **Decoding a point.** `x² = (y² − 1)/(dy² + 1)`, then a square root, then the parity the sign bit
  selects between. The root is `a^((p+3)/8)` with one correction multiply by `sqrt(−1)` — the exponent is
  `2(2^251 − 1)`, so it rides the chain the inversions already walk (`Field25519.sqrt`).
- **Multiplying a point that is not the generator.** Not new arithmetic: `CurveMath.pointMultiply` takes
  the point as an argument — that is how X25519 multiplies peers — and the isogeny carries the scalar
  across, `[k]φ(P) = φ([k]P)`, so `Weierstrass25519.decode` plus `multiplyDecoded` is the platform
  multiply with an ed25519 encoding on each side. Point addition is not needed by either function here,
  but it is now implemented anyway, in Jacobian coordinates on the Weierstrass image, for the sums a
  spend signature is made of
  ([sums of products](ed25519.md#sums-of-products)); doing it the obvious way, in the coordinates the
  coins use, costs one inversion per product summed.
- **Inverting mod `n`.** Fermat, `a^(n−2)`, walked as 252 squarings and 72 multiplications. It is worth
  recording which alternative lost: binary extended Euclid does no modular multiplication at all —
  compares, shifts and subtracts on 32 bytes — which looks like the cheap option on a card with a
  hardware reducer, and measured **16.4 s** against the **579 ms** the exponentiation takes. The reducer
  does a whole 256-bit product in one call; the loop does four arrays' worth of bytes per round for
  seven hundred rounds. `n − 2` has 73 ones in 253 bits, roughly half what a number that size has by
  accident, which is presumably why inverting this order this way is affordable at all.

Measured on the JCOP4 (JCOP4), against the engine's own functions rather than against a reimplementation:

| | median | what happens in it |
| --- | --- | --- |
| decode a point | **1.82 s** | three inversions and a square root |
| invert mod `n` | **579 ms** | 324 modular multiplications |
| `[b]P`, encode again | **2.29 s** | the decode above, then the platform multiply and the map back for 470 ms |
| `unblindNoteKey` | **2.88 s** | decode, SHA-512, the inversion, multiply, encode |
| `getSharedSymmetricKey` | **2.30 s** | SHA-512, clamp, decode, multiply, SHA-256 |

`probe_viewing.py` — **55/55**, and the ed25519 probe still passes 75/75, which matters because the
inversion chain and the map back were rewritten under it. Its vectors come from the engine itself
(`ref/railgun_view.cjs`, frozen in `ref/vectors_viewing.json`), so a change in RAILGUN's derivation fails
here instead of producing a card that agrees with itself. The refusals are part of the contract: a y with
no x on the curve is `6596`, the identity — which the map has no image for — is `6595`, the identity
asking for the odd root is `6596`, a scalar that is a multiple of the order is `6594`, zero and the order
itself are `6597` for the inversion. A decode that invented a point for bytes that name none would put a
wrong key into AES-GCM downstream, where the only symptom is a note that never decrypts.

So a card can hold a RAILGUN viewing key and do the arithmetic of one note. What it cannot be is the
scanner: 2.3 s per candidate note is 38 minutes per thousand, and scanning is what a viewing key is for —
the host has the encrypted history and the card has 32 bytes. The shape that fits is the one `SIGN_MSG`
established for spending: the host proposes a note, the card turns it into a shared key, and the AES-GCM
open either succeeds on the host or does not. Nothing about the transaction becomes visible to the card in
the process, which is consistent with the section above: the card decides *whether to compute*, not what
is true.

All of it lives in the probe rather than in `im.status.keycard.math`. The two builds of that package emit
a byte-identical `.exp`, which is what lets one applet binary link on either card, and a new public method
breaks that until the other build — and the soft package — has the same signature. The three primitives
are one `Ed25519.decode`/`Ed25519.multiply`/`Math25519.invertModN` and are worth promoting when something
ships that uses them. On the JCOP45 card the multiply in the middle is the a point engine-backed wrapper, which
cost 56 ms against this card's 153 ms for Baby Jubjub, so what would be left there is the two
exponentiations — the viewing path itself has not been re-run on that card, which is not in the reader.
What this cost in the applet's budget is 272 bytes of deselect clearing transient, leaving 1072 free.

## What a wallet would still need

- **A place for the key that is more than an array.** `FA SIGN_MSG` takes the message alone: the card
  holds the 32-byte `prv` from one `IDENTITY` command, derives `s` and the nonce itself, and answers a
  signature the RAILGUN fork accepts — 10.7 s against the 8.7 s of the same signature with the scalars
  handed in. On this probe the key lives in a plain persistent array that no command reads out; a wallet
  would keep it in a file with an access condition, and the `prv` itself would arrive from the
  HMAC-SHA512 ratchet off the BIP39 seed rather than over the interface.
- **The Merkle root.** A signature over notes is only useful with an inclusion proof, and RAILGUN's tree
  is 16 deep, so checking that the notes a signature spends are really under the root the host claims is
  16 t=3 hashes: **33.8 s measured** for the 16 hashes in one command, for one input note, plus a few
  hundred bytes of tree walk. It is possible and it is not worth it, for the reason given under
  [verifying the hash on card](#verifying-the-hash-on-card): the host supplies the path and the root too,
  so the card would be re-deriving an answer it cannot compare with anything. The circuit checks
  inclusion against the published root and the chain rejects the proof if it does not hold.
- **A place to keep the identity.** A Semaphore identity is not a BIP32 key and does not derive, though
  RAILGUN's does: `m/44'/1984'/0'/0'/i'` off the BIP39 seed, through HMAC-SHA512, which the card has. The
  `prv` that ratchet produces is what BLAKE then turns into `s`, so the whole chain fits on the card.

Signing is the cheap half of what Semaphore needs. Verification on card would be two more
multiplications and one more hash, 7.8 s, and nothing in the wallet's threat model wants it.

## Next

The target moved from Semaphore to RAILGUN, whose spend authorisation is the same `signPoseidon`: the
engine signs `poseidon([merkleRoot, boundParamsHash, ...nullifiers, ...commitmentsOut])` with
`@railgun-community/circomlibjs`, and its identity is a hardened `HMAC-SHA512` ratchet off the BIP39
seed — `m/44'/1984'/0'/0'/i'` for spending, `m/420'/1984'/0'/0'/i'` for viewing, master keyed
`"babyjubjub seed"` — whose leaf is the `prv`. SHA-512 is in Java Card, so the scalar stops being a
BLAKE-512 problem; `prune(blake512(prv))` and the nonce still are. The card produces exactly what that
fork produces, and its verifier accepts the card's signatures (`probe_railgun.py`), including over a
message built as a transaction's is; t=3 is on the card beside t=6 (`probe_t3.py`).

1. Rejected: recomputing the transaction's message hash on the card, so that it could refuse a host that
   described the transaction wrongly. See [verifying the hash on card](#verifying-the-hash-on-card).
2. Done, in the probe: the viewing half is Ed25519, with notes sealed in AES-256-GCM under a shared key,
   and blinding that multiplies arbitrary points and inverts scalars mod `n`. What that needed beyond RFC
   8032 and X25519 is in [the viewing path](#the-viewing-path), measured against the engine itself.
   Promoting it into the math package is the open half, and AES-GCM is already in `KeycardApplet`.
3. **Point addition on BabyJubjub.** It exists for ed25519 — 24-27 ms per addition, and `[a]P + [b]Q` for
   4.19 s of decodes and encodes ([sums of products](ed25519.md#sums-of-products)) — over `F_p`. The same
   code with the modulus swapped for `r` would let the card check a Semaphore or RAILGUN bJJ signature
   (`R + 8cA`) and verify a point the host supplied, which is the one verification the card can do with
   hashes it already has: Poseidon is on the card and so is SHA-256.
4. The multiply on the build of the math package for platforms with no native curve multiplication — item 5 of
   [ed25519](ed25519.md#next).

## Checks

Nothing here is checked against the card alone. The card's answers are compared with Python, the
Python is compared with circomlib, and circomlib's own output is read from
`ref/vectors.json`, written by circomlibjs itself (`node ref/gen_vectors.cjs`, with `NODE_PATH` set to
`ref/node/node_modules`).

| | checks |
| --- | --- |
| `bjj.py` | 33 — ERC-2494 parameters and vectors, Edwards ↔ Montgomery ↔ Weierstrass, and the Weierstrass multiplication agreeing with the Edwards one |
| `poseidon.py` | 8 — circomlib's published values for t=3, 5, 7, 17, and the same file circomlibjs wrote |
| `semaphore.py` | 21 — recomputes circomlib's identity commitments and verifies circomlib's own signatures |
| `probe_bjj.py` | 20, on the card — the engine accepts the curve, the generator, the multiply, the Edwards map, and refuses scalars `≥ l` |
| `probe_sign.py` | 16, on the card — the hash against `poseidon.py`, the derived public key and the challenge and the verification equation against `semaphore.py` |
| `probe_railgun.py` | 12, on the card — `R8`, `S` and the public key identical to what RAILGUN's own circomlibjs fork produces, and that fork's `verifyPoseidon` accepting the card's signature |
| `probe_t3.py` | 11, on the card — t=3 against `poseidon.py`, both tables resident at once, and the cost of a 16-level path |
| `probe_identity.py` | 36, on the card — `R8`, `S` and the public key identical to RAILGUN's fork with only the message sent, both verifiers accepting, the nonce reproducible, and `6985` before the identity is loaded and after it is wiped |
| `probe_blake.py` | 51, on the card — BLAKE-512 at every length that changes the padding, the compression function on its own, and the derived `s`, public key and nonce against RAILGUN's fork |
| `bench_blake.py` | primitive prices, not assertions: memory versus arithmetic, frame versus array, native copy versus loop |

## Reproducing

```sh
cd poc/babyjubjub
python3 bjj.py && python3 poseidon.py && python3 semaphore.py    # no card needed
python3 poseidon.py --ops                                        # the operation counts
python3 gen_poseidon_java.py                                     # one class and one table per width
npm install --prefix ref/node @railgun-community/circomlibjs     # only for probe_railgun.py
cd card && ./build.sh && cd ..                              # JAVA_HOME at a JDK 11
gp --load card/build/im/status/keycard/bjjpoc/javacard/bjjpoc.cap
gp --create A000000804000B01 --applet A000000804000B01 --package A000000804000B
python3 probe_sign.py                                            # uploads the t=6 table if it is missing
python3 probe_t3.py                                              # uploads both, and times a Merkle path
python3 probe_railgun.py                                         # against RAILGUN's own signer
python3 probe_bjj.py                                             # the curve: what the engine makes of it
python3 probe_blake.py                                           # needs blake-hash for its own self-test
python3 probe_identity.py                                        # the message in, the signature out, the scalar nowhere
python3 bench_blake.py 400                                       # what each primitive costs
```

The card needs `im.status.keycard.math` built for `jcop45` or for `jcop4`, either of which supplies the
point multiplication — the first from a curve engine, the second out of a key agreement, as measured
above. Poseidon at both widths runs on any of the three builds, the software one included.

The `ref/` directory holds the reference material this work was checked against: circomlib and
circomlibjs sources, Semaphore's TypeScript identity code, `vectors.json`, and the RAILGUN packages
`npm` installs. `node/` and `card/build/` are generated.
