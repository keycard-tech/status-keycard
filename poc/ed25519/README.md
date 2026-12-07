# ed25519 probe applet

Settles by measurement what these cards can and cannot do for ed25519 and Curve25519, using nothing
but `im.status.keycard.math` and the standard runtime. No applet here links a vendor export directly;
where a measurement needed the platform's own crypto entry points, that probe lived outside this
repository and what it concluded is in `docs/ed25519.md` and in the wrapper.

`EdPocApplet` loads a SLIP-0010 master key, walks a hardened path, signs a 32-byte digest, and
derives the path public key three ways, which is the point of the thing:

- `Weierstrass25519` — the card's own EC engine through `im.status.keycard.math.CurveMath`, on a
curve birational to ed25519, with the map back to Edwards computed on card. 575 ms, the answer to
build.
- `Edwards25519` — double-and-add of the base point with nothing but
`im.status.keycard.math.BigNumberMath`. 11.4 s on a card engine, and the fallback for a card whose
math package is the software one — though on this card that fallback is nominal: about 13 minutes, and
its final inversion is a single 21 s command, past what a reader waits for (see the block wait below).
- the X25519 ladder, through `im.status.keycard.math.X25519`. ~370 ms for a path key, but it throws
the sign of x away, so the host needs a square root and a signature to choose between two candidates.

`Field25519`, the applet's own over `BigNumberMath`, holds the arithmetic the two derivation routes
share: the modulus, the inversion chain, the operand discipline. `probe.py` drives the applet over PC/SC
and checks every answer against the `cryptography` package, against the SLIP-0010 and RFC 8032 vectors,
and against the other two routes, so one implementation's mistake cannot agree with itself.

    ./build.sh      # javac + JavaCard converter; JAVA_HOME must point at a JDK 11
    ./deploy.sh     # gp --load and --create, then the probe (GP_JAR, KEYCARD_GP_MAC_KEY)
    python3 probe.py  # probe alone, card must be in a reader
    python3 probe_viewing.py  # the RAILGUN viewing path, checked against the engine's own functions

A reader stops waiting for a block long before the card stops working on it: on this ACR39U an 11.4 s
command answers and a 15 s one comes back `SCARD_E_NOT_TRANSACTED`, with the reader needing a
re-insertion. So `probe.py` sizes its batches from a measured operation instead of a fixed count,
keeps any single command under 8 s, and refuses the ones it predicts will not fit. The knobs:
`PROBE_WORK_BUDGET_MS` (how much card work to sit through, however chopped up), `PROBE_FORCE=1` (run
the single-command sections too, on a reader you trust), `PROBE_TIMEOUT` (seconds before the run says
it is stuck and quits instead of hanging; 0 turns it off), `PROBE_MATH=jcop|soft` (which build of
`im.status.keycard.math` the card holds, which the run then asserts rather than guesses) and
`PROBE_TRACE=1` (print each command before sending it, which is what names the one a wedge happens on).

Needs pyscard and `cryptography` (50.x used). `deploy.sh` passes the GP key on the command line, so
use a throwaway value on a shared machine.

The point multiplication needs a **card** build of `im.status.keycard.math`, which is where `CurveMath`
has something to delegate to — a point engine on a JCOP45, a point-returning key agreement on a JCOP4. The
software build shares the AID, the API and the export
file, runs modular arithmetic on an RSA engine, and answers `SW_FUNC_NOT_SUPPORTED` for the point
multiplication — which is what makes the applet fall back instead of failing to install, and that
path is tested: `INFO` reports the capability as absent, `B8` still derives, `BA` and `DA` answer
`6A81`.

On the JCOP4, which has neither module, `INFO` reports both an ed25519 and an X25519 anyway, because both
have a route through the point multiplication rather than through a module: 1.1 s for a signature and
1.1 s for a shared secret, against the JCOP45 module's 614 ms and 61 ms. Verification is the one
thing that route does not have, because it multiplies a point the caller supplies — which is where the
platform's behaviour on points outside the subgroup bites — so `DE` answers `6A81` there and the probe
reports it as absent rather than failed.

Build `im.status.keycard.math` in its own repository -- it is not part of this one -- for the card in the
reader: the JCOP45 variant, whose `CurveMath` reaches a point engine, the JCOP4 variant, whose gets the
multiplication out of a key agreement, or the software variant, whose refuses it. Then, from wherever that
build wrote its output:

    gp --delete A000000804000901; gp --delete A0000008040009   # this package imports math
    gp --delete A0000008040002                                 # Keycard's applets must go first
    gp --load <build>/javacard/im/status/keycard/math/javacard/math.cap

Load `math.cap`, not the hand-named copies of it that may be sitting next to it. Those names are
hand-made copies from an earlier round that no build regenerates, so they go stale silently — loading
one costs a `6A80` on the dependent package and a slow afternoon finding out why.

## Layout

- `src/` the probe applet: `EdPocApplet` and the three derivations plus `Field25519`. Package
  `im.status.keycard.edpoc`, AID `A0000008040009`, instance `A000000804000901` — its own package so it
  coexists with an already loaded `keycard-math`.
- `w255.py` the short Weierstrass curve ed25519 is birational to, derived and validated in software,
  with `--java` to emit the constants `Weierstrass25519` embeds and `public_key_from_point` for the
  host-side variant of the map. It also reads those constants back out of the Java file it generated
  them into, since a byte emitted on the wrong line is a wrong key and not an error. Run it on its
  own: 15 checks, no card.
- `InvertMod` modular inverse for a modulus that is not the field, by Fermat: Euclid's byte loop
  measured 16 s where the hardware reducer's exponentiation takes 0.58 s.
- `ref/railgun_view.cjs` the RAILGUN engine's own `getNoteBlindingKeys`, `unblindNoteKey` and
  `getSharedSymmetricKey`, reached through the installed package, and `vectors_viewing.json` what they
  said for the vectors `probe_viewing.py` sends. `cd ref && npm install && node railgun_view.cjs
  vectors 8 > vectors_viewing.json`.
- `build/` generated, ignored. Everything the build produces is under it.
- `../../keycard-math/`, which is `keycard-math/` at the repository root — the `.jar`, `.cap` and `.exp`
  committed there are the **software** build, so a clone compiles against something with nothing vendor
  about it. The measurements in `docs/ed25519.md` were taken with a card build loaded, as below.
- `build.sh` needs the JavaCard SDK at `sdks/jc310b43_kit` -- the upstream submodule, or wherever `JC_SDK`
  points -- and `JAVA_HOME` at a JDK 11; `-target 3.0.5` keeps the CAP loadable on these cards.
  `-exportpath` wants the export file reachable as a file under a directory, and `keycard-math/` keeps its
  `.exp` loose in the tree already, so that directory goes on the export path as is.
- `deploy.sh` uses `gp --create` for an already loaded package. `gp --install` fails on this card
  with `6985 Conditions of use not satisfied`.

## Commands

| INS | P1 | in | out |
| --- | --- | --- | --- |
| `A0` INFO | | | build results and what the card allocated |
| `B0` LOAD_SEED | | 16-64 byte BIP39 seed | master public key |
| `B1` SET_PATH | | path, big-endian uint32, hardened only | public key at that path |
| `B2` GET_PUBKEY | | | public key at the current path |
| `B4` SIGN | | 32-byte digest | public key, signature |
| `B6` DERIVE_PUBKEY | | | Montgomery u of the current path's point |
| `B8` DERIVE_PUBKEY_EDWARDS | | | current path's public key, derived on card by Edwards arithmetic |
| `BA` DERIVE_PUBKEY_W255 | | | current path's public key, through the point multiplication |
| `D0` FIELD | mul / add / sub / reduce | two 32-byte big-endian operands | the result, P2 times over |
| `D2` ED_MULT | | 32-byte clamped scalar | its public key, no SLIP-0010 involved |
| `DA` W255_PUBKEY | | 32-byte clamped scalar | the same key from the point multiplication |
| `D4` ED_STATE | start / more / finish | P1 = 0: 32-byte clamped scalar | doublings left, and the public key at P1 = 2 |
| `D8` W255_MULT | XY or PLAIN | 32-byte scalar | the point from a custom-parameter `KeyAgreement`, or where it failed |
| `DC` ED_SHIM_SIGN | | 32-byte seed then message | 64-byte RFC 8032 signature |
| `DE` ED_SHIM_VERIFY | | public key, signature, message | one byte |
| `E0` X25519 | secret / public | 32-byte secret and 32-byte peer, or just the secret, RFC 7748 order | shared secret, or the public value of the secret |
| `E2` ED_DECODE | | 32-byte ed25519 point encoding | its coordinates, x then y, big-endian |
| `E4` SCALAR_INVERT | | 32-byte scalar, big-endian | its inverse mod n |
| `E6` ED_MULT_POINT | | point encoding then 32-byte scalar, big-endian | the product, encoded again |
| `E8` NOTE_KEY | | blinded point, shared random, sender random | `unblindNoteKey` |
| `EA` SHARED_KEY | | private viewing key, blinded point | `getSharedSymmetricKey` |
| `EC` ED_ADD | | P then Q encodings, then n in P2, then nothing | the accumulator `P + nQ`, encoded |
| `EE` ED_COMBO | | point, scalar, point, scalar, scalars big-endian | `[a]P + [b]Q`, encoded |
| `F8` MEM | | | free transient and persistent memory in this applet |

`D0` is how a field operation gets timed without the APDU round trip dominating — a single operation
in one command measures 17 to 35 ms of round trip and setup on top of the arithmetic itself, which is
why the batch exists. Its `reduce` is the one operation whose second operand is a modulus rather than
an operand, which puts a modulus at a non-zero offset: that is how the software reducer's habit of
reading its modulus from byte 0 whatever offset it was handed got caught, and the check is in
`probe.py` for both builds of the math package. `D4` exists because one whole Edwards multiplication is
11 s on a card engine: the accumulator stays on the card between commands, so the loop can be
advanced in pieces no longer than a reader will wait for — though the inversion at the end is one
command regardless, so this only helps a card whose arithmetic is fast enough to fit it. Both the
`D2`/`D4` scalars and the ones `probe.py` picks have bit 254 set, which the loop needs: that bit is the
accumulator's implicit leading one, so a scalar without it computes a different point. `D8` is the
attempt to get a public key out of the standard hardware API, and it is negative: the only one that
would multiply on a hand-written curve, `ALG_EC_SVDP_DH_PLAIN_XY`, fails at `init()` — which is why the
route that works goes through `CurveMath`.

`B8` against `BA`, and `D2` against `DA`, are the same function computed by unrelated code on the
same card, so `probe.py` can check one with the other rather than trusting software alone, and `B6`
puts the Montgomery ladder's answer next to both. Signing goes through
`im.status.keycard.math.Ed25519` and is checked against `cryptography`. `INFO` bytes 3 and 4
say whether the ed25519 and X25519 wrappers built at install. On a card running the software math
package neither does and the three commands that need them answer `6A81`; say which build is loaded
with `PROBE_MATH=jcop|soft` (default `jcop`) and the run checks that the card agrees, since nothing on
the card distinguishes the two packages.

## The route that works

The engine takes domain parameters from the caller and multiplies on them, so the work is: reduce the
clamped scalar mod the group order, multiply `phi(B)` by it, map the result back to Edwards, which
costs two divisions and therefore one Fermat inversion (both denominators inverted together). 575 ms
per key, exact including the sign of x, and nothing for the host to compute.

The wrapper is a pass-through and holds nothing but the `ECPublicKey`: points go in and out as ANSI
X9.62 uncompressed (`04 || x || y`), which is the encoding `javacard.security.ECPublicKey.getW` and
`setW` already speak, so there is no form to convert to and no scratch buffer to convert through.

Two measurements worth keeping:

- The inversion is an addition chain for `p-2 = (2^250 - 1) 2^5 + 11`: 257 squarings and 14
  multiplications. A plain square-and-multiply over the same exponent is 506 operations and costs
  1.02 s instead of 0.58 s, so the chain is not decoration.
- The eleven saved powers must live in a **transient** array. The same chain over a persistent array
  measured 2.4x slower, because every intermediate is then a write to Flash. Which is the general
  rule for this card: scratch that is rewritten every command never goes on the persistent heap —
  only what is written once and read many, which here is the key object holding the domain parameters.

Failures from the crypto package come back as `0x6580 | CryptoException reason`, so a `6582` is the
module's `UNINITIALIZED_KEY` and not something the applet made up. The map to Edwards is undefined at
the identity and the 2-torsion, so a scalar that reduces to zero answers `6594` rather than a key.

Findings and what they mean for the applet: [../../docs/ed25519.md](../../docs/ed25519.md).
