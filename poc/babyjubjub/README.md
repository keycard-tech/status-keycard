# Baby Jubjub on the card

What the card can and cannot do about Semaphore's and RAILGUN's signatures, with the numbers:
**[docs/babyjubjub.md](../../docs/babyjubjub.md)**. This directory is the proof behind it.

Nothing here is installed as a feature. Everything runs against one applet,
`poc/babyjubjub/card` — `im.status.keycard.bjjpoc`, AID `A000000804000B` — which is a package of its own
because the round-constant tables need 14 KB and 6.5 KB and the ed25519 probe it grew out of has 247
bytes of transient heap left. It holds BLAKE-512 as well, which is what turns the host-supplied secret scalar and
nonce into ones the card derives itself: 0.88 s a block, about a second for the two an identity needs,
beside the 8.7 s signature they feed.

```sh
python3 bjj.py            # the curve: parameters, ERC-2494 vectors, three coordinate models
python3 poseidon.py       # circom's Poseidon, checked against its published values
python3 poseidon.py --ops # multiplications and additions per hash, which is what the card pays
python3 semaphore.py      # signPoseidon, verified against circomlib's own signatures
python3 probe_bjj.py      # the curve on the card, through poc/ed25519
python3 probe_sign.py     # Poseidon and a whole Semaphore signature on the card
python3 probe_t3.py       # the two-input width, and what a RAILGUN inclusion proof costs
python3 probe_railgun.py  # the card's signature against RAILGUN's own circomlibjs fork
python3 blake512.py       # BLAKE-512, checked against the Oracle hash the signer uses
python3 probe_blake.py    # that hash on the card, and the s and r it implies
python3 probe_identity.py # message in, signature out: the scalar never crosses the interface
python3 bench_blake.py 400  # what the card's primitives cost, before writing another one
```

Two probes need npm packages, both installed into `ref/node`:
`npm install --prefix ref/node @railgun-community/circomlibjs blake-hash` — the fork for
`probe_railgun.py`, and Oracle's BLAKE for the digests `blake512.py` and `probe_blake.py` check against. It runs `ref/railgun_sign.cjs`, which
signs with that fork and prints the scalar and nonce the fork derives internally, since it returns
neither.

`gen_poseidon_java.py` writes one class per state width (`PoseidonT6.java`, `PoseidonT3.java`) and the
byte image `ref/poseidon_t<t>_table.bin` each is uploaded from, so the constants in the Java and the
constants in the Python are emitted by the same run and cannot drift apart.

`ref/` is reference material, read-only: circomlib and circomlibjs sources, Semaphore's identity code,
`poseidon_constants.json`, and `vectors.json` written by circomlibjs itself with
`NODE_PATH=ref/node/node_modules node ref/gen_vectors.cjs > ref/vectors.json`.
