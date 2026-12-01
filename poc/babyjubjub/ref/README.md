# References

What the Python and the Java are checked against. These are inputs to a check, not code anything
imports: the probes read the data files and run the two `.cjs` scripts under `node`.

| file | what it is |
| --- | --- |
| `poseidon_constants.json` | circomlibjs' `src/poseidon_constants.json`. `C[i]` and `M[i]` are the round constants and the MDS matrix for state width `i + 2`, so `poseidon.py` permutes with the same numbers circomlib does |
| `vectors.json` | circomlib's own identity commitments and signatures. `semaphore.py` recomputes the commitments and verifies the signatures in it, which is the challenge hash being checked with somebody else's numbers |
| `gen_vectors.cjs` | its generator |
| `railgun_sign.cjs` | signs with RAILGUN's fork and prints `R8`, `S`, the public key and also the secret scalar and nonce the fork derived internally, since `signPoseidon` returns none of those. `probe_railgun.py` and `probe_blake.py` compare against it |
| `poseidon_t3_table.bin`, `poseidon_t6_table.bin` | the round constants as the card receives them, emitted by `gen_poseidon_java.py` next to the Java classes that embed them, so a constant cannot disagree between the two languages |
| `node/` | npm's install target, not in git |

Regenerating everything:

```sh
npm install --prefix ref/node @railgun-community/circomlibjs blake-hash
NODE_PATH=ref/node/node_modules node ref/gen_vectors.cjs > ref/vectors.json
python3 gen_poseidon_java.py                   # from the directory above, which is where it reads from
```

The numbers currently committed came from `@railgun-community/circomlibjs` 0.0.8 and `blake-hash` 2.0.0.
That fork's derivation of `s` and `r` has changed before, so when `probe_railgun.py` or `probe_blake.py`
disagrees with it, check which version produced the file before believing the card is wrong.
