// Reference vectors for the on-card Baby Jubjub work, produced by circomlibjs itself.
//
// circomlibjs is what Semaphore's EdDSA-Poseidon is defined against, so its output is the thing a
// card implementation has to reproduce. Nothing here is re-derived by hand: the file is written by
// `node gen_vectors.cjs > vectors.json` and read by bjj.py / probe_bjj.py.
const { buildEddsa, buildPoseidon } = require('circomlibjs');

const PRIVATE_KEYS = [
  Buffer.from('status keycard babyjubjub'),
  Buffer.from([0x01]),
  Buffer.from('a much longer private key than thirty two bytes, so the hash has to compress'),
  Buffer.from('696e7465726e616c', 'hex'),
];

// signPoseidon takes the message as one Baby Jubjub field element, not as arbitrary bytes.
const MESSAGE_VALUES = ['1234', '0', '2736030358979909402780800718157159386076813972158567259200215660948447373040'];

// Field elements are wasm handles; toString() on one gives its bytes, F.toString gives the integer.
let dec;

(async () => {
  const eddsa = await buildEddsa();
  const { Scalar } = require('ffjavascript');
  const Fp = eddsa.babyJub.F;
  dec = (v) => (v === undefined ? null : Fp.toString(v));
  const decScalar = (v) => Scalar.toString(v);
  const poseidon = await buildPoseidon();
  const P = (a) => poseidon.F.toString(poseidon(a));

  const out = { poseidon: {}, keys: [] };

  // The published circomlib test values, recomputed here so a change in the library is noticed.
  out.poseidon.t3_one_two = P([1, 2]);
  out.poseidon.t5_one_four = P([1, 2, 3, 4]);
  out.poseidon.t7_one_six = P([1, 2, 3, 4, 5, 6]);

  // Published in circomlibjs' own test suite; the card pipeline has to reproduce it.
  const PUBLISHED = {
    privateKey: Buffer.from('0001020304050607080900010203040506070809000102030405060708090001', 'hex'),
    x: '13277427435165878497778222415993513565335242147425444199013288855685581939618',
    y: '13622229784656158136036771217484571176836296686641868549125388198837476602820'
  };
  const publishedPub = eddsa.prv2pub(PUBLISHED.privateKey);
  out.published = {
    privateKey: PUBLISHED.privateKey.toString('hex'),
    publicKey: { x: dec(publishedPub[0]), y: dec(publishedPub[1]) },
    matchesThePublishedTest: dec(publishedPub[0]) === PUBLISHED.x && dec(publishedPub[1]) === PUBLISHED.y
  };

  for (const prv of PRIVATE_KEYS) {
    const pub = await eddsa.prv2pub(prv);
    const entry = {
      privateKey: prv.toString('hex'),
      // pruned first half of blake512(priv), little-endian, as eddsa does internally
      publicKey: { x: dec(pub[0]), y: dec(pub[1]) },
      commitment: P([pub[0], pub[1]]),
      signatures: []
    };
    for (const mv of MESSAGE_VALUES) {
      const msg = eddsa.babyJub.F.e(mv);
      const sig = eddsa.signPoseidon(prv, msg);
      const ok = eddsa.verifyPoseidon(msg, sig, pub);
      entry.signatures.push({
        message: mv,
        messageHex: eddsa.babyJub.F.toString(msg),
        R8: { x: dec(sig.R8[0]), y: dec(sig.R8[1]) },
        S: decScalar(sig.S),
        verified: ok
      });
    }
    out.keys.push(entry);
  }

  process.stdout.write(JSON.stringify(out, null, 1) + '\n');
})();
