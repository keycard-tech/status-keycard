// Signs with the circomlibjs fork RAILGUN's engine depends on, so the card can be compared with what
// that engine actually produces rather than with upstream circomlibjs.
//
// sign   <prv hex> <msg decimal>   prints the public key, the signature, and the secret scalar and
//                                  nonce the fork derives internally -- it returns neither, so they are
//                                  recomputed with the library's own blake-hash and ffjavascript here
//                                  instead of being reimplemented.
// verify <msg> <R8x> <R8y> <S> <Ax> <Ay>
//                                  says whether the fork's own verifier accepts the given signature.
const path = require('path');

const pkg = path.join(__dirname, 'node', 'node_modules');
const { eddsa, babyjub } = require(path.join(pkg, '@railgun-community/circomlibjs'));
const createBlakeHash = require(path.join(pkg, 'blake-hash'));
const ffjavascript = require(path.join(pkg, '@railgun-community/ffjavascript'));
const utils = ffjavascript.utils;
const F1Field = ffjavascript.F1Field;

const mode = process.argv[2];

if (mode === 'verify') {
  const [, , , msg, rx, ry, s, ax, ay] = process.argv;
  const ok = eddsa.verifyPoseidon(BigInt(msg), { R8: [BigInt(rx), BigInt(ry)], S: BigInt(s) },
      [BigInt(ax), BigInt(ay)]);
  console.log(ok ? 'accept' : 'reject');
} else {
  const prv = Buffer.from(process.argv[3], 'hex');
  const msg = BigInt(process.argv[4]);

  const h1 = createBlakeHash('blake512').update(prv).digest();
  const Fr = new F1Field(babyjub.subOrder);
  const s = utils.leBuff2int(eddsa.pruneBuffer(h1.slice(0, 32)));
  const nonce = Buffer.concat([h1.slice(32, 64), utils.leInt2Buff(msg, 32)]);
  const r = Fr.e(utils.leBuff2int(createBlakeHash('blake512').update(nonce).digest()));

  const A = eddsa.prv2pub(prv);
  const sig = eddsa.signPoseidon(prv, msg);
  const str = (x) => BigInt(x).toString();

  console.log(JSON.stringify({
    msg: msg.toString(),
    s: s.toString(),
    r: r.toString(),
    A: [str(A[0]), str(A[1])],
    R8: [str(sig.R8[0]), str(sig.R8[1])],
    S: sig.S.toString(),
  }));
}
