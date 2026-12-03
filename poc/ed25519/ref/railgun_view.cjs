// The viewing half of RAILGUN, as the engine itself computes it, for ../probe_viewing.py.
//
// getNoteBlindingKeys, unblindNoteKey and getSharedSymmetricKey are re-exported from
// @railgun-community/engine untouched; that is the point of this file. The scalarmult they perform is an
// Edwards one — Point.fromHex(...).multiply(scalar) in JS, and the WASM path rejects an "invalid y
// coordinate" — not the RFC 7748 ladder, so the blinded key bytes are an ed25519 point encoding and are
// decoded as one. scalarMultiply is exposed here too because it is what all three share.
//
//   node railgun_view.cjs vectors > vectors.json
//
// @noble/ed25519 keeps x/y as projective coordinates unless toAffine forces them, so the decoded point is
// reported through a multiply by one rather than by reading the fields.

const { Point, CURVE, utils } = require('@noble/ed25519');
// The package's exports map does not expose its utils module, so the shipped file is reached by path.
// It is still the engine's own code, not a reimplementation.
const engine = require('./node_modules/@railgun-community/engine/dist/utils/keys-utils.js');
const crypto = require('crypto');

const hex = (b) => Buffer.from(b).toString('hex');
const fromHex = (s) => new Uint8Array(Buffer.from(s, 'hex'));
const PAD32 = (v) => v.toString(16).padStart(64, '0');

// Mirrors of the engine's scalar derivation, so a card failure can be attributed to a step.
function seedToScalar(seedHex) {
  const h = crypto.createHash('sha512').update(fromHex(seedHex)).digest();
  return PAD32(BigInt('0x' + h.toString('hex')) % CURVE.n);
}

function blindingScalar(sharedRandom, senderRandom) {
  return seedToScalar(hex(xor(fromHex(sharedRandom), fromHex(senderRandom))));
}

function xor(a, b) {
  const out = new Uint8Array(a.length);
  for (let i = 0; i < a.length; i++) out[i] = a[i] ^ b[i];
  return out;
}

// getPrivateScalarFromPrivateKey: SHA-512 of the key, first half, clamped little-endian, reduced mod n.
function privateScalar(privateKeyHex) {
  const h = crypto.createHash('sha512').update(fromHex(privateKeyHex)).digest();
  const head = h.slice(0, 32);
  head[0] &= 0b11111000;
  head[31] &= 0b01111111;
  head[31] |= 0b01000000;
  const le = Buffer.from(head).reverse().toString('hex');
  const s = BigInt('0x' + le) % CURVE.n;
  return PAD32(s > 0n ? s : CURVE.n);
}

// toRawBytes('hex') is not a hex switch in this noble version, so everything goes through hex().
function decode(pointHex) {
  const p = Point.fromHex(fromHex(pointHex));
  return { x: PAD32(p.x), y: PAD32(p.y) };
}

function multiply(pointHex, scalarHex) {
  return hex(Point.fromHex(fromHex(pointHex)).multiply(BigInt('0x' + scalarHex)).toRawBytes());
}

function invertModN(scalarHex) {
  return PAD32(utils.invert(BigInt('0x' + scalarHex), CURVE.n));
}

function sharedSymmetricKey(privateKeyHex, blindedPointHex) {
  return engine.getSharedSymmetricKey(fromHex(privateKeyHex), fromHex(blindedPointHex)).then(hex);
}

function vectors(count) {
  const r32 = () => crypto.randomBytes(32).toString('hex');
  const out = [];
  for (let i = 0; i < (count || 6); i++) {
    const viewingKey = r32();
    const peerScalar = BigInt('0x' + r32()) % CURVE.n || 1n;
    const peer = hex(Point.BASE.multiply(peerScalar).toRawBytes());
    const shared = r32();
    const sender = r32();
    const b = blindingScalar(shared, sender);
    const blinded = multiply(peer, b);
    const unblinded = engine.unblindNoteKey(fromHex(blinded), shared, sender);
    const blindedKeys = engine.getNoteBlindingKeys(fromHex(peer), fromHex(hex(Point.BASE.toRawBytes())), shared, sender);
    out.push({
      viewing_key: viewingKey,
      peer_point: peer,
      shared_random: shared,
      sender_random: sender,
      decoded: decode(peer),
      blinding: b,
      blinding_inverse: invertModN(b),
      blinded_point: blinded,
      unblinded: unblinded && hex(unblinded),
      blinded_keys: { sender: hex(blindedKeys.blindedSenderViewingKey), receiver: hex(blindedKeys.blindedReceiverViewingKey) },
      private_scalar: privateScalar(viewingKey),
      engine_private_scalar: null,
      shared_key: null,
    });
  }
  return out;
}


if (require.main === module) {
  const out = vectors(Number(process.argv[3] || 6));
  Promise.all(out.map(async (v) => {
    v.engine_private_scalar = PAD32(await engine.getPrivateScalarFromPrivateKey(fromHex(v.viewing_key)));
    v.shared_key = await sharedSymmetricKey(v.viewing_key, v.blinded_point);
    return v;
  })).then((all) => {
    const which = process.argv[2];
    if (which === 'vectors') console.log(JSON.stringify(all, null, 1));
    else if (which === 'one') {
      const v = all[0];
      console.log(JSON.stringify({
        peer: v.peer_point, x: v.decoded.x, y: v.decoded.y,
        blinding: v.blinding, inverse: v.blinding_inverse,
        blinded: v.blinded_point, unblinded: v.unblinded,
        private_scalar: v.private_scalar, engine_scalar: v.engine_private_scalar,
        shared_key: v.shared_key,
      }, null, 1));
    } else console.log('usage: railgun_view.cjs vectors [seed] | one');
  });
}

module.exports = { seedToScalar, blindingScalar, privateScalar, decode, multiply, invertModN };
