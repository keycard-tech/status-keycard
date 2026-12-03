#!/usr/bin/env python3
"""The viewing half of RAILGUN on this card: decode a point, multiply an arbitrary point, invert mod n.

The spending half signs a Poseidon challenge and is covered by probe_railgun.py in poc/babyjubjub. What
the engine does with a *viewing* key is different arithmetic, and none of it is RFC 8032:

  getNoteBlindingKeys    Point.fromHex(pk).multiply(b)          an Edwards point, an arbitrary one
  unblindNoteKey         multiply by utils.invert(b, CURVE.n)   a scalar inverse mod n
  getSharedSymmetricKey  multiply by the private scalar, SHA-256 the point that comes out

The scalar multiply in all three is `Point.fromHex(...).multiply(...)` in JS and a curve25519 scalarmult
in the WASM path, which rejects an "invalid y coordinate": it decodes an ed25519 point, not an X25519 u.
That is what the card has never done, and what this measures. The scalar of the third one is SHA-512 of
the key, first half, clamped little-endian, mod n -- so named, because it is the same clamp X25519 does
and the same hash Ed25519 does, but reduced modulo n rather than used raw.

Everything is checked against the engine's own functions, reached through ref/railgun_view.cjs and
frozen in ref/vectors_viewing.json, so a change in RAILGUN's derivation shows up as a failure rather
than as a card that agrees with itself. Regenerate with:

  cd ref && node railgun_view.cjs vectors 8 > vectors_viewing.json

The last rows are the refusals, which are the part a caller has to be able to rely on: a decode that
invented a point for bytes that name none would hand a wrong key to the AES key derivation downstream.
"""
import json
import os
import statistics
import sys

from probe import Card, note, report, results

import w255

INS_ED_DECODE = 0xE2
INS_SCALAR_INVERT = 0xE4
INS_ED_MULT_POINT = 0xE6
INS_NOTE_KEY = 0xE8
INS_SHARED_KEY = 0xEA

SW_NOT_ON_CURVE = 0x6596
SW_TRANSFORM_UNDEFINED = 0x6595
SW_SCALAR_IS_ZERO = 0x6594
SW_NOT_INVERTIBLE = 0x6597

VECTORS = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'ref', 'vectors_viewing.json')


def non_square_encoding():
    """An encoding whose y has no x on the curve. The sign bit is the top bit of the last byte, which
    is why a y is spelled out little-endian here rather than as an integer."""
    for y in range(2, 4096):
        x2 = (y * y - 1) * pow(w255.d * y * y + 1, -1, w255.p) % w255.p
        if pow(x2, (w255.p - 1) // 2, w255.p) != 1:
            return y.to_bytes(32, 'little')
    raise AssertionError('no non-square found')


def main():
    with open(VECTORS) as fh:
        vectors = json.load(fh)

    card = Card()
    times = {}

    def measured(what, ins, data):
        out, sw, ms = card.timed(ins, 0, 0, data, expect=1)
        times.setdefault(what, []).append(ms)
        return out, sw

    print('\n1. decoding the point 32 bytes name')
    for i, v in enumerate(vectors):
        out, sw = measured('decode', INS_ED_DECODE, bytes.fromhex(v['peer_point']))
        want = bytes.fromhex(v['decoded']['x']) + bytes.fromhex(v['decoded']['y'])
        report('vector %d: x||y from the engine' % i, sw == 0x9000 and out == want,
               'sw=%04X' % sw)

    print('\n2. the scalar inverse mod n')
    for i, v in enumerate(vectors):
        out, sw = measured('invert', INS_SCALAR_INVERT, bytes.fromhex(v['blinding']))
        report('vector %d: blinding scalar inverse' % i,
               sw == 0x9000 and out.hex() == v['blinding_inverse'], 'sw=%04X' % sw)

    print('\n3. an arbitrary point, multiplied')
    for i, v in enumerate(vectors):
        out, sw = measured('multiply', INS_ED_MULT_POINT,
                           bytes.fromhex(v['peer_point']) + bytes.fromhex(v['blinding']))
        report('vector %d: [b]P matches the engine' % i,
               sw == 0x9000 and out.hex() == v['blinded_point'], 'sw=%04X' % sw)

        out, sw = measured('multiply', INS_ED_MULT_POINT,
                           bytes.fromhex(v['blinded_point']) + bytes.fromhex(v['blinding_inverse']))
        report('vector %d: [b^-1]([b]P) is P again' % i,
               sw == 0x9000 and out.hex() == v['peer_point'], 'sw=%04X' % sw)

    print('\n4. the two engine functions, end to end')
    for i, v in enumerate(vectors):
        out, sw = measured('note key', INS_NOTE_KEY,
                           bytes.fromhex(v['blinded_point'])
                           + bytes.fromhex(v['shared_random'])
                           + bytes.fromhex(v['sender_random']))
        report('vector %d: unblindNoteKey' % i, sw == 0x9000 and out.hex() == v['unblinded'],
               'sw=%04X' % sw)

        out, sw = measured('shared key', INS_SHARED_KEY,
                           bytes.fromhex(v['viewing_key']) + bytes.fromhex(v['blinded_point']))
        report('vector %d: getSharedSymmetricKey' % i, sw == 0x9000 and out.hex() == v['shared_key'],
               'sw=%04X' % sw)

    print('\n5. what is refused')
    out, sw = card.exchange(INS_ED_DECODE, 0, 0, non_square_encoding(), expect=1)
    report('a y with no x on the curve', sw == SW_NOT_ON_CURVE, 'sw=%04X' % sw)

    out, sw = card.exchange(INS_ED_DECODE, 0, 0, bytes.fromhex('01') + bytes(31), expect=1)
    report('the identity, which the map has no image for', sw == SW_TRANSFORM_UNDEFINED, 'sw=%04X' % sw)

    out, sw = card.exchange(INS_ED_DECODE, 0, 0,
                            bytes.fromhex('01') + bytes(30) + bytes([0x80]), expect=1)
    report('the identity asking for the odd root', sw == SW_NOT_ON_CURVE, 'sw=%04X' % sw)

    torsion_x = w255.recover_x(0, 0)
    out, sw = card.exchange(INS_ED_DECODE, 0, 0, bytes(32), expect=1)
    report('the point with y = 0, whose x squares to -1',
           sw == 0x9000 and out == torsion_x.to_bytes(32, 'big') + bytes(32), 'sw=%04X' % sw)

    out, sw = card.exchange(INS_ED_MULT_POINT, 0, 0,
                            bytes.fromhex(vectors[0]['peer_point']) + bytes(32), expect=1)
    report('a scalar that is a multiple of the order', sw == SW_SCALAR_IS_ZERO, 'sw=%04X' % sw)

    out, sw = card.exchange(INS_SCALAR_INVERT, 0, 0, bytes(32), expect=1)
    report('zero has no inverse', sw == SW_NOT_INVERTIBLE, 'sw=%04X' % sw)

    out, sw = card.exchange(INS_SCALAR_INVERT, 0, 0, w255.n.to_bytes(32, 'big'), expect=1)
    report('the order itself is not a scalar', sw == SW_NOT_INVERTIBLE, 'sw=%04X' % sw)

    print()
    for what, samples in times.items():
        print('  %-14s median %6.0f ms over %d' % (what, statistics.median(samples), len(samples)))

    print('\n%d/%d checks passed' % (sum(1 for r in results if r), len(results)))
    return 0 if all(results) else 1


if __name__ == '__main__':
    sys.exit(main())
