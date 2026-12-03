#!/usr/bin/env python3
"""Adding points on card: [a]P + [b]Q with one inversion, and the slope of a single addition.

Point addition is what the card has never had, and three things want it: a verification (sB - cA),
every member of a Monero ring signature (sG + cP), and Cardano's non-hardened public child derivation.
It is done on the short Weierstrass image the engine multiplies on rather than in the Edwards domain,
for a cost reason: the products come out of the engine as affine points there, and carrying each back
through the map to Edwards to add them and go forward again spends one inversion per point. In
Jacobian coordinates the sum is eleven multiplications with no division, and the one inversion goes to
the point that leaves the card.

So the interesting number is not the 4 s or so a whole [a]P + [b]Q takes -- that is two decodes and an
encode, and decoding is the expensive part -- it is the per-addition slope, which is why the loop
command adds Q to the accumulator as many times as it is told and the check afterwards is that the
accumulated point is still right. Expected from the measured 1.539 ms per modular multiplication:
eleven of them, call it 17 ms.

Everything is checked against w255.py, which adds points by the affine Edwards formula in software and
shares nothing with the card's arithmetic but the curve.
"""
import os
import statistics
import sys

from probe import Card, report, results

import w255

INS_ED_ADD = 0xEC
INS_ED_COMBO = 0xEE
INS_MEM = 0xF8

SW_SCALAR_IS_ZERO = 0x6594
SW_TRANSFORM_UNDEFINED = 0x6595


# w255.py's add and multiply are the short Weierstrass ones, which is what the card's engine does; the
# sums the card is asked for are Edwards sums, so they are spelled out here and cross-checked against
# the Weierstrass domain, where w255.py is validated against the cryptography package.
IDENTITY = (0, 1)


def ed_add(P, Q):
    x1, y1 = P
    x2, y2 = Q
    dxy = w255.d * x1 * x2 * y1 * y2 % w255.p
    x3 = (x1 * y2 + y1 * x2) * pow(1 + dxy, -1, w255.p) % w255.p
    y3 = (y1 * y2 + x1 * x2) * pow(1 - dxy, -1, w255.p) % w255.p
    return (x3, y3)


def ed_mul(k, P):
    R = w255.multiply(k, w255.phi(P))
    return IDENTITY if R is None else w255.phi_inv(R)


def encode_ed(P):
    return w255.encode(P)


def point_of(enc):
    """An ed25519 encoding to an affine Edwards point."""
    y = int.from_bytes(enc[:31] + bytes([enc[31] & 0x7f]), 'little')
    return (w255.recover_x(y, (enc[31] >> 7) & 1), y)


def negate(P):
    return ((w255.p - P[0]) % w255.p, P[1])


def self_check():
    P, Q = point_of(w255.public_key(b'self check a')), point_of(w255.public_key(b'self check b'))
    via_edwards = ed_add(P, Q)
    via_weierstrass = w255.phi_inv(w255.add(w255.phi(P), w255.phi(Q)))
    assert via_edwards == via_weierstrass, 'the software addition is wrong'
    assert ed_add(P, negate(P)) == IDENTITY, 'the software negation is wrong'
    assert ed_mul(w255.n, P) == IDENTITY, 'the software multiple is wrong'


def scalar(seed):
    """A scalar below n, and a point derived from it, from a counter."""
    k = (seed * 0x9e3779b97f4a7c15f39cc0605cedc835 & (w255.n - 1)) or 1
    return k, ed_mul(k, w255.phi_inv(w255.generator))


def main():
    card = Card()
    times = {}

    def measured(what, ins, data=b'', p1=0, p2=0, expect=1):
        out, sw, ms = card.timed(ins, p1, p2, data, expect)
        times.setdefault(what, []).append(ms)
        return out, sw, ms

    print('\n1. [a]P + [b]Q')
    self_check()

    for i in range(6):
        a, P = scalar(4 * i + 1)
        b, Q = scalar(4 * i + 2)
        want = encode_ed(ed_add(ed_mul(a, P), ed_mul(b, Q)))

        out, sw, _ = measured('combo', INS_ED_COMBO,
                           encode_ed(P) + a.to_bytes(32, 'big')
                           + encode_ed(Q) + b.to_bytes(32, 'big'))
        report('vector %d: aP + bQ' % i, sw == 0x9000 and out == want, 'sw=%04X' % sw)

    z, Z = scalar(5)
    out, sw = card.exchange(INS_ED_COMBO, 0, 0,
                            encode_ed(P) + (7).to_bytes(32, 'big') + encode_ed(Z) + bytes(32), expect=1)
    report('a zero scalar is refused, not the point at infinity', sw == SW_SCALAR_IS_ZERO,
           'sw=%04X' % sw)

    print('\n2. the accumulator, across commands')
    a, P = scalar(9)
    b, Q = scalar(11)
    enc_p, enc_q = encode_ed(P), encode_ed(Q)

    card.exchange(INS_ED_ADD, 0, 0, enc_p + enc_q, expect=0)
    out, sw = card.exchange(INS_ED_ADD, 2, 0, b'', expect=1)
    report('starts at P', sw == 0x9000 and out == enc_p, 'sw=%04X' % sw)

    measured('add', INS_ED_ADD, b'', p1=1, p2=1)
    out, sw = card.exchange(INS_ED_ADD, 2, 0, b'', expect=1)
    report('P + Q', sw == 0x9000 and out == encode_ed(ed_add(P, Q)), 'sw=%04X' % sw)

    measured('add', INS_ED_ADD, b'', p1=1, p2=2)
    out, sw = card.exchange(INS_ED_ADD, 2, 0, b'', expect=1)
    report('and two more, so P + 3Q', sw == 0x9000
           and out == encode_ed(ed_add(P, ed_mul(3, Q))), 'sw=%04X' % sw)

    print('\n3. the cases the addition formula does not cover')
    card.exchange(INS_ED_ADD, 0, 0, enc_p + enc_p, expect=0)
    measured('add', INS_ED_ADD, b'', p1=1, p2=1)
    out, sw = card.exchange(INS_ED_ADD, 2, 0, b'', expect=1)
    report('P + P doubles', sw == 0x9000 and out == encode_ed(ed_add(P, P)), 'sw=%04X' % sw)

    card.exchange(INS_ED_ADD, 0, 0, enc_p + encode_ed(negate(P)), expect=0)
    out, sw = card.exchange(INS_ED_ADD, 1, 1, b'', expect=1)
    report('P + (-P) is refused, not encoded wrong', sw == SW_TRANSFORM_UNDEFINED, 'sw=%04X' % sw)

    print('\n4. the slope')
    card.exchange(INS_ED_ADD, 0, 0, enc_p + enc_q, expect=0)
    adds = 29
    out, sw, ms = measured('loop', INS_ED_ADD, b'', p1=1, p2=adds)
    per = (ms - 120) / adds
    report('%d additions in one command' % adds, sw == 0x9000,
           '%.0f ms, about %.1f ms per addition' % (ms, per))

    measured('add', INS_ED_ADD, b'', p1=1, p2=1)
    out, sw = card.exchange(INS_ED_ADD, 2, 0, b'', expect=1)
    report('still P + %dQ after being timed' % (adds + 1),
           sw == 0x9000 and out == encode_ed(ed_add(P, ed_mul(adds + 1, Q))), 'sw=%04X' % sw)

    mem, sw = card.exchange(INS_MEM, 0, 0, b'', expect=1)
    print('\n  free transient reset %d, deselect %d, persistent %d'
          % (int.from_bytes(mem[0:2], 'big'), int.from_bytes(mem[2:4], 'big'),
             int.from_bytes(mem[4:6], 'big')))

    print()
    for what, samples in times.items():
        print('  %-8s median %6.0f ms over %d' % (what, statistics.median(samples), len(samples)))

    print('\n%d/%d checks passed' % (sum(1 for r in results if r), len(results)))
    return 0 if all(results) else 1


if __name__ == '__main__':
    sys.exit(main())
