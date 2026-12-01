#!/usr/bin/env python3
"""The second Poseidon width: t=3, the one a RAILGUN transaction is mostly made of.

Nullifiers, note commitments and Merkle path steps are all hashes of two field elements, so a card that
can do t=3 can check the membership claim a signature rests on. This uploads both tables, checks t=3
against poseidon.py, and measures what a RAILGUN path costs in one command -- TREE_DEPTH is 16 in the
engine, so 16 hashes is the work of one inclusion proof.

It also re-checks t=6 afterwards: two tables live in persistent memory at once, and the second one
being wrong or evicting the first is exactly what this probe would catch.
"""
import os
import sys

import poseidon as p
from probe_bjj import Card, report, FAILS, TOTAL

AID_BJJP = 'A000000804000B01'
INS_INFO = 0xA0
INS_CONSTS = 0xF2
INS_POSEIDON = 0xF4
HERE = os.path.dirname(os.path.abspath(__file__))
PIECE = 192
F = p.R


def be(v):
    return int(v).to_bytes(32, 'big')


def upload(card, width):
    blob = open(os.path.join(HERE, 'ref', 'poseidon_t%d_table.bin' % width), 'rb').read()
    out, sw, _ = card.exchange(INS_CONSTS, 1, blob[:PIECE], width)
    if sw != 0x9000:
        return sw
    for off in range(PIECE, len(blob), PIECE):
        out, sw, _ = card.exchange(INS_CONSTS, 0, blob[off:off + PIECE], width)
        if sw != 0x9000:
            return sw
    return 0x9000


def hashes(card, width, values, times=1):
    data = b''.join(be(v) for v in values)
    out, sw, ms = card.exchange(INS_POSEIDON, times, data, width, expect=1)
    return (int.from_bytes(out[:32], 'big') if sw == 0x9000 and len(out) >= 32 else None), sw, ms


def main():
    card = Card(AID_BJJP)

    info, sw, _ = card.exchange(INS_INFO, expect=1)
    if sw != 0x9000 or len(info) < 14:
        sys.exit('cannot read INFO: %04X (%d bytes)' % (sw, len(info)))
    print('both widths built: t=6 %s, t=3 %s; persistent free before any table %d' % (
        'yes' if info[4] else 'ABSENT', 'yes' if info[12] else 'ABSENT',
        int.from_bytes(info[10:12], 'big')))
    if not info[4] or not info[12]:
        sys.exit('this probe needs both widths built')

    print()
    print('1. loading two tables into persistent memory')
    for width in (6, 3):
        report('t=%d table accepted' % width, upload(card, width) == 0x9000)
    info, _, _ = card.exchange(INS_INFO, expect=1)
    report('both tables report ready', info[5] == 1 and info[13] == 1)
    report('t=6 table still ready after loading t=3', info[5] == 1)
    print('    persistent free with both tables loaded: %d' % int.from_bytes(info[10:12], 'big'))

    print()
    print('2. t=3 against poseidon.py')
    cases = [('both zero', [0, 0]),
             ('1 and 2', [1, 2]),
             ('both Fr-1', [F - 1, F - 1]),
             ('nullifier shape: key and leaf index', [0x4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f6071829, 7]),
             ('Merkle pair shape: two sibling hashes',
              [0x2f3e4d5c6b7a8998a7b6c5d4e3f20112233445566778899aabbccddeeff001122 % F,
               0x1d4b3a2f8c9e7d6a5b4c3d2e1f0a9b8c7d6e5f4a3b2c1d0e9f8a7b6c5d4e3f2a % F])]
    for name, values in cases:
        got, sw, ms = hashes(card, 3, values)
        report(name, got == p.poseidon(values), '%04X %.0f ms' % (sw, ms))

    got, sw, ms = hashes(card, 6, [1, 2, 3, 4, 5])
    report('t=6 still correct with both tables loaded', got == p.poseidon([1, 2, 3, 4, 5]),
           '%04X %.0f ms' % (sw, ms))

    print()
    print('3. what a RAILGUN inclusion proof would cost on card')
    single = []
    for _ in range(3):
        got, sw, ms = hashes(card, 3, [3, 4])
        single.append(ms)
    single.sort()
    depth = 16
    got, sw, chain = hashes(card, 3, [3, 4], times=depth)
    ops = p.measure(3)
    report('%d hashes in one command answer correctly' % depth, got == p.poseidon([3, 4]),
           '%04X' % sw)
    print('    one t=3 hash: %.0f ms (%d multiplications, %d additions)' % (single[1], ops[0], ops[1]))
    print('    %d of them in one command: %.0f ms, so %.0f ms per level' % (
        depth, chain, chain / depth))

    print()
    if FAILS:
        print('%d FAILURES: %s' % (len(FAILS), ', '.join(FAILS)))
        return 1
    print('%d/%d checks passed' % (TOTAL[0] - len(FAILS), TOTAL[0]))
    return 0


if __name__ == '__main__':
    sys.exit(main())
