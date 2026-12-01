#!/usr/bin/env python3
"""What this card charges for the shapes a 64-bit hash is made of.

The card times nothing: the loop runs in the applet and the APDU is timed here, which is the only clock
available across the interface. Give it an iteration count (default 32 000) and it prints nanoseconds per
operation for each shape `Bench.java` implements.

Measured answers, at a Status Keycard on a Status Keycard: arithmetic on locals is free, int and short
both under the timer's resolution; one array access is about 60 microseconds; four shorts beat eight bytes
by about two to one; a word worked on in the frame beats the same work done in an array by about three;
and `Util.arrayCopyNonAtomic` beats a byte-at-a-time copy by seven. Everything costs what it costs in array
cells touched, so the conclusion is the opposite of the usual instinct to pack into wide words and unroll:
minimise traffic, not instruction count. `Blake512.java` is written to that and measures 0.88 s a block.

    python3 bench_blake.py [iterations]
"""
import statistics
import sys

from probe_bjj import Card

AID_BJJP = 'A000000804000B01'
INS_BENCH = 0xFB

OPS = [
    (0, 'loop only', 'baseline to subtract'),
    (1, 'byte add', 'eight 8-bit limbs with carry'),
    (2, 'short add', 'four 16-bit limbs, biased carry'),
    (3, 'byte xor', ''),
    (4, 'short xor', ''),
    (5, 'byte rot32', 'byte permutation'),
    (7, 'byte rot24', 'byte permutation'),
    (6, 'short rot32', 'limb swap'),
    (8, 'short rot24', 'shifts across limbs'),
    (9, 'byte rot1', 'the one real shift'),
    (10, 'short rot1', ''),
    (12, 'copy 8 bytes', 'transient array traffic'),
    (15, 'copy 8 persistent', 'same on persistent memory'),
    (13, 'int math', 'and, add, shift on a local'),
    (14, 'short math', 'add and compare, no int'),
    (16, 'copy 8 native', 'one Util.arrayCopyNonAtomic'),
    (11, 'modMul', 'the bignum engine, a yardstick'),
    (18, 'word in array', 'add, xor, rotate'),
    (17, 'word in locals', 'same work, in the frame'),
]

ADDS, XORS, ROTS_EACH = 1152, 768, 192


def bench(card, op, times):
    out, sw, ms = card.exchange(INS_BENCH, op, times.to_bytes(2, 'big'), expect=1)
    if sw != 0x9000:
        return None, sw
    return ms * 1e6 / times, 0x9000


def main():
    times = int(sys.argv[1]) if len(sys.argv) > 1 else 32000
    card = Card(AID_BJJP)

    print('%d iterations of each, median of 3' % times)
    print('%-14s %10s %10s  %s' % ('operation', 'ns/op', 'vs byte', 'note'))
    measured = {}
    for _ in range(3):
        for op, name, _note in OPS:
            ns, sw = bench(card, op, times)
            if ns is None:
                print('%-14s  refused %04X' % (name, sw))
                continue
            measured.setdefault(name, []).append(ns)

    base = statistics.median(measured['loop only'])
    byte_add = statistics.median(measured['byte add'])
    for op, name, note in OPS:
        if name not in measured:
            continue
        ns = statistics.median(measured[name]) - base
        print('%-14s %10.0f %10.2f  %s' % (name, ns, ns / byte_add, note))

    def project(reps):
        add, xor, r32, r24, r1 = (statistics.median(measured[k]) - base for k in reps)
        return ADDS * add + XORS * xor + ROTS_EACH * (r32 + 2 * r24 + r1)

    print()
    if 'short add' in measured:
        print('a BLAKE-512 block, projected from these:')
        print('    eight bytes per word    %8.1f ms' % (project(('byte add', 'byte xor', 'byte rot32',
                                                                'byte rot24', 'byte rot1')) / 1e6))
        print('    four biased shorts      %8.1f ms' % (project(('short add', 'short xor', 'short rot32',
                                                                 'short rot24', 'short rot1')) / 1e6))
        print('    (mixed: short words, byte rotations where they are free)')
        mixed = (ADDS * (statistics.median(measured['short add']) - base)
                 + XORS * (statistics.median(measured['short xor']) - base)
                 + ROTS_EACH * ((statistics.median(measured['byte rot32']) - base)
                                + (statistics.median(measured['byte rot24']) - base) * 2
                                + (statistics.median(measured['short rot1']) - base)))
        print('                            %8.1f ms' % (mixed / 1e6))

    print()
    print('for scale: BLAKE-512 as written, one round in one method with its word in locals, is 0.88 s a block')


if __name__ == '__main__':
    sys.exit(main())
