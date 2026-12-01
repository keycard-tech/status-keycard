#!/usr/bin/env python3
"""What a Semaphore signature costs on this card, and whether the card's answer is correct.

Drives im.status.keycard.bjjpoc. Every stage of a signature is timed on its own -- the point
multiplication, the map to Edwards coordinates, the Poseidon challenge, the whole SIGN -- because the
question is not only how long it takes but where the time goes, and the answer decides how much of it
would be better left to the host.

Correctness is checked against the software in this directory, which is itself checked against
circomlib: poseidon.py against the published circomlib values, semaphore.py by verifying circomlib's
own signatures. So a mismatch here says the card disagrees with the reference, not that both are wrong.

The Poseidon table is uploaded once per provisioning and kept in persistent memory, so the upload is
reported but not counted against a signature.
"""
import json
import os
import sys
import time

import bjj
import poseidon as p
import semaphore
from probe_bjj import Card, report, FAILS

AID_BJJP = 'A000000804000B01'
INS_INFO = 0xA0
INS_MEM = 0xA2
INS_PUBKEY = 0xF0
INS_CONSTS = 0xF2
INS_POSEIDON = 0xF4
INS_SIGN = 0xF6
TABLE = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'ref', 'poseidon_t6_table.bin')
VECTORS = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'ref', 'vectors.json')
PIECE = 192
WIDTH = 6   # the state width the signature challenge uses


def be(v):
    return int(v).to_bytes(32, 'big')


def upload(card, blob):
    started = time.time()
    out, sw, _ = card.exchange(INS_CONSTS, 1, blob[:PIECE], WIDTH)
    if sw != 0x9000:
        return sw
    for off in range(PIECE, len(blob), PIECE):
        out, sw, _ = card.exchange(INS_CONSTS, 0, blob[off:off + PIECE], WIDTH)
        if sw != 0x9000:
            return sw
    return (time.time() - started) * 1000


def main():
    card = Card(AID_BJJP)

    info, sw, _ = card.exchange(INS_INFO, expect=1)
    if sw != 0x9000 or len(info) < 12:
        sys.exit('cannot read INFO: %04X' % sw)
    print('bjjpoc v%d: curve %s, Poseidon %s, table %s' % (
        info[2], 'built' if info[3] else 'ABSENT', 'built' if info[4] else 'ABSENT',
        'loaded' if info[5] else 'not loaded'))
    print('free on this package: transient-reset %d, transient-deselect %d, persistent %d bytes' % (
        int.from_bytes(info[6:8], 'big'), int.from_bytes(info[8:10], 'big'), int.from_bytes(info[10:12], 'big')))
    if not info[3] or not info[4]:
        sys.exit('the card could not build what this probe needs')

    if info[5] != 1:
        with open(TABLE, 'rb') as f:
            blob = f.read()
        took = upload(card, blob)
        if isinstance(took, int) and took < 0x9000:
            sys.exit('table upload failed: sw=%04X' % took)
        print('uploaded %d bytes of round constants in %.1f s (once, persistent)' % (len(blob), took / 1000))
    else:
        print('Poseidon table already on the card')

    print('\n1. Poseidon t=6, the signature challenge')
    sets = [[1, 2, 3, 4, 5], [0, 0, 0, 0, 0], [bjj.R - 1] * 5]
    with open(VECTORS) as f:
        vectors = json.load(f)
    for key in vectors['keys'][:2]:
        for sig in key['signatures'][:1]:
            sets.append([int(sig['R8']['x']), int(sig['R8']['y']),
                         int(key['publicKey']['x']), int(key['publicKey']['y']), int(sig['message'])])

    times = []
    for i, inputs in enumerate(sets):
        data = b''.join(be(v) for v in inputs)
        out, sw, ms = card.exchange(INS_POSEIDON, 0, data, WIDTH, expect=1)
        if sw != 0x9000:
            report('Poseidon set %d' % i, False, 'sw=%04X' % sw)
            continue
        got = int.from_bytes(out[:32], 'big')
        want = p.poseidon(inputs)
        times.append(ms)
        report('Poseidon set %d (%s)' % (i, 'Semaphore inputs' if i >= 3 else 'small values'),
               got == want, '%.0f ms' % ms)
    if times:
        mul, adds = p.measure()
        print('    per hash: %.0f ms median of %d; %d multiplications and %d additions counted by poseidon.py'
              % (sorted(times)[len(times) // 2], len(times), mul, adds))

    print('\n2. the parts of a signature, separately')
    s = int.from_bytes(semaphore.prune(bytes(range(32))), 'little')
    pub = semaphore.public_key(s)
    out, sw, ms_map = card.exchange(INS_PUBKEY, 1, be(s >> 3), expect=1)
    if sw == 0x9000:
        edwards = (int.from_bytes(out[65:97], 'big'), int.from_bytes(out[97:129], 'big'))
        report('multiply plus Edwards map of the public key', edwards == pub, '%.0f ms' % ms_map)
    out, sw, ms_mul = card.exchange(INS_PUBKEY, 0, be(s >> 3), expect=1)
    report('multiply alone', sw == 0x9000, '%.0f ms' % ms_mul)
    if sw == 0x9000 and 'ms_map' in dir():
        print('    the map to Edwards coordinates is about %.0f ms of that' % (ms_map - ms_mul))

    print('\n3. SIGN, and verification against the reference')
    # 2**253 - 1 is above l, so it exercises the card reducing the message into F_r rather than F_l.
    for message in (1234, 0, 2 ** 253 - 1):
        r = 987654321 + message
        out, sw, ms = card.exchange(INS_SIGN, 0, be(s) + be(r) + be(message), expect=1)
        if sw != 0x9000:
            report('SIGN message %d' % message, False, 'sw=%04X' % sw)
            continue
        rx, ry, ax, ay, c, S = (int.from_bytes(out[k:k + 32], 'big') for k in range(0, 192, 32))
        report('SIGN message %d: public key the card derived is the reference one' % message,
               (ax, ay) == pub, '%.0f ms' % ms)
        report('SIGN message %d: challenge matches poseidon.py' % message,
               c == p.poseidon([rx, ry, ax, ay, message]))
        report('SIGN message %d: verifies against semaphore.py' % message,
               semaphore.verify(pub, message, (rx, ry), S))

    print('\n4. what a signature costs here')
    best = []
    for _ in range(3):
        out, sw, ms = card.exchange(INS_SIGN, 0, be(s) + be(555) + be(7), expect=1)
        if sw == 0x9000:
            best.append(ms)
    if best:
        best.sort()
        print('    SIGN median %.0f ms; Poseidon alone %.0f ms; so the rest is %.0f ms' % (
            best[len(best) // 2], sorted(times)[len(times) // 2] if times else 0,
            best[len(best) // 2] - (sorted(times)[len(times) // 2] if times else 0)))

    print()
    if FAILS:
        print('%d FAILURES: %s' % (len(FAILS), ', '.join(FAILS)))
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
