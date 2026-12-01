#!/usr/bin/env python3
"""BLAKE-512 on the card, which is what makes the card the signer rather than a calculator.

Until now the host handed the card the secret scalar and the nonce and the card did the point arithmetic.
Semaphore and RAILGUN derive both with BLAKE-512 -- `s = prune(blake512(prv))[0..32]` and
`r = blake512(blake512(prv)[32..64] || le(msg)) mod l` -- so on-card BLAKE is the difference between
"the host holds the key and asks for a signature" and "the key never leaves". This checks the hash
against blake512.py, and then checks the two things the signer actually consumes against the RAILGUN
fork's own numbers.

Padding is why there are so many lengths: BLAKE-512's final block changes shape at 111 and 112 bytes,
and a message that is an exact multiple of the block size gets a padding block of its own carrying no
counter. Those are the boundaries a single test vector would sail past.

    python3 probe_blake.py
"""
import json
import os
import subprocess
import sys

import blake512 as B
import bjj
import semaphore as sem
from probe_bjj import Card, report, FAILS, TOTAL

AID_BJJP = 'A000000804000B01'
INS_INFO = 0xA0
INS_DIGEST = 0xF8
INS_DIGEST_BLOCK = 0xF9
SHIM = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'ref', 'railgun_sign.cjs')


def digest(card, data):
    out, sw, ms = card.exchange(INS_DIGEST, 0, data, expect=1)
    return (out if sw == 0x9000 else None), sw, ms


def fork(prv_hex, msg):
    out = subprocess.run(['node', SHIM, 'sign', prv_hex, str(msg)], capture_output=True, check=True)
    return json.loads(out.stdout.decode())


def main():
    card = Card(AID_BJJP)
    info, sw, _ = card.exchange(INS_INFO, expect=1)
    if sw != 0x9000 or len(info) < 15 or info[14] != 1:
        sys.exit('this card has no BLAKE-512 (INFO says %s)' % (info[14:15].hex() if len(info) > 14 else 'short'))

    seconds = []
    for n in (list(range(0, 25)) + [31, 32, 33, 63, 64, 65, 110, 111, 112, 113,
                                    126, 127, 128, 129, 130, 189, 190]):
        data = bytes((i * 137 + 41) & 0xff for i in range(n))
        got, sw, ms = digest(card, data)
        want = B.blake512(data)
        seconds.append((n, ms))
        report('blake512 of %d bytes' % n, got == want, '%6.0f ms' % ms)

    # The compression function on its own, from the initial chaining value, against the reference.
    for seed, counter in ((13, 1024), (211, 1520), (7, 0)):
        block = bytes((i * seed + 5) & 0xff for i in range(128))
        out, sw, ms = card.exchange(INS_DIGEST_BLOCK, 0, block + counter.to_bytes(2, 'big'), expect=1)
        h = B.IV[:8]
        B.compress(h, block, counter)
        want = b''.join(w.to_bytes(8, 'big') for w in h)
        report('one compression, counter %d' % counter, out == want, '%6.0f ms' % ms)

    print()
    print('  what the signer needs, against the RAILGUN fork:')
    for prv in (bytes(range(32)),
                bytes.fromhex('9a4f2c1e8b7d6350af1c2d3e4f5061728394a5b6c7d8e9f00112233445566778')):
        h1, sw, _ = digest(card, prv)
        if sw != 0x9000 or h1 != B.blake512(prv):
            report('%s: blake512(prv)' % prv[:4].hex(), False, 'sw %04X' % sw)
            continue
        msg = int.from_bytes(B.blake512(b'railgun')[:31], 'little') % bjj.L
        f = fork(prv.hex(), msg)
        s = sem.secret_scalar(sem.prune(h1[:32]))
        rn, sw2, ms = digest(card, h1[32:] + msg.to_bytes(32, 'little'))
        r = int.from_bytes(rn, 'little') % bjj.L
        A = sem.public_key(s)
        report('%s: secret scalar matches the fork' % prv[:4].hex(), s == int(f['s']))
        report('%s: public key matches the fork' % prv[:4].hex(),
               [str(A[0]), str(A[1])] == f['A'])
        report('%s: nonce matches the fork' % prv[:4].hex(), r == int(f['r']), '%6.0f ms' % ms)

    print()
    one = [ms for n, ms in seconds if 1 <= n <= 111]
    two = [ms for n, ms in seconds if 112 <= n <= 190]
    if one:
        print('  a block costs about %.0f ms, two blocks about %.0f ms' % (sum(one) / len(one),
                                                                          sum(two) / len(two)))
    print('%d/%d checks passed' % (TOTAL[0] - len(FAILS), TOTAL[0]))
    return 1 if FAILS else 0


if __name__ == '__main__':
    sys.exit(main())
