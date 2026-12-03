#!/usr/bin/env python3
"""A Semaphore signature in which the host never sees the scalar.

`INS SIGN` takes `s` and `r` as inputs, which is how the arithmetic got checked and not how a wallet
would use it: a host that supplies them knows the key. `INS SIGN_MSG` takes the message alone and the
card derives both from an identity loaded once with `INS IDENTITY`, by Semaphore's own recipe —
`blake512(prv)` pruned for `s`, and `blake512` of the half that derivation discarded with the message
appended for `r`. So it is the deterministic scheme RAILGUN signs with, with the private key on one side
of the interface and the signature on the other, for two extra hash blocks.

Beyond the signature, three things are worth asserting: that the card can answer for its own public key,
which a host cannot compute from nothing; that signing the same message twice gives the same answer,
because the nonce is a function of the key and the message rather than of a random draw; and that wiping
the identity closes the command again.

    python3 probe_identity.py
"""
import json
import os
import statistics
import subprocess
import sys

import blake512 as B
import semaphore as sem
from probe_bjj import Card, report, FAILS, TOTAL
from probe_railgun import railgun, upload

AID_BJJP = 'A000000804000B01'
INS_INFO = 0xA0
INS_SIGN = 0xF6
INS_IDENTITY = 0xF7
INS_SIGN_MSG = 0xFA

IDENTITIES = [bytes(range(32)),
              bytes.fromhex('9a4f2c1e8b7d6350af1c2d3e4f5061728394a5b6c7d8e9f00112233445566778')]
MESSAGES = [1234, 14474011154664524427946373126085988481658748083205070504932198000989141204991]


def identity_present(card):
    info, _, _ = card.exchange(INS_INFO, expect=1)
    return len(info) > 15 and info[15] == 1


def sign_message(card, msg):
    out, sw, ms = card.exchange(INS_SIGN_MSG, 0, int(msg).to_bytes(32, 'big'), expect=1)
    if sw != 0x9000 or len(out) < 192:
        return None, sw, ms
    return (int.from_bytes(out[0:32], 'big'), int.from_bytes(out[32:64], 'big'),
            int.from_bytes(out[64:96], 'big'), int.from_bytes(out[96:128], 'big'),
            int.from_bytes(out[160:192], 'big')), 0x9000, ms


def main():
    card = Card(AID_BJJP)
    info, sw, _ = card.exchange(INS_INFO, expect=1)
    if sw != 0x9000 or info[3] != 1 or info[4] != 1 or info[14] != 1:
        sys.exit('this needs the curve, Poseidon t=6 and BLAKE: INFO says %s' % info.hex())
    if upload(card) != 0x9000:
        sys.exit('the round-constant table was refused')

    card.exchange(INS_IDENTITY, 0)
    report('no identity to begin with', not identity_present(card))
    _, sw, _ = sign_message(card, MESSAGES[0])
    report('SIGN_MSG refuses an absent identity', sw == 0x6985, 'sw %04X' % sw)

    seconds = []
    handed_in = []
    for prv in IDENTITIES:
        f = json.loads(subprocess.run(['node', os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                                            'ref', 'railgun_sign.cjs'),
                                       'sign', prv.hex(), str(MESSAGES[0])],
                                      capture_output=True, check=True).stdout.decode())

        out, sw, _ = card.exchange(INS_IDENTITY, 1, prv)
        report('%s: identity accepted' % prv[:4].hex(), sw == 0x9000 and identity_present(card))

        out, sw, ms = card.exchange(INS_IDENTITY, 2, expect=1)
        card_A = (int.from_bytes(out[0:32], 'big'), int.from_bytes(out[32:64], 'big'))
        report('%s: the card derives the fork\'s public key' % prv[:4].hex(),
               [str(card_A[0]), str(card_A[1])] == f['A'], '%5.0f ms' % ms)
        report('%s: and the same key from semaphore.py' % prv[:4].hex(),
               card_A == sem.public_key(sem.secret_scalar(sem.prune(B.blake512(prv)[:32]))))

        # The same signature with the scalars handed in, timed on this card in this run, so the cost of
        # deriving them on the card is a difference of two numbers the card produced.
        _, sw, ms = card.exchange(INS_SIGN, 0, int(f['s']).to_bytes(32, 'big')
                                  + int(f['r']).to_bytes(32, 'big') + MESSAGES[0].to_bytes(32, 'big'),
                                  expect=1)
        if sw == 0x9000:
            handed_in.append(ms)

        for msg in MESSAGES:
            got, sw, ms = sign_message(card, msg)
            if got is None:
                report('%s: SIGN_MSG %d' % (prv[:4].hex(), msg), False, 'sw %04X' % sw)
                continue
            want = json.loads(railgun('sign', prv.hex(), msg))
            rx, ry, ax, ay, S = got
            seconds.append(ms)
            report('%s: SIGN %d: R8 matches the fork' % (prv[:4].hex(), msg % 10 ** 6),
                   [str(rx), str(ry)] == want['R8'], '%5.0f ms' % ms)
            report('%s: SIGN %d: S matches the fork' % (prv[:4].hex(), msg % 10 ** 6),
                   str(S) == want['S'])
            report('%s: SIGN %d: the derived key is in the signature' % (prv[:4].hex(), msg % 10 ** 6),
                   ax == card_A[0] and ay == card_A[1])
            report('%s: SIGN %d: verifies against semaphore.py' % (prv[:4].hex(), msg % 10 ** 6),
                   sem.verify(card_A, msg, (rx, ry), S))
            report('%s: SIGN %d: and the fork verifies it' % (prv[:4].hex(), msg % 10 ** 6),
                   railgun('verify', msg, rx, ry, S, ax, ay) == 'accept')

            again, _, _ = sign_message(card, msg)
            report('%s: SIGN %d: the nonce is deterministic' % (prv[:4].hex(), msg % 10 ** 6),
                   again == got)

        card.exchange(INS_IDENTITY, 0)
        report('%s: wiped' % prv[:4].hex(), not identity_present(card))
        _, sw, _ = sign_message(card, MESSAGES[0])
        report('%s: SIGN_MSG closed after the wipe' % prv[:4].hex(), sw == 0x6985, 'sw %04X' % sw)

    print()
    print('  SIGN_MSG median %.0f ms over %d signatures; the same signatures with the scalars handed in '
          'median %.0f ms over %d, so deriving the scalar and the nonce on the card costs about %.0f ms'
          % (statistics.median(seconds), len(seconds), statistics.median(handed_in), len(handed_in),
             statistics.median(seconds) - statistics.median(handed_in)))
    print('%d/%d checks passed' % (TOTAL[0] - len(FAILS), TOTAL[0]))
    return 1 if FAILS else 0


if __name__ == '__main__':
    sys.exit(main())
