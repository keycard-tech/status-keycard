#!/usr/bin/env python3
"""Does RAILGUN's own signer accept what this card produces?

The other probes check the card against the Python in this directory, which is checked against
circomlib. RAILGUN depends on a fork of circomlibjs and signs a message of its own construction:
poseidon([merkleRoot, boundParamsHash, ...nullifiers, ...commitmentsOut]). So this asks the fork to
sign, feeds the card the scalar and nonce that fork derived, compares the two answers, and then asks
the fork to verify the card's signature -- which is the answer that matters for interoperability.

The fork is installed next to the other references:

    npm install --prefix ref/node @railgun-community/circomlibjs
"""
import hashlib
import json
import os
import subprocess
import sys

import poseidon as p
from probe_bjj import Card, report, FAILS, TOTAL

AID_BJJP = 'A000000804000B01'
INS_INFO = 0xA0
INS_CONSTS = 0xF2
INS_SIGN = 0xF6
HERE = os.path.dirname(os.path.abspath(__file__))
TABLE = os.path.join(HERE, 'ref', 'poseidon_t6_table.bin')
SHIM = os.path.join(HERE, 'ref', 'railgun_sign.cjs')
PIECE = 192


def be(v):
    return int(v).to_bytes(32, 'big')


def railgun(*args):
    out = subprocess.run(['node', SHIM] + [str(a) for a in args], capture_output=True, check=True)
    return out.stdout.decode().strip()


def upload(card):
    blob = open(TABLE, 'rb').read()
    out, sw, _ = card.exchange(INS_CONSTS, 1, blob[:PIECE], 6)
    for off in range(PIECE, len(blob), PIECE):
        out, sw, _ = card.exchange(INS_CONSTS, 0, blob[off:off + PIECE], 6)
    return sw


def main():
    card = Card(AID_BJJP)

    info, sw, _ = card.exchange(INS_INFO, expect=1)
    if sw != 0x9000:
        sys.exit('cannot read INFO: %04X' % sw)
    if info[3] != 1 or info[4] != 1:
        sys.exit('this probe needs both the curve and Poseidon: INFO says curve %d poseidon %d'
                 % (info[3], info[4]))
    if upload(card) != 0x9000:
        sys.exit('the round-constant table was refused')

    prv = hashlib.sha256(b'railgun interop').digest()
    msg_hash = p.poseidon([
        0x1d4b3a2f8c9e7d6a5b4c3d2e1f0a9b8c7d6e5f4a3b2c1d0e9f8a7b6c5d4e3f2a,   # merkleRoot
        0x0b1c2d3e4f5061728394a5b6c7d8e9f00112233445566778899aabbccddeeff00,   # boundParamsHash
        0x2f3e4d5c6b7a8998a7b6c5d4e3f20112233445566778899aabbccddeeff001122,   # nullifier
        0x3a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f6071829,   # commitmentsOut
        0x4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a,
    ])
    messages = [('message 0', 0),
                ('253-bit message', 14474011154664524427946373126085988481658748083205070504932198000989141204991),
                ('a RAILGUN tx hash: poseidon of 2 public inputs, 1 nullifier, 2 commitments', msg_hash)]

    times = []
    print('1. the card against the signatures RAILGUN\'s own circomlibjs fork produces')
    for name, msg in messages:
        fork = json.loads(railgun('sign', prv.hex(), msg))

        out, sw, ms = card.exchange(INS_SIGN, 0, be(fork['s']) + be(fork['r']) + be(msg), expect=1)
        if sw != 0x9000 or len(out) < 192:
            report('%s: card answered' % name, False, '%04X' % sw)
            continue
        times.append(ms)
        rx, ry, ax, ay, _c, s = [int.from_bytes(out[i * 32:(i + 1) * 32], 'big') for i in range(6)]
        tag = name.split(':')[0]

        report('%s: public key the card derived is the fork\'s' % tag,
               [ax, ay] == [int(x) for x in fork['A']])
        report('%s: nonce point matches the fork\'s R8' % tag,
               [rx, ry] == [int(x) for x in fork['R8']])
        report('%s: response scalar matches the fork\'s S' % tag, s == int(fork['S']))
        report('%s: the fork verifies the card\'s signature' % tag,
               railgun('verify', msg, rx, ry, s, ax, ay) == 'accept', '%.0f ms' % ms)

    if times:
        times.sort()
        print()
        print('2. cost')
        print('    SIGN against RAILGUN-shaped messages, median %.0f ms' % times[len(times) // 2])

    print()
    if FAILS:
        print('%d FAILURES: %s' % (len(FAILS), ', '.join(FAILS)))
        return 1
    print('%d/%d checks passed' % (TOTAL[0] - len(FAILS), TOTAL[0]))
    return 0


if __name__ == '__main__':
    sys.exit(main())
