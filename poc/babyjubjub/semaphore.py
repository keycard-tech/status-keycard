#!/usr/bin/env python3
"""Semaphore's EdDSA over Baby Jubjub: the signature scheme the card would be asked to perform.

The construction is circomlib's `signPoseidon`, which Semaphore defines itself in terms of:

    s      = int_le(prune(blake512(privateKey))[0..32])          secret scalar, 252 bits after prune
    A      = (s >> 3) * B                                        public key; B = Base8, order l
    commit = Poseidon2(Ax, Ay)
    r      = int_le(blake512(prune[32..64] || le(msg))) mod l    nonce
    R      = r * B
    c      = Poseidon6(Rx, Ry, Ax, Ay, msg)                      challenge, over Edwards coordinates
    S      = (r + c * s) mod l

and the verification equation is `S * B == R + (8c) * A`, not `R + c * A`: the public key carries the
>>3 and the response does not, so the eight has to appear on the challenge side. Getting that wrong
verifies nothing and forges nothing, it just silently accepts nothing, which is why it is stated here.

This module takes the secret scalar and the nonce as arguments, which is what a card holding an identity
would be asked for. Both come from BLAKE-512 -- `s` from the private key, `r` from the half of that hash
the key derivation discarded and the message -- and that hash is now on the card as well
(card/src/im/status/keycard/bjjpoc/Blake512.java, checked against RAILGUN's own numbers by
probe_blake.py), so nothing here has to stay on the host; what this file computes is the reference the
card is measured against, using Oracle's `blake-hash` for the two hashes.

Validation is against ref/vectors.json, written by circomlibjs itself: commitments are recomputed and
the library's own signatures are verified, which exercises the challenge with someone else's numbers.
"""
import json
import os
import sys

import bjj
import poseidon as p

BASE = bjj.BASE  # Base8, the order-l generator ERC-2494 calls the base point
L = bjj.L


def prune(b):
    """circomlib's pruneBuffer: clear the three low bits, clear the top bit, set bit 254."""
    out = bytearray(b[:32])
    out[0] &= 0xF8
    out[31] &= 0x7F
    out[31] |= 0x40
    return bytes(out)


def secret_scalar(pruned):
    return int.from_bytes(pruned, 'little')


def public_key(s):
    """A = (s >> 3) * B. The shift is part of the key, not of the signature."""
    return bjj.ed_mult(s >> 3, BASE)


def commitment(pub):
    return p.poseidon([pub[0], pub[1]])


def challenge(r_point, pub, msg):
    # The message joins the hash as an element of the hash's own field, which is F_r: circomlib's
    # poseidon reduces its inputs, and the card does the same. Reducing mod l instead is a different
    # value for any message above about 2^251, and the signature then verifies against nothing.
    return p.poseidon([r_point[0], r_point[1], pub[0], pub[1], msg % bjj.R])


def sign(s, msg, nonce_r):
    """Deterministic in its arguments: the caller supplies the nonce, which is what keeps BLAKE off
    the card. Returns R in Edwards coordinates and S."""
    pub = public_key(s)
    r = nonce_r % L
    r_point = bjj.ed_mult(r, BASE)
    c = challenge(r_point, pub, msg)
    return r_point, (r + c * (s % L)) % L, c


def verify(pub, msg, r_point, S):
    if not (0 <= S < L) or not bjj.on_curve(r_point) or not bjj.on_curve(pub):
        return False
    if bjj.ed_mult(L, r_point) != bjj.IDENTITY or bjj.ed_mult(L, pub) != bjj.IDENTITY:
        return False  # small-order component: the challenge would be over the wrong subgroup
    c = challenge(r_point, pub, msg)
    left = bjj.ed_mult(S, BASE)
    right = bjj.ed_add(r_point, bjj.ed_mult(8 * c, pub))
    return left == right


def main():
    fails = []

    def check(name, ok, detail=''):
        print('  %-56s %s%s' % (name, 'ok' if ok else 'FAIL', '  ' + detail if detail else ''))
        if not ok:
            fails.append(name)

    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'ref', 'vectors.json')
    if not os.path.exists(path):
        sys.exit('ref/vectors.json missing: run node ref/gen_vectors.cjs (see ref/README)')
    with open(path) as f:
        vectors = json.load(f)

    print('published key derivation (circomlibjs test value)')
    # The generator compares circomlibjs against the value hard-coded in its own test suite; re-running
    # it here would need BLAKE-512, which lives on neither the card nor this side of the boundary.
    check('circomlibjs reproduces its published public key', vectors['published']['matchesThePublishedTest'])

    for i, key in enumerate(vectors['keys']):
        pub = (int(key['publicKey']['x']), int(key['publicKey']['y']))
        check('key %d: commitment = Poseidon2(Ax, Ay)' % i, commitment(pub) == int(key['commitment']))
        for j, sig in enumerate(key['signatures']):
            r_point = (int(sig['R8']['x']), int(sig['R8']['y']))
            msg = int(sig['message'])
            check('key %d sig %d: circomlib signature verifies here (S*B = R + 8c*A)' % (i, j),
                  verify(pub, msg, r_point, int(sig['S'])),
                  'library said verified=%s' % sig['verified'])

    print('signing with a supplied nonce')
    s = int.from_bytes(prune(bytes(range(32))), 'little')
    pub = public_key(s)
    r_point, S, c = sign(s, 1234, 987654321)
    check('round trip: signature verifies', verify(pub, 1234, r_point, S))
    check('the challenge is in the field', 0 <= c < L)
    check('a changed message does not verify', not verify(pub, 1235, r_point, S))
    check('a changed S does not verify', not verify(pub, 1234, r_point, (S + 1) % L))
    small = bjj.ed_mult(bjj.N // 8, bjj.GENERATOR)
    check('a point of order 8 is refused by verify', not verify(pub, 1234, small, S))

    print()
    if fails:
        print('%d FAILURES: %s' % (len(fails), ', '.join(fails)))
        return 1
    print('all checks passed')
    return 0


if __name__ == '__main__':
    sys.exit(main())
