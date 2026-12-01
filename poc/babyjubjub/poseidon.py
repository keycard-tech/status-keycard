#!/usr/bin/env python3
"""Circom Poseidon over the Baby Jubjub field, as circomlib implements it.

Semaphore's identity commitment is Poseidon(Ax, Ay) and its signature challenge is
Poseidon(Rx, Ry, Ax, Ay, message), so this is the part of the scheme the card cannot avoid: the
challenge is what a signature attests to, and it is taken over the Edwards coordinates of two points
the card produces.

The permutation is the reference one (ARK, x^5, MDS each round), not the optimised matrix form:
identical outputs, and it is the form a card would implement, where every multiply is one call to the
bignum engine. The constants are circomlib's own, read from ref/poseidon_constants.json; that file is
circomlibjs' src/poseidon_constants.json, and the values are indexed by t - 2.

`--ops` prints the field-operation counts for the two widths Semaphore uses, which is what the cost
estimate on this card is built from.
"""
import json
import os

R = 21888242871839275222246405745257275088548364400416034343698204186575808495617
N_ROUNDS_F = 8
N_ROUNDS_P = [56, 57, 56, 60, 60, 63, 64, 63, 60, 66, 60, 65, 70, 60, 64, 68]

CONSTANTS = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'ref', 'poseidon_constants.json')

_counts = {'mul': 0, 'add': 0}


def _mul(a, b):
    _counts['mul'] += 1
    return a * b % R


def _add(a, b):
    _counts['add'] += 1
    return (a + b) % R


_CACHE = {}


def _load(index):
    if index in _CACHE:
        return _CACHE[index]
    with open(CONSTANTS) as f:
        table = json.load(f)
    c = [int(v, 16) for v in table['C'][index]]
    m = [[int(v, 16) for v in row] for row in table['M'][index]]
    t = len(m)
    assert len(m[0]) == t and len(c) == t * (N_ROUNDS_F + N_ROUNDS_P[index]), 'constants are not t x rounds'
    _CACHE[index] = (c, m)
    return c, m


def poseidon(inputs, init=0, n_out=1):
    """One Poseidon permutation over t = len(inputs) + 1 elements, first output by default."""
    t = len(inputs) + 1
    index = t - 2
    c, m = _load(index)
    rounds_p = N_ROUNDS_P[index]
    state = [int(init) % R] + [int(v) % R for v in inputs]

    for r in range(N_ROUNDS_F + rounds_p):
        state = [_add(state[i], c[r * t + i]) for i in range(t)]
        if r < N_ROUNDS_F // 2 or r >= N_ROUNDS_F // 2 + rounds_p:
            for i in range(t):
                s2 = _mul(state[i], state[i])
                s4 = _mul(s2, s2)
                state[i] = _mul(s4, state[i])
        else:
            s2 = _mul(state[0], state[0])
            s4 = _mul(s2, s2)
            state[0] = _mul(s4, state[0])
        state = [sum((_mul(m[i][j], state[j]) for j in range(t)), 0) % R for i in range(t)]

    return state[:n_out] if n_out > 1 else state[0]


def poseidon2(inputs):
    return poseidon(inputs)


def measure(T=6):
    """(multiplications, additions) for one hash of width T.

    What a card pays is close to proportional to the multiplications, since each is one call into its
    bignum engine, so this is the figure the card probe quotes. The additions include the ones the
    MDS product performs inside a sum, which the counters in the hash itself do not see."""
    for k in _counts:
        _counts[k] = 0
    poseidon([1] * (T - 1))
    rounds = N_ROUNDS_F + N_ROUNDS_P[T - 2]
    return _counts['mul'], rounds * T * (T - 1)


def main():
    fails = []

    def check(name, got, expected):
        ok = got == int(expected)
        print('  %-52s %s' % (name, 'ok' if ok else 'FAIL'))
        if not ok:
            fails.append(name)
            print('     got %d\n     want %d' % (got, int(expected)))

    print('published circomlib values (test/poseidon.js)')
    check('t=3  poseidon([1,2])', poseidon([1, 2]),
          0x115cc0f5e7d690413df64c6b9662e9cf2a3617f2743245519e19607a4417189a)
    check('t=5  poseidon([1,2,3,4])', poseidon([1, 2, 3, 4]),
          0x299c867db6c1fdd79dcefa40e4510b9837e60ebb1ce0663dbaa525df65250465)
    check('t=7  poseidon([1..6], init 0)', poseidon([1, 2, 3, 4, 5, 6]),
          20400040500897583745843009878988256314335038853985262692600694741116813247201)
    check('t=5  poseidon([1,2,3,4], init 7)', poseidon([1, 2, 3, 4], init=7),
          1569211601569591254857354699102545060324851338714426496554851741114291465006)
    check('t=17 poseidon([1..16])', poseidon(list(range(1, 17))),
          9989051620750914585850546081941653841776809718687451684622678807385399211877)

    vector_path = os.path.join(os.path.dirname(CONSTANTS), 'vectors.json')
    if os.path.exists(vector_path):
        with open(vector_path) as f:
            vectors = json.load(f)
        print('and the same file the reference library wrote')
        check('poseidon([1,2]) matches circomlibjs output', poseidon([1, 2]), vectors['poseidon']['t3_one_two'])
        check('poseidon([1,2,3,4]) matches circomlibjs output', poseidon([1, 2, 3, 4]), vectors['poseidon']['t5_one_four'])
        check('poseidon([1..6]) matches circomlibjs output', poseidon([1, 2, 3, 4, 5, 6]), vectors['poseidon']['t7_one_six'])

    print()
    if fails:
        print('%d FAILURES: %s' % (len(fails), ', '.join(fails)))
        return 1
    print('all checks passed')
    return 0


if __name__ == '__main__':
    import sys
    if '--ops' in sys.argv:
        for width in (3, 6):
            mul, adds = measure(width)
            print('t=%d (%d inputs): %d multiplications, %d additions' % (width, width - 1, mul, adds))
        sys.exit(0)
    sys.exit(main())
