#!/usr/bin/env python3
"""Baby Jubjub in software: the curve ERC-2494 defines, plus the form the card's EC engine needs.

Nothing here talks to a card. It exists for the same reason w255.py does: the constants an on-card
implementation embeds have to be derived and checked somewhere first, and the group law the card is
supposed to reproduce has to be pinned down by the published test vectors before a mismatch on the
card can be read as anything other than a card problem.

What gets checked, in order:
  1. r is prime, and a, d define a twisted Edwards curve (a != d, a != 0, d != 0).
  2. n = h*l with h = 8, l prime, and the published G, B satisfy the group properties: B = 8G,
     l*B = O, n*G = O, and G does not die earlier.
  3. The ERC-2494 test cases: addition, doubling, doubling the identity, membership, B = 8G, order.
  4. The birational maps Edwards <-> Montgomery <-> short Weierstrass, point by point on random
     points, and the generator/base points through them.
  5. Scalar multiplication in the Edwards group against the same scalar multiplication done in the
     short Weierstrass image and mapped back. That equivalence is the whole card plan: the engine
     multiplies on the Weierstrass curve, and the applet has to stay in the Edwards group it exposes.

Run: ./bjj.py            checks, no card
     ./bjj.py --java     emits the constants a CurveMath caller would embed
"""

import hashlib
import os
import random
import sys

# ---------------------------------------------------------------- ERC-2494, verbatim from the spec

R = 21888242871839275222246405745257275088548364400416034343698204186575808495617
A_ED = 168700
D_ED = 168696
N = 21888242871839275222246405745257275088614511777268538073601725287587578984328
H = 8
L = 2736030358979909402780800718157159386076813972158567259200215660948447373041
A_MONT = 168698
B_MONT = 1
D_PRIME = 12181644023421730124874158521699555681764249180949974110617291017600649128846
F_SCALE = 6360561867910373094066688120553762416144456282423235903351243436111059670888

GENERATOR = (995203441582195749578291179787384436505546430278305826713579947235728471134,
             5472060717959818805561601436314318772137091100104008585924551046643952123905)
BASE = (5299619240641551281634865583518297030282874472190772894086521144482721001553,
        16950150798460657717958625567821834550301663161624707787222815936182638968203)
GENERATOR_MONT = (7, 4258727773875940690362607550498304598101071202821725296872974770776423442226)
BASE_MONT = (7117928050407583618111176421555214756675765419608405867398403713213306743542,
             14577268218881899420966779687690205425227431577728659819975198491127179315626)

IDENTITY = (0, 1)  # the twisted Edwards neutral element, and the only point with y = 1 and x = 0


def on_curve(p):
    x, y = p
    return (A_ED * x * x + y * y - 1 - D_ED * x * x * y * y) % R == 0


def ed_add(p1, p2):
    """The complete addition law of ERC-2494: one formula for addition and for doubling."""
    x1, y1 = p1
    x2, y2 = p2
    k = D_ED * x1 * x2 * y1 * y2 % R
    den_x = pow(1 + k, R - 2, R)
    den_y = pow(1 - k, R - 2, R)
    x3 = (x1 * y2 + y1 * x2) * den_x % R
    y3 = (y1 * y2 - A_ED * x1 * x2) * den_y % R
    return (x3, y3)


def ed_neg(p):
    return (-p[0] % R, p[1])


def ed_mult(k, p):
    k %= N
    acc, addend = IDENTITY, p
    while k:
        if k & 1:
            acc = ed_add(acc, addend)
        addend = ed_add(addend, addend)
        k >>= 1
    return acc


def is_miller_prime(n):
    if n < 2 or n % 2 == 0:
        return n == 2
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for a in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


# --------------------------------------------------- Edwards <-> Montgomery <-> short Weierstrass

def ed_to_mont(p):
    """(x, y) -> (u, v). Undefined at y = 1, which is where the Edwards identity and the 2-torsion sit."""
    x, y = p
    if y == 1:
        raise ValueError('point maps to infinity: y = 1 has no Montgomery image')
    u = (1 + y) * pow(1 - y, R - 2, R) % R
    v = u * pow(x, R - 2, R) % R
    return (u, v)


def mont_to_ed(p):
    u, v = p
    if u == 0:
        raise ValueError('point at infinity in Montgomery form')
    x = u * pow(v, R - 2, R) % R
    y = (u - 1) * pow(u + 1, R - 2, R) % R
    return (x % R, y)


# Short Weierstrass image of the Montgomery curve y^2 = x^3 + A x^2 + x, from x = u - A/3. The engine
# wants y^2 = x^3 + a x + b, so this is the curve whose parameters get embedded; a point (x, y) of the
# Montgomery curve is (x + A/3, y) on it... which is why the tests below go through the map twice
# rather than trusting the direction of the shift.
INV3 = pow(3, R - 2, R)
INV27 = pow(27, R - 2, R)
SW_A = (1 - A_MONT * A_MONT * INV3) % R
SW_B = (2 * pow(A_MONT, 3, R) * INV27 - A_MONT * INV3) % R


def mont_to_sw(p):
    u, v = p
    return ((u + A_MONT * INV3) % R, v)


def sw_to_mont(p):
    x, y = p
    return ((x - A_MONT * INV3) % R, y)


def on_sw(p):
    x, y = p
    return (y * y - x ** 3 - SW_A * x - SW_B) % R == 0


def sw_add(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2 and (y1 + y2) % R == 0:
        return None
    if p1 == p2:
        lam = (3 * x1 * x1 + SW_A) * pow(2 * y1, R - 2, R) % R
    else:
        lam = (y2 - y1) * pow(x2 - x1, R - 2, R) % R
    x3 = (lam * lam - x1 - x2) % R
    y3 = (lam * (x1 - x3) - y1) % R
    return (x3, y3)


def sw_mult(k, p):
    k %= N
    acc, addend = None, p
    while k:
        if k & 1:
            acc = sw_add(acc, addend)
        addend = sw_add(addend, addend)
        k >>= 1
    return acc


def ed_to_sw(p):
    return mont_to_sw(ed_to_mont(p))


def sw_to_ed(p):
    return mont_to_ed(sw_to_mont(p))


# --------------------------------------------------------------------------- scalar multiplication
# The card plan needs the ladder in the Weierstrass image to agree with the Edwards double-and-add.
# `mul_add` is the Montgomery-ladder form the engine-free fallback would use; the Weierstrass route is
# what CurveMath.pointMultiply does, so the two are compared here rather than assumed.

def clamped_scalar(seed):
    """Semaphore's prune of a 32-byte hash, little-endian, mod l, with the cofactor folded in."""
    b = bytearray(seed)
    b[0] &= 0xF8
    b[31] &= 0x7F
    b[31] |= 0x40
    return int.from_bytes(bytes(b), 'little')


def _java_array(name, value, indent='    '):
    hexed = value.to_bytes(32, 'big').hex()
    parts = ['(byte)0x%s' % hexed[k:k + 2] for k in range(0, 64, 2)]
    lines, line = [], '%sstatic final byte[] %s = {' % (indent, name)
    for k in range(0, len(parts), 8):
        chunk = ', '.join(parts[k:k + 8])
        if len(line) + len(chunk) + 2 > 100:
            lines.append(line)
            line = indent + '    ' + chunk + ','
        else:
            line += ('\n' if line.endswith('{') else ' ') + chunk + ','
    lines.append(line.rstrip(','))
    return '\n'.join(lines) + '\n' + indent + '};'


def _print_java():
    gx, gy = ed_to_sw(BASE)
    params = (R.to_bytes(32, 'big') + SW_A.to_bytes(32, 'big') + SW_B.to_bytes(32, 'big')
              + b'\x04' + gx.to_bytes(32, 'big') + gy.to_bytes(32, 'big') + L.to_bytes(32, 'big'))
    print('    // Generated by bjj.py --java from the ERC-2494 parameters; do not hand edit.')
    print('    // p | a | b | 04 Gx Gy | l, the CurveMath domain parameters for the short Weierstrass')
    print('    // image of Baby Jubjub. The scalar reduces modulo l, the order of this generator: the')
    print('    // cofactor 8 belongs to the curve, not to the subgroup this point generates.')
    hexed = params.hex()
    parts = ['(byte)0x%s' % hexed[k:k + 2] for k in range(0, len(hexed), 2)]
    print('    static final byte[] PARAMS = {')
    for k in range(0, len(parts), 8):
        print('      ' + ', '.join(parts[k:k + 8]) + ',')
    print('    };')
    print()
    print('    /** Offset of the generator inside PARAMS, and of the subgroup order after it. */')
    print('    static final short G = 96;')
    print('    static final short ORDER = 161;')
    print()
    print('    /** A_montgomery / 3, subtracted from X to get back to the Montgomery u. */')
    print(_java_array('A_OVER_3', A_MONT * INV3 % R).rstrip('\n'))
    print()
    print('    /** r - 2, the Fermat exponent: inversion is x^(r-2), which needs no special case for 0. */')
    print(_java_array('R_MINUS_2', R - 2).rstrip('\n'))


def main():
    fails = []

    def check(name, ok, detail=''):
        print('  %-46s %s%s' % (name, 'ok' if ok else 'FAIL', '  ' + detail if detail else ''))
        if not ok:
            fails.append(name)

    print('curve parameters')
    check('r is prime', is_miller_prime(R))
    check('l is prime', is_miller_prime(L))
    check('n = h * l', N == H * L)
    check('a != 0, d != 0, a != d', A_ED and D_ED and A_ED != D_ED)
    # a square and d a non-square is what makes the one formula above work for every pair of points:
    # then 1 - d*x1*x2*y1*y2 and 1 + d*x1*x2*y1*y2 are never 0, so there is nothing to special-case.
    check('a is a square and d is not (complete addition law)',
          pow(A_ED, (R - 1) // 2, R) == 1 and pow(D_ED, (R - 1) // 2, R) == R - 1)
    check('Montgomery A = 2(a+d)/(a-d)', 2 * (A_ED + D_ED) * pow(A_ED - D_ED, R - 2, R) % R == A_MONT)
    # The reduced form is x = x'/s, y = y' with s = -f, which needs s^2 = -a and then d' = d/s^2.
    check("reduced form: f^2 = -a", pow(F_SCALE, 2, R) == (-A_ED) % R)
    check("reduced form: d' = -d/a", (-D_ED * pow(A_ED, R - 2, R)) % R == D_PRIME)

    print('group structure')
    check('G on the curve', on_curve(GENERATOR))
    check('B on the curve', on_curve(BASE))
    check('B = 8G', ed_mult(H, GENERATOR) == BASE)
    check('l * B = O', ed_mult(L, BASE) == IDENTITY)
    check('n * G = O', ed_mult(N, GENERATOR) == IDENTITY)
    check('l * G has order 8 (G is not in the prime subgroup)',
          ed_mult(L, GENERATOR) != IDENTITY and ed_mult(8, ed_mult(L, GENERATOR)) == IDENTITY)
    print('ERC-2494 test cases')
    p1 = (17777552123799933955779906779655732241715742912184938656739573121738514868268,
          2626589144620713026669568689430873010625803728049924121243784502389097019475)
    p2 = (16540640123574156134436876038791482806971768689494387082833631921987005038935,
          20819045374670962167435360035096875258406992893633759881276124905556507972311)
    check('Test 1 addition', ed_add(p1, p2) == (
        7916061937171219682591368294088513039687205273691143098332585753343424131937,
        14035240266687799601661095864649209771790948434046947201833777492504781204499))
    check('Test 2 doubling', ed_add(p1, p1) == (
        6890855772600357754907169075114257697580319025794532037257385534741338397365,
        4338620300185947561074059802482547481416142213883829469920100239455078257889))
    check('Test 3 doubling the identity', ed_add(IDENTITY, IDENTITY) == IDENTITY)
    check('Test 4 membership', on_curve(IDENTITY) and not on_curve((1, 0)))
    check('Test 5 B = 8G', ed_mult(H, GENERATOR) == BASE)
    check('Test 6 l * B = O', ed_mult(L, BASE) == IDENTITY)
    check('P + (-P) = O', ed_add(p1, ed_neg(p1)) == IDENTITY)
    check('O + P = P', ed_add(IDENTITY, p1) == p1)

    print('forms of the curve')
    check('G maps to the published Montgomery G', ed_to_mont(GENERATOR) == GENERATOR_MONT,
          str(ed_to_mont(GENERATOR)))
    check('B maps to the published Montgomery B', ed_to_mont(BASE) == BASE_MONT)
    check('Montgomery -> Edwards round trip on the base point', mont_to_ed(BASE_MONT) == BASE)
    check('the Weierstrass image of B is on it', on_sw(ed_to_sw(BASE)),
          'a=%x b=%x' % (SW_A, SW_B))
    check('the Weierstrass image of G is on it', on_sw(ed_to_sw(GENERATOR)))
    check('identity has no Montgomery image', _raises(lambda: ed_to_mont(IDENTITY)))
    check('no denominator vanishes over random pairs', _no_zero_denominators())
    check('the identity is the only point of the group with y = 1',
          # a*x^2 + 1 = 1 + d*x^2 forces (a-d)x^2 = 0, and a != d, so x = 0; the map loses nothing else
          all(q[1] != 1 for q in _sample_points(200) if q != IDENTITY))

    print('scalar multiplication agrees across the models')
    rnd = random.Random(20260206)
    for i in range(6):
        k = rnd.randrange(1, L)
        left = ed_mult(k, BASE)
        via = sw_to_ed(sw_mult(k, ed_to_sw(BASE)))
        check('random k #%d, Edwards vs Weierstrass image' % i, left == via)
    for i in range(3):
        k = rnd.randrange(1, N)
        check('random k #%d on the whole group (cofactor part included)' % i,
              ed_mult(k, GENERATOR) == sw_to_ed(sw_mult(k, ed_to_sw(GENERATOR))))

    print('cofactor and subgroup')
    k = rnd.randrange(1, L)
    p = ed_mult(k, BASE)
    check('any scalar times B is in the prime subgroup', ed_mult(L, p) == IDENTITY)
    q = ed_mult(clamped_scalar(hashlib.sha256(b'semaphore').digest()), BASE)
    check('a Semaphore-pruned scalar times B is in the prime subgroup', ed_mult(L, q) == IDENTITY)
    check('clamping makes the scalar a multiple of the cofactor',
          clamped_scalar(hashlib.sha256(b'semaphore').digest()) % H == 0)
    t = ed_mult(N // H, GENERATOR)
    check('there is a point of order 8, so cofactor rejection is real',
          t != IDENTITY and ed_mult(8, t) == IDENTITY)

    print()
    if fails:
        print('%d FAILURES: %s' % (len(fails), ', '.join(fails)))
        return 1
    print('all checks passed')
    return 0


def _sample_points(count, rnd=None):
    rnd = rnd or random.Random(7)
    out, p = [], IDENTITY
    for _ in range(count):
        p = ed_add(p, ed_mult(rnd.randrange(1, N), BASE))
        out.append(p)
    return out


def _no_zero_denominators(count=200):
    pts = _sample_points(count, random.Random(11))
    for p1, p2 in zip(pts, pts[1:]):
        k = D_ED * p1[0] * p2[0] * p1[1] * p2[1] % R
        if (1 + k) % R == 0 or (1 - k) % R == 0:
            return False
    return True


def _raises(fn):
    try:
        fn()
    except ValueError:
        return True
    return False


if __name__ == '__main__':
    if '--java' in sys.argv:
        _print_java()
        sys.exit(0)
    sys.exit(main())
