"""ed25519 public keys through a short Weierstrass curve.

ed25519 (-x^2 + y^2 = 1 + d x^2 y^2) is birational to the Montgomery curve
v^2 = u^3 + 486662 u^2 + u and therefore to a short Weierstrass curve over the same field. A generic
EC engine that takes its curve from caller-supplied domain parameters can thus compute ed25519 public
keys: multiply the image of the ed25519 base point by the scalar, then map the result back. Measured
on a JCOP 4 card at 5.5 ms per multiplication, exact including the sign of x, which the u-only
X25519 ladder cannot give.

The maps, with A = 486662 and everything mod p:

    phi(x_e, y_e) = (u + A/3, L u / x_e)      u = (1 + y_e) / (1 - y_e)
    phi^-1(X, Y)  = (L u / Y, (u - 1) / (u + 1))   u = X - A/3

L is either square root of -486664; the generator here is built with one particular root and every
later use has to keep it, because the other root gives the negated generator. L^2 is forced by the
curve equations: with x_e^2 = (y_e^2 - 1)/(1 + d y_e^2) and u = (1+y_e)/(1-y_e), substituting into
v^2 = u^3 + A u^2 + u leaves v^2 = L^2 u^2 / x_e^2 with L^2 = -4/(1+d) = -486664.

Two things the card enforces that the maths does not: the scalar has to be below the group order
(reduce mod n, which is free because the generator has order n), and the point handed in has to be on
the curve. The maps are undefined at the identity, at the points with x_e = 0 and at u = +-1, which
is the small-order torsion; a SLIP-0010 key never lands there but a guard is cheap.

    python3 w255.py            validate the maps against the cryptography package
    python3 w255.py --java     emit the Java byte arrays a card implementation needs
    python3 w255.py --json     same values as JSON
"""
import hashlib
import json
import re
import os
import sys

p = 2**255 - 19
A = 486662
d = -121665 * pow(121666, -1, p) % p
n = 2**252 + 27742317777372353535851937790883648493
cofactor = 8

wa = (3 - A * A) * pow(3, -1, p) % p
wb = (2 * A**3 - 9 * A) * pow(27, -1, p) % p
third_A = A * pow(3, -1, p) % p


def sqrt_c(q):
    """q must be a square. p is 5 mod 8, so one correction step suffices."""
    r = pow(q, (p + 3) // 8, p)
    if (r * r - q) % p:
        r = r * pow(2, (p - 1) // 4, p) % p
    if (r * r - q) % p:
        raise ValueError('not a square')
    return r


L = sqrt_c(-486664 % p)


def recover_x(y, sign):
    x2 = (y * y - 1) * pow(d * y * y + 1, -1, p) % p
    if x2 == 0:
        return 0 if sign == 0 else None
    x = pow(x2, (p + 3) // 8, p)
    if (x * x - x2) % p:
        x = x * pow(2, (p - 1) // 4, p) % p
    if (x * x - x2) % p:
        return None
    if x % 2 != sign:
        x = p - x
    return x


base_y = 4 * pow(5, -1, p) % p
base_x = recover_x(base_y, 0)


def phi(point):
    xe, ye = point
    u = (1 + ye) * pow(1 - ye, -1, p) % p
    return ((u + third_A) % p, L * u % p * pow(xe, -1, p) % p)


def phi_inv(point):
    X, Y = point
    u = (X - third_A) % p
    return (L * u % p * pow(Y, -1, p) % p, (u - 1) * pow(u + 1, -1, p) % p)


generator = phi((base_x, base_y))


def add(P, Q):
    if P is None:
        return Q
    if Q is None:
        return P
    x1, y1 = P
    x2, y2 = Q
    if x1 == x2 and (y1 + y2) % p == 0:
        return None
    slope = (3 * x1 * x1 + wa) * pow(2 * y1, -1, p) if P == Q else (y2 - y1) * pow(x2 - x1, -1, p)
    slope %= p
    x3 = (slope * slope - x1 - x2) % p
    return (x3, (slope * (x1 - x3) - y1) % p)


def multiply(k, point=generator):
    result = None
    k %= n
    while k:
        if k & 1:
            result = add(result, point)
        point = add(point, point)
        k >>= 1
    return result


def scalar_from_seed(seed):
    """RFC 8032 expansion of a 32 byte secret, as an integer for a big-endian EC engine."""
    h = bytearray(hashlib.sha512(seed).digest()[:32])
    h[0] &= 0xF8
    h[31] &= 0x7F
    h[31] |= 0x40
    return int.from_bytes(h, 'little')


def encode(point):
    """RFC 8032 encoding: little-endian y with the parity of x in the top bit."""
    xe, ye = point
    out = bytearray(ye.to_bytes(32, 'little'))
    if xe & 1:
        out[31] |= 0x80
    return bytes(out)


def public_key(seed):
    return encode(phi_inv(multiply(scalar_from_seed(seed))))


def public_key_from_point(X, Y):
    """What the host does with the point the card returns, or what the card does before answering."""
    return encode(phi_inv((X, Y)))


def slip10_master(seed):
    import hmac
    h = hmac.new(b'ed25519 seed', seed, hashlib.sha512).digest()
    return h[:32], h[32:]


JAVA_IMPL = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                         'src/im/status/keycard/edpoc/Weierstrass25519.java')


def java_arrays(source):
    """The byte arrays of a Java file, as ints, keyed by name."""
    found = {}
    for name, body in re.findall(r'static final byte\[\] (\w+) = \{(.*?)\};', source, re.S):
        found[name] = int.from_bytes(bytes(int(x, 16) for x in re.findall(r'0x([0-9a-f]{2})', body)), 'big')
    return found


def field_at(blob, offset, length):
    """The length-byte field of a big-endian blob at the given byte offset."""
    return (blob >> (8 * (bit_len_bytes(blob) - offset - length))) & ((1 << (8 * length)) - 1)


def bit_len_bytes(blob):
    return (blob.bit_length() + 7) // 8


def validate_java(path=JAVA_IMPL):
    """The card embeds these constants rather than deriving them, so check they came out of this file.

    The emitter chunks bytes into lines, which is exactly the kind of code that drops a separator and
    shifts every later value by one, and a shifted constant is a wrong key rather than an error.
    """
    source = open(path).read()
    got = java_arrays(source)
    params = got.get('PARAMS')

    checks = [
        ('PARAMS is p | a | b | 04 Gx Gy | r', params == int.from_bytes(
            p.to_bytes(32, 'big') + wa.to_bytes(32, 'big') + wb.to_bytes(32, 'big')
            + b'\x04' + generator[0].to_bytes(32, 'big') + generator[1].to_bytes(32, 'big')
            + n.to_bytes(32, 'big'), 'big')),
        ('G points at the generator', field_at(params, 96, 65)
         == int.from_bytes(b'\x04' + generator[0].to_bytes(32, 'big')
                           + generator[1].to_bytes(32, 'big'), 'big')),
        ('ORDER points at r', field_at(params, 161, 32) == n),
        ('PARAMS holds exactly those five fields', params.bit_length() <= 8 * 193
         and params >= 1 << (8 * 192)),
        ('the map constant L', got.get('MAP_L') == L),
        ('the map constant A/3', got.get('MAP_A_OVER_3') == third_A),
        ('ONE', got.get('ONE') == 1),
    ]
    return checks


def validate(rounds=8):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    checks = [
        ('base point x is the one in RFC 8032', base_x == 15112221349535400772501151409588531511454012693041857206046113283949847762202),
        ('base point satisfies the Edwards equation', (-base_x**2 + base_y**2 - 1 - d * base_x**2 * base_y**2) % p == 0),
        ('L^2 == -486664', L * L % p == (-486664) % p),
        ('the generator is on the Weierstrass curve',
         (generator[1]**2 - (generator[0]**3 + wa * generator[0] + wb)) % p == 0),
        ('phi and phi_inv undo each other', phi_inv(generator) == (base_x, base_y)),
        ('the generator has order n', multiply(n) is None),
    ]
    exact = all(public_key(seed) == Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes_raw()
                for seed in (os.urandom(32) for _ in range(rounds)))
    checks.append(('derived public keys match the cryptography package (%d random keys)' % rounds, exact))

    checks.extend(validate_java())

    vector = slip10_master(bytes(range(16)))[0]
    checks.append(('SLIP-0010 test vector 1 at m',
                   public_key(vector) == bytes.fromhex('a4b2856bfec510abab89753fac1ac0e1112364e7d250545963f135f2a33188ed')))
    return checks


def java_bytes(value, length=32):
    b = value.to_bytes(length, 'big') if isinstance(value, int) else value
    return ', '.join('(byte)0x%02x' % x for x in b)


def java_array(name, value, length=32):
    fields = java_bytes(value, length).split(', ')
    lines = ['    ' + ', '.join(fields[i:i + 8]) for i in range(0, len(fields), 8)]
    return '  static final byte[] %s = {\n%s\n  };' % (name, ',\n'.join(lines))


def java_constants():
    """The byte arrays the card side embeds, so no constant is ever hand-copied."""

    generator_x962 = b'\x04' + generator[0].to_bytes(32, 'big') + generator[1].to_bytes(32, 'big')
    blob = ', '.join([java_bytes(p), java_bytes(wa), java_bytes(wb),
                             java_bytes(generator_x962, 65), java_bytes(n)]).split(', ')
    lines = ['    ' + ', '.join(blob[i:i + 8]) for i in range(0, len(blob), 8)]

    doc = ('  /**\n'
           '   * The domain parameters CurveMath wants, in the order its constructor reads them:\n'
           '   * p | a | b | 04 Gx Gy | r. The generator is an ANSI X9.62 uncompressed point, so\n'
           '   * two bytes longer than the fields around it.\n'
           '   */\n')

    params = (doc + '  static final byte[] PARAMS = {\n' + ',\n'.join(lines) + '\n  };\n\n'
              + '  static final short G = 96;\n'
              + '  static final short ORDER = 161;')

    return '\n\n'.join([params, java_array('MAP_L', L), java_array('MAP_A_OVER_3', third_A),
                              java_array('ONE', 1),
                              '  /** The curve has this cofactor, its generator does not: scalars\n'
                              '   * reduce modulo r. */\n'
                              '  static final byte COFACTOR = %d;' % cofactor])


if __name__ == '__main__':
    if '--java' in sys.argv:
        print(java_constants())
    elif '--json' in sys.argv:
        print(json.dumps({'p': p, 'a': wa, 'b': wb, 'n': n, 'Gx': generator[0], 'Gy': generator[1],
                          'L': L, 'third_A': third_A}, indent=1))
    else:
        for name, ok in validate():
            print('%-58s %s' % (name, 'ok' if ok else 'FAILED'))
