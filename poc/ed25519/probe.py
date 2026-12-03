#!/usr/bin/env python3
"""What this card can and cannot do for ed25519, measured rather than inferred.

Answers, in order:

  1. whether the module builds its keys at all, and in which memory
  2. what setS() stores, and the fact that nothing turns a secret into an ed25519 point
  3. whether signatures follow RFC 8032, and whether the 32-byte digest Keycard would be given is
     signed as plain Ed25519 over those 32 bytes
  4. whether on-card SLIP-0010 derivation matches the spec test vectors, using the X25519 ladder as
     a scalar multiplication to get the public key out (the only way available)
  5. end to end: derive a path, sign a digest, recover the public key a host would derive an
     address from, with the sign of x resolved by checking the signature
  6. timings, since the module is documented at ~220ms per signature and this card is slower
  7. X25519, for a future ECDH: the vendored ladder, then the package wrapper next to it

INSTALLATION rows are module behaviour that will not change, recorded so the integration plan can
rely on it. Exits non-zero only on a real failure.

Which build of `im.status.keycard.math` the card holds is stated rather than guessed —
`PROBE_MATH=jcop|soft` — and the run fails if the card disagrees, because a section that quietly
skips itself is how a missing wrapper passes.
"""
import atexit
import hashlib
import hmac
import os
import sys
import threading
import time

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from smartcard.System import readers

import w255

AID = bytes.fromhex('A000000804000901')

INS_INFO = 0xA0
INS_LOAD_SEED = 0xB0
INS_SET_PATH = 0xB1
INS_GET_PUBKEY = 0xB2
INS_SIGN = 0xB4
INS_DERIVE_PUBKEY = 0xB6
INS_DERIVE_PUBKEY_EDWARDS = 0xB8
INS_FIELD = 0xD0
INS_ED_MULT = 0xD2
INS_ED_STATE = 0xD4
INS_DERIVE_PUBKEY_W255 = 0xBA
INS_W255_PUBKEY = 0xDA
INS_ED_SHIM_SIGN = 0xDC
INS_ED_SHIM_VERIFY = 0xDE
INS_X25519 = 0xE0

FIELD_MUL = 0
FIELD_ADD = 1
FIELD_SUB = 2
FIELD_REDUCE = 3


# A T=1 reader stops waiting long before a slow card stops working. Observed on this ACR39U: an
# 11.4 s command answers, one of about 15 s comes back as SCARD_E_NOT_TRANSACTED and leaves the
# reader needing a re-insertion. Nothing here is allowed to ask for more than this in one command.
READER_BLOCK_WAIT_MS = 8000

# Last resort: a command that runs longer than this means the run is stuck, so it says so and quits
# instead of hanging until someone pulls the card. 0 disables it. Forcing the slow sections means the
# caller has a reader they trust, so there is no watchdog by default in that case.
FORCE = os.environ.get('PROBE_FORCE') == '1'
TRACE = os.environ.get('PROBE_TRACE') == '1'
COMMAND_WATCHDOG_S = float(os.environ.get('PROBE_TIMEOUT', '0' if FORCE else '30'))

# How much card work one run will sit through, however it is chopped up. The software reducer needs
# about five minutes for an Edwards derivation, which is worth having but not by default.
WORK_BUDGET_MS = float(os.environ.get('PROBE_WORK_BUDGET_MS', '60000'))

# Which im.status.keycard.math the card is running. Both builds have the same AID, version and API, so
# nothing on the card says which one it holds and the run has to be told: guessing would let a missing
# wrapper pass for the wrong reason. INFO byte 5 (point multiplication) is what a build owes; bytes 3
# (ed25519) and 4 (X25519) are platform modules the package wraps where it finds them, and a platform can
# simply not have them -- JCOP4 does not -- so they are reported rather than required.
MATH_BUILD = os.environ.get('PROBE_MATH', 'jcop')
MODULE_CAPS = {'jcop': (None, None, 1), 'soft': (0, 0, 0)}
P25519 = 2**255 - 19

# SLIP-0010 test vector 1, with the public keys the card has to produce
SLIP10_SEED = bytes.fromhex('000102030405060708090a0b0c0d0e0f')
SLIP10_VECTOR = [
    ([], 'a4b2856bfec510abab89753fac1ac0e1112364e7d250545963f135f2a33188ed'),
    ([0x80000000], '8c8a13df77a28f3445213a0f432fde644acaa215fc72dcdf300d5efaa85d350c'),
    ([0x80000000, 0x80000001], '1932a5270f335bed617d5b935c80aedb1a35bd9fc1e31acafd5372c30f5c1187'),
    ([0x80000000, 0x80000001, 0x80000002], 'ae98736566d30ed0e9d2f4486a64bc95740d89c7db33f52121f8ea8f76ff0fc1'),
    ([0x80000000, 0x80000001, 0x80000002, 0x80000002],
     '8abae2d66361c879b900d204ad2cc4984fa2aa344dd7ddc46007329ac76c429c'),
]

# RFC 8032 section 7.1 seeds and messages. Expected values come from the host implementation, so a
# mistake here cannot quietly agree with a mistake on the card.
RFC8032 = [
    ('9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60', ''),
    ('4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb', '72'),
    ('c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7', 'af82'),
]

results = []


def report(name, ok, detail=''):
    results.append(ok)
    print('  %-56s %s %s' % (name, 'PASS' if ok else 'FAIL', detail))


def note(name, detail):
    print('  %-56s %s %s' % (name, 'NOTE', detail))


class Card:
    def __init__(self):
        reader = readers()
        if not reader:
            sys.exit('no PC/SC reader')
        self.conn = reader[0].createConnection()
        self.conn.connect()
        atexit.register(self.close)
        self.in_flight = None
        threading.Thread(target=self.watchdog, daemon=True).start()
        res, sw1, sw2 = self.conn.transmit([0, 0xA4, 4, 0, len(AID)] + list(AID) + [0])
        if (sw1 << 8 | sw2) != 0x9000:
            sys.exit('cannot select %s: %04X (run deploy.sh)' % (AID.hex(), sw1 << 8 | sw2))

    def close(self):
        try:
            # No argument: pyscard's disconnect takes none, and its default disposition unpowers the
            # card, which is the reset the next run and the next program need. Passing one here was a
            # TypeError the except below swallowed, so nothing was ever reset.
            self.conn.disconnect()
        except Exception:
            pass

    def watchdog(self):
        while True:
            time.sleep(0.5)
            if COMMAND_WATCHDOG_S <= 0:
                return
            item = self.in_flight
            if item and time.time() - item[1] > COMMAND_WATCHDOG_S:
                sys.stderr.write('\nstuck on %s for %.0f s. The card may still be working on it; the '
                                 'reader will not recover on its own, so re-insert the card.\n'
                                 'Re-run with PROBE_FORCE=1 to allow slow commands, or PROBE_TIMEOUT='
                                 'to change this limit.\n' % (item[0], time.time() - item[1]))
                sys.stderr.flush()
                os._exit(124)

    def exchange(self, ins, p1=0, p2=0, data=b'', expect=0):
        what = 'INS %02X p1=%02X p2=%02X lc=%d' % (ins, p1, p2, len(data))
        if TRACE:
            print('  >> ' + what, flush=True)
        self.in_flight = (what, time.time())
        apdu = [0x00, ins, p1, p2]
        if data:
            apdu += [len(data)] + list(data)
        if expect:
            apdu.append(0x00)
        try:
            res, sw1, sw2 = self.conn.transmit(apdu)
        finally:
            self.in_flight = None
        return bytes(res), (sw1 << 8) | sw2

    def timed(self, ins, p1=0, p2=0, data=b'', expect=0):
        start = time.time()
        resp, sw = self.exchange(ins, p1, p2, data, expect)
        return resp, sw, (time.time() - start) * 1000


def segmented_edwards(card, scalar_le, step_ms):
    """Runs one Edwards scalar multiplication as a sequence of short commands and returns
    (public key, sw, total ms, doublings per command). The card keeps the accumulator between them, so
    only the wall clock is given up, never the reader's block wait."""
    steps = max(1, min(255, int(READER_BLOCK_WAIT_MS / 4 / max(step_ms, 0.01))))
    start = time.time()
    out, sw, first = card.timed(INS_ED_STATE, 0, steps, scalar_le, expect=2)

    # The op-count estimate of one iteration is several times optimistic on the software reducer, so
    # from here on the chunk is sized by what the first one actually cost.
    steps = max(1, min(255, int(READER_BLOCK_WAIT_MS / 4 / max(first / steps, 0.01))))

    remaining = int.from_bytes(out, 'big') if sw == 0x9000 else None
    while remaining:
        out, sw = card.exchange(INS_ED_STATE, 1, min(steps, remaining), expect=2)
        remaining = int.from_bytes(out, 'big') if sw == 0x9000 else None
    key, sw = card.exchange(INS_ED_STATE, 2, 0, expect=1)
    return (key if sw == 0x9000 else None), sw, (time.time() - start) * 1000, steps


def slip10_derive(seed, path):
    i = hmac.new(b'ed25519 seed', seed, hashlib.sha512).digest()
    key, chain = i[:32], i[32:]

    for index in path:
        i = hmac.new(chain, b'\x00' + key + index.to_bytes(4, 'big'), hashlib.sha512).digest()
        key, chain = i[:32], i[32:]

    return key


def host_pubkey(seed, path):
    return Ed25519PrivateKey.from_private_bytes(slip10_derive(seed, path)).public_key().public_bytes_raw()


def edwards_candidates(u):
    """Put a Montgomery u back into Edwards form. The ladder loses the sign of x, so two points
    share one u. y = (u-1)/(u+1) inverts u = (1+y)/(1-y), the map that sends the ed25519 base point
    to u = 9."""
    d = (-121665 * pow(121666, P25519 - 2, P25519)) % P25519
    ui = int.from_bytes(u, 'little')
    y = (ui - 1) * pow(ui + 1, P25519 - 2, P25519) % P25519
    xx = (y * y - 1) * pow(d * y * y + 1, P25519 - 2, P25519) % P25519
    x = pow(xx, (P25519 + 3) // 8, P25519)

    if (x * x - xx) % P25519:
        x = x * pow(2, (P25519 - 1) // 4, P25519) % P25519

    if x == 0:
        return []

    out = []

    for parity in (0, 1):
        if (x % 2) != parity:
            x = P25519 - x

        encoded = bytearray(y.to_bytes(32, 'little'))
        encoded[31] |= parity << 7
        out.append(bytes(encoded))

    return out


def resolve(pubkeys, signature, message):
    """The candidate that verifies, which is how the sign of x is recovered."""
    for key in pubkeys:
        try:
            Ed25519PublicKey.from_public_bytes(key).verify(signature, message)
            return key
        except InvalidSignature:
            pass
    return None


def main():
    print('\n0. what this probe checks about its own arithmetic')
    for name, ok in w255.validate() + w255.params_checks():
        report(name, ok)

    card = Card()

    print('\n1. what the card allocated at install')
    info, sw = card.exchange(INS_INFO, expect=10)
    if sw != 0x9000 or len(info) < 10:
        sys.exit('INFO failed: %04X, %d bytes' % (sw, len(info)))
    have = (info[3], info[4], info[5])
    want = MODULE_CAPS[MATH_BUILD]
    report('the card runs the %s math build' % MATH_BUILD,
           all(w is None or have[i] == w for i, w in enumerate(want)),
           'INFO[3..5]=%s, expected %s: load the other CAP or run with PROBE_MATH=%s'
           % (list(have), list(want), 'soft' if MATH_BUILD == 'jcop' else 'jcop'))
    note('ed25519 signing through the library', 'present' if info[3] else 'absent')
    note('X25519, however the package found one', 'present' if info[4] else 'absent')
    report('Edwards loop available', info[6] == 1)
    note('HMAC-SHA512', 'native' if info[7] else 'the RFC 2104 route over SHA-512, checked by the derivation vectors')
    if not info[6]:
        sys.exit('\nnothing can derive a public key on this card')

    print('\n2. RFC 8032 signatures, through im.status.keycard.math.Ed25519')
    shim = info[3] == 1
    if not shim:
        note('im.status.keycard.math.Ed25519', 'absent, this math build has no ed25519 at all')
        host = None
    else:
        for seed_hex, msg_hex in RFC8032:
            raw, msg = bytes.fromhex(seed_hex), bytes.fromhex(msg_hex)
            host = Ed25519PrivateKey.from_private_bytes(raw)
            out, sw = card.exchange(INS_ED_SHIM_SIGN, 0, 0, raw + msg, expect=1)
            report('RFC 8032 over %d byte(s)' % len(msg),
                   sw == 0x9000 and out == host.sign(msg), 'sw=%04X' % sw)

        raw = bytes.fromhex(RFC8032[0][0])
        msg = bytes.fromhex(RFC8032[0][1]) or b'\x00'
        host = Ed25519PrivateKey.from_private_bytes(raw)
        pub = host.public_key().public_bytes_raw()
        signature = host.sign(msg)
        out, sw = card.exchange(INS_ED_SHIM_VERIFY, 0, 0, pub + signature + msg, expect=1)
        if sw == 0x6A81:
            # Signing multiplies the base point, which is the one thing the platform cannot get wrong.
            # Verification would multiply a point of the caller's choosing, and the platform answers a
            # point outside the r-subgroup with a different point and no exception, so a verifier has
            # to establish membership first. Absent is the honest answer until that exists.
            note('verification', 'not offered by this route, SW_FUNC_NOT_SUPPORTED')
        else:
            report('verifies what a host signed', sw == 0x9000 and out[0] == 1, 'sw=%04X' % sw)
            out, sw = card.exchange(INS_ED_SHIM_VERIFY, 0, 0,
                                    pub + bytes(64) + msg, expect=1)
            report('refuses a signature of zeroes', sw == 0x9000 and out[0] == 0, 'sw=%04X' % sw)

        _, sw, ms = card.timed(INS_ED_SHIM_SIGN, 0, 0, raw + msg, expect=1)
        note('one signature on this card', '%.0f ms' % ms)

    path_keys = info[4] == 1 and info[5] == 1
    print('\n3. SLIP-0010 on card, public key via the X25519 ladder')
    if not path_keys:
        note('SLIP-0010 path keys', 'needs the platform ladder next to the point multiplication')
    else:
        out, sw = card.exchange(INS_LOAD_SEED, 0, 0, SLIP10_SEED, expect=1)
        report('LOAD_SEED', sw == 0x9000, 'sw=%04X' % sw)

        for path, expected_hex in SLIP10_VECTOR:
            shown = 'm' + ''.join('/%dH' % (i & 0x7fffffff) for i in path)
            expected = bytes.fromhex(expected_hex)
            data = b''.join(i.to_bytes(4, 'big') for i in path)
            card.exchange(INS_SET_PATH, 0, 0, data)
            u, sw = card.exchange(INS_DERIVE_PUBKEY, expect=1)
            report('%-26s -> public key' % shown,
                   sw == 0x9000 and expected in edwards_candidates(u), 'sw=%04X' % sw)

    print('\n4. end to end: derive, sign a 32-byte digest, recover the address key')
    if not (path_keys and info[3]):
        note('end to end', 'SIGN needs an ed25519 to sign with, which this build does not have')
    else:
        digest = hashlib.sha256(b'keycard ed25519 tx').digest()
        path = [0x80000000, 0x800001f5]  # m/0H/501H, the Solana coin type
        card.exchange(INS_SET_PATH, 0, 0, b''.join(i.to_bytes(4, 'big') for i in path))

        signed, sw, ms_sign = card.timed(INS_SIGN, 0, 0, digest, expect=1)
        host_key = Ed25519PrivateKey.from_private_bytes(slip10_derive(SLIP10_SEED, path))
        card_sig = signed[32:96]
        report('SIGN returns pubkey + 64 byte signature', sw == 0x9000 and len(signed) == 96,
               'sw=%04X len=%d %.0f ms' % (sw, len(signed), ms_sign))
        report('the pubkey SIGN returns is the one for this path',
               signed[:32] == host_key.public_key().public_bytes_raw(),
               '%s' % signed[:12].hex())
        report('signature over the 32-byte digest is the host signature', card_sig == host_key.sign(digest))

        u, sw, ms_derive = card.timed(INS_DERIVE_PUBKEY, expect=1)
        recovered = resolve(edwards_candidates(u), card_sig, digest)
        report('DERIVE_PUBKEY -> two edwards candidates', sw == 0x9000 and len(u) == 32,
               'sw=%04X %.0f ms' % (sw, ms_derive))
        report('the signature resolves the sign of x', recovered is not None)
        report('recovered key is the one for m/0H/501H', recovered == host_key.public_key().public_bytes_raw(),
               (recovered or b'').hex())

        _, sw, _ = card.timed(INS_SIGN, 0, 0, digest, expect=1)
        again, _, _ = card.timed(INS_SIGN, 0, 0, digest, expect=1)
        report('signing is deterministic (RFC 8032, no random k)', again[32:96] == card_sig)

    print('\n5. timing on this card')
    if not path_keys:
        note('timing', 'nothing to time without a path derivation')
    else:
        _, _, ms = card.timed(INS_LOAD_SEED, 0, 0, SLIP10_SEED, expect=1)
        print('    LOAD_SEED (master key + pubkey)   %6.0f ms' % ms)
        _, _, ms = card.timed(INS_SET_PATH, 0, 0, b''.join(i.to_bytes(4, 'big') for i in path), expect=1)
        print('    SET_PATH, 2 levels                %6.0f ms' % ms)
        _, _, ms = card.timed(INS_DERIVE_PUBKEY, expect=1)
        print('    DERIVE_PUBKEY (1 ladder)          %6.0f ms' % ms)
        if info[3]:
            _, _, ms = card.timed(INS_SIGN, 0, 0, digest, expect=1)
            print('    SIGN                              %6.0f ms' % ms)
        if info[4]:
            alice = bytes.fromhex('77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a')
            bob_pub = bytes.fromhex('de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f')
            _, _, ms = card.timed(INS_X25519, 0, 0, alice + bob_pub, expect=1)
            print('    X25519 shared secret              %6.0f ms' % ms)
            _, _, ms = card.timed(INS_X25519, 1, 0, alice, expect=1)
            print('    X25519 public value               %6.0f ms' % ms)

    print('\n6. X25519 (RFC 7748), for a future ECDH')
    if info[4] != 1:
        note('wrapper', 'absent, the platform has no Curve25519 module to wrap')
    else:
        alice = bytes.fromhex('77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a')
        bob_priv = bytes.fromhex('5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb')
        bob_pub = bytes.fromhex('de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f')
        shared = bytes.fromhex('4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742')
        alice_pub = X25519PrivateKey.from_private_bytes(alice).public_key().public_bytes_raw()

        out, sw, ms = card.timed(INS_X25519, 0, 0, alice + bob_pub, expect=1)
        report('RFC 7748 6.1, Alice to Bob', sw == 0x9000 and out == shared,
               '%.0f ms sw=%04X' % (ms, sw))
        out, sw = card.exchange(INS_X25519, 0, 0, bob_priv + alice_pub, expect=1)
        report('RFC 7748 6.1, Bob to Alice', sw == 0x9000 and out == shared, 'sw=%04X' % sw)
        out, sw, ms = card.timed(INS_X25519, 1, 0, alice, expect=1)
        report('P1 1 gives the public value of a scalar', sw == 0x9000 and out == alice_pub,
               '%.0f ms sw=%04X' % (ms, sw))

        both = True
        for _ in range(3):
            priv = os.urandom(32)
            peer = X25519PrivateKey.generate()
            peer_pub = peer.public_key().public_bytes_raw()
            want = X25519PrivateKey.from_private_bytes(priv).exchange(peer.public_key())
            wrapped, sw1 = card.exchange(INS_X25519, 0, 0, priv + peer_pub, expect=1)
            mine, sw2 = card.exchange(INS_X25519, 1, 0, priv, expect=1)
            both = both and sw1 == 0x9000 and sw2 == 0x9000 and wrapped == want \
                and mine == X25519PrivateKey.from_private_bytes(priv).public_key().public_bytes_raw()
        report('three random pairs: secret and public value match the host', both)

        # RFC 7748 reads a peer with the top bit of the value cleared and the module does not, so a
        # wrapper that leaves it alone disagrees with every host about a peer like this one.
        high = bytes([0xff] * 32)
        out, sw = card.exchange(INS_X25519, 0, 0, priv + high, expect=1)
        report('a peer with the top bit set is read the RFC way',
               sw == 0x9000 and out == X25519PrivateKey.from_private_bytes(priv)
               .exchange(X25519PublicKey.from_public_bytes(high)), 'sw=%04X %s' % (sw, out[:12].hex()))

        # The peers the cofactor kills have no product to hand back, since the answer is the point at
        # infinity. The four u values are the whole of the 8-torsion, so between them and the two off
        # the curve these are every peer that cannot be multiplied. What is checked is that the card
        # answers each of them and is still itself afterwards.
        for i, value in enumerate(w255.SMALL_ORDER_U):
            out, sw = card.exchange(INS_X25519, 0, 0, priv + value.to_bytes(32, 'little'), expect=1)
            note('peer, small order %d' % i, 'card sw=%04X' % sw)
        for label, value in (('u=2', 2), ('u=5', 5)):
            out, sw = card.exchange(INS_X25519, 0, 0, priv + value.to_bytes(32, 'little'), expect=1)
            note('peer %s, on no curve' % label, 'card sw=%04X' % sw)

        out, sw = card.exchange(INS_X25519, 1, 0, priv, expect=1)
        report('six hostile peers and the card is still itself',
               sw == 0x9000 and out == X25519PrivateKey.from_private_bytes(priv)
               .public_key().public_bytes_raw(), 'sw=%04X' % sw)

    print('\n7. on-card Edwards derivation, which needs nothing but modular arithmetic')
    one_op = {}

    for name, op in (('modMul', FIELD_MUL), ('modAdd', FIELD_ADD), ('modSub', FIELD_SUB)):
        out, sw = card.exchange(INS_FIELD, op, 1, bytes.fromhex('%064x' % 3) + bytes.fromhex('%064x' % 5), expect=1)
        got = int.from_bytes(out, 'big') if sw == 0x9000 else None
        want = {'modMul': 15, 'modAdd': 8, 'modSub': P25519 - 2}[name]
        report('%s of 3 and 5 over 2^255-19' % name, got == want, 'sw=%04X got=%s' % (sw, got))

    # The scalar reduction the point multiplication wants, with the modulus sitting at offset 32 of the
    # buffer instead of at byte 0. The software reducer used to take its leading digits from byte 0
    # whatever offset it was handed, and no shipped caller passes an offset, so only this catches it.
    for mod_name, modulus in (('2^255-19', P25519), ('the group order', w255.n)):
        for value in (modulus, modulus + 1, P25519 - 1, (1 << 256) - 1, int.from_bytes(os.urandom(32), 'big')):
            out, sw = card.exchange(INS_FIELD, FIELD_REDUCE, 1,
                                    value.to_bytes(32, 'big') + modulus.to_bytes(32, 'big'), expect=1)
            got = int.from_bytes(out, 'big') if sw == 0x9000 else None
            report('reduce %d-bit value mod %s' % (value.bit_length(), mod_name), got == value % modulus,
                   'sw=%04X want=%x' % (sw, value % modulus))

    operands = bytes.fromhex('%064x' % 3) + bytes.fromhex('%064x' % 5)

    for name, op in (('modMul', FIELD_MUL), ('modAdd', FIELD_ADD), ('modSub', FIELD_SUB)):
        # The batch is sized from one measured operation, because the same 200 that costs 0.4 s on the
        # JCOP engine costs 15 s with the software reducer and that is past the block wait.
        _, sw, single = card.timed(INS_FIELD, op, 1, operands, expect=1)
        reps = max(1, min(200, int(READER_BLOCK_WAIT_MS / 4 / max(single, 0.01))))
        _, sw, ms = card.timed(INS_FIELD, op, reps, operands, expect=1)
        one_op[name] = ms / reps
        print('    %-8s %7.3f ms/op (%d in one command, sw=%04X)' % (name, ms / reps, reps, sw))

    # dbl-2008-hwcd is 8 muls, 3 adds, 5 subs; add-2008-hwcd-3 is 7, 4, 3; the Fermat inversion is
    # the 257 squarings and 14 multiplications of Field25519.invert, and about half of 251 bits set
    mul = one_op['modMul']
    add = one_op['modAdd']
    sub = one_op['modSub']
    model = 251 * (8 * mul + 3 * add + 5 * sub) + 126 * (7 * mul + 4 * add + 3 * sub) + 271 * mul
    print('    251 doublings + ~126 additions + the inversion predicts %.0f ms' % model)

    # The same loop in commands the reader waits for, so a card that cannot do it in one is still
    # covered. The host computes the answer, which is a check the card's own two implementations are
    # not in on.
    per_step = 8 * mul + 3 * add + 5 * sub + 0.5 * (7 * mul + 4 * add + 3 * sub)

    # Chunking cannot help with the last step: the inversion that turns the projective accumulator into
    # a y is one command whatever how the loop got there, and on a slow reducer that alone is past the
    # block wait. Forcing does not buy past this either, since the reader, not the patience, is what
    # gives up.
    finish_ms = 271 * mul

    if finish_ms > READER_BLOCK_WAIT_MS:
        note('chunked Edwards scalar multiplication',
             'impossible here: the inversion ending the loop is one command of %.0f ms' % finish_ms)
    elif model <= WORK_BUDGET_MS or FORCE:
        for label, k in (('sparse', (1 << 254) + 8), ('dense', (1 << 254) + 8 * ((1 << 16) - 1))):
            # w255 multiplies on the Weierstrass model, so the answer has to be mapped back before it
            # can be compared with what the Edwards loop gives. Both scalars have bit 254 set, which
            # the card's loop needs: it treats that bit as the implicit leading one of the accumulator.
            want = w255.encode(w255.phi_inv(w255.multiply(k)))
            got, sw, ms, steps = segmented_edwards(card, k.to_bytes(32, 'little'), per_step)
            report('%-6s scalar: chunked Edwards loop matches the host' % label, got == want,
                   '%.0f ms in %d-doubling commands, sw=%04X' % (ms, steps, sw))
    else:
        note('chunked Edwards scalar multiplication',
             'skipped, %.0f s of card work; PROBE_FORCE=1 or a larger PROBE_WORK_BUDGET_MS runs it'
             % (model / 1000))

    if model > READER_BLOCK_WAIT_MS and not FORCE:
        note('Edwards derivation and scalar multiplication',
             'skipped, %.0f ms would exceed the %d ms the reader waits; PROBE_FORCE=1 runs it anyway'
             % (model, READER_BLOCK_WAIT_MS))
    else:
        for path_elems, expected in SLIP10_VECTOR:
            card.exchange(INS_SET_PATH, 0, 0, b''.join(i.to_bytes(4, 'big') for i in path_elems), expect=1)
            out, sw, ms = card.timed(INS_DERIVE_PUBKEY_EDWARDS, expect=1)
            label = 'm' + ''.join('/%dH' % (i - 0x80000000) for i in path_elems)
            got = out[:32].hex() if sw == 0x9000 else '%04X' % sw
            report('%-26s exact, no sign ambiguity' % label, got == expected, '%.0f ms' % ms)

        # The ladder and the Edwards loop are unrelated pieces of the card, so agreeing on the same
        # point is a check that does not use the host's arithmetic at all. u = (1+y)/(1-y).
        for label, k in (('sparse', (1 << 254) + 8), ('dense', (1 << 254) + 8 * ((1 << 16) - 1))):
            out, sw = card.exchange(INS_ED_MULT, 0, 0, k.to_bytes(32, 'little'), expect=1)
            y = int.from_bytes(out[:32], 'little') & ((1 << 255) - 1)
            xd, xd_sw = card.exchange(INS_X25519, 1, 0, k.to_bytes(32, 'little'), expect=1)
            u = int.from_bytes(xd, 'little')
            report('%-6s scalar: Edwards loop and ladder reach one point' % label,
                   sw == 0x9000 and xd_sw == 0x9000 and
                   (1 + y) % P25519 == u * (1 - y) % P25519, 'sw=%04X/%04X' % (sw, xd_sw))

    print('\n8. the public key from the card point multiplication, mapped back on card')

    if info[5] != 1:
        note('the point multiplication', 'absent, the applet derives with its own Edwards loop')
    else:
        report('math package exports the point multiplication', True)

        # These vectors are keys of one particular seed, and the sections that load it are gated on
        # platform modules a card may not have, so this one loads its own.
        card.exchange(INS_LOAD_SEED, 0, 0, SLIP10_SEED, expect=1)

        for i in range(4):
            seed = os.urandom(32)
            k = w255.scalar_from_seed(seed).to_bytes(32, 'little')
            out, sw = card.exchange(INS_W255_PUBKEY, 0, 0, k, expect=1)
            ed, ed_sw = card.exchange(INS_ED_MULT, 0, 0, k, expect=1)
            want = w255.public_key(seed)
            report('random key %d: engine, Edwards loop and software agree' % i,
                   sw == 0x9000 and out == want and ed_sw == 0x9000 and ed == want,
                   'sw=%04X/%04X' % (sw, ed_sw))

        for path_elems, expected_hex in SLIP10_VECTOR:
            card.exchange(INS_SET_PATH, 0, 0, b''.join(i.to_bytes(4, 'big') for i in path_elems), expect=1)
            out, sw, ms = card.timed(INS_DERIVE_PUBKEY_W255, expect=1)
            label = 'm' + ''.join('/%dH' % (i - 0x80000000) for i in path_elems)
            report('%-26s exact, nothing computed off card' % label,
                   sw == 0x9000 and out[:32].hex() == expected_hex, '%.0f ms' % ms)

        for label, k in (('zero', bytes(32)), ('the order itself', w255.n.to_bytes(32, 'little'))):
            out, sw = card.exchange(INS_W255_PUBKEY, 0, 0, k, expect=1)
            report('%s is refused, not mapped' % label, sw == 0x6594, 'sw=%04X' % sw)

    print('\n%d/%d checks passed' % (sum(1 for r in results if r), len(results)))
    return 0 if all(results) else 1


if __name__ == '__main__':
    sys.exit(main())
