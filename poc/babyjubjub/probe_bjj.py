#!/usr/bin/env python3
"""Baby Jubjub on this card: what the EC engine makes of a curve it has never heard of.

The engine is handed the short Weierstrass image of the curve ERC-2494 defines and multiplies the
image of the base point. Everything here is a comparison against bjj.py, which is itself checked
against the published test vectors, so a mismatch says the card and the model disagree rather than
that both are wrong.

Three numbers matter and the run is organised around getting them separately: the multiplication, the
multiplication plus the map back to Edwards coordinates, and the difference between them, which is
what a card that answers in Edwards coordinates would pay.

Scalar order is big-endian on this wire, which is the engine's own convention and not Semaphore's:
the pruned Semaphore scalar is little-endian, and it is the host's job to say which one it means.
"""
import atexit
import hashlib
import os
import random
import sys
import time

from smartcard.System import readers

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bjj

AID = bytes.fromhex('A000000804000B01')
INS_INFO = 0xA0
INS_BJJ_PUBKEY = 0xF0
TIMEOUT_S = float(os.environ.get('PROBE_TIMEOUT', '25'))


class Card:
    def __init__(self, aid=None):
        aid = AID if aid is None else bytes.fromhex(aid) if isinstance(aid, str) else aid
        rd = readers()
        if not rd:
            sys.exit('no PC/SC reader')
        self.conn = rd[0].createConnection()
        self.conn.connect()
        atexit.register(self.close)
        res, sw1, sw2 = self.conn.transmit([0, 0xA4, 4, 0, len(aid)] + list(aid) + [0])
        if (sw1 << 8 | sw2) != 0x9000:
            sys.exit('cannot select %s: %04X (is that applet loaded?)' % (aid.hex(), sw1 << 8 | sw2))

    def close(self):
        try:
            self.conn.disconnect(3)
        except Exception:
            pass

    def exchange(self, ins, p1=0, data=b'', p2=0, expect=0):
        started = time.time()
        apdu = [0x00, ins, p1, p2]
        if data:
            apdu += [len(data)] + list(data)
        if expect:
            apdu.append(0x00)
        res, sw1, sw2 = self.conn.transmit(apdu)
        elapsed = (time.time() - started) * 1000
        if elapsed > TIMEOUT_S * 1000:
            print('  note: this command took %.0f ms, close to what this reader waits for' % elapsed)
        return bytes(res), sw1 << 8 | sw2, elapsed


FAILS = []
TOTAL = [0]


def report(name, ok, detail=''):
    TOTAL[0] += 1
    print('  %-52s %s%s' % (name, 'ok' if ok else 'FAIL', '  ' + detail if detail else ''))
    if not ok:
        FAILS.append(name)


def note(name, why):
    print('  %-52s absent  %s' % (name, why))


def main():
    card = Card()

    info, sw, _ = card.exchange(INS_INFO, expect=1)
    if info[:2] != b'BJ':
        sys.exit('not the Baby Jubjub applet (%s, sw=%04X): deploy poc/babyjubjub/card'
                 % (info[:2], sw))
    has_point_multiply = info[3] == 1
    print('card: bjjpoc v%d, point multiplication %s'
          % (info[2], 'yes' if has_point_multiply else 'no'))

    if not has_point_multiply:
        note('Baby Jubjub point multiply', 'the loaded math package has no CurveMath')
        print('\n0/0 checks passed')
        return 0

    sw_g = bjj.ed_to_sw(bjj.BASE)
    print('\n1. the domain parameters the card was built with')
    # A scalar of 1 makes the engine echo its own generator, which is the cheapest way to find out
    # whether the constants the applet embeds are the ones bjj.py derived.
    out, sw, ms = card.exchange(INS_BJJ_PUBKEY, 0, (1).to_bytes(32, 'big'), expect=1)
    report('scalar 1 returns the embedded generator', sw == 0x9000 and len(out) == 65,
           'sw=%04X %d ms' % (sw, ms))
    if sw == 0x9000:
        card_gx = int.from_bytes(out[1:33], 'big')
        card_gy = int.from_bytes(out[33:65], 'big')
        report('generator x = the Weierstrass image of the ERC-2494 base point', card_gx == sw_g[0])
        report('generator y = the Weierstrass image of the ERC-2494 base point', card_gy == sw_g[1])
        report('the engine accepted a cofactor-8 curve at all', True, 'cofactor 8, field 2^254.x')

    print('\n2. scalar multiplication against bjj.py')
    rnd = random.Random(20260206)
    scalars = [('2', 2), ('l - 1', bjj.L - 1), ('l // 2', bjj.L // 2),
               ('Semaphore prune of sha256("status")',
                bjj.clamped_scalar(hashlib.sha256(b'status').digest()) % bjj.L)]
    for _ in range(3):
        scalars.append(('random', rnd.randrange(2, bjj.L - 1)))

    for name, k in scalars:
        out, sw, ms = card.exchange(INS_BJJ_PUBKEY, 0, k.to_bytes(32, 'big'), expect=1)
        if sw != 0x9000:
            report('%s: multiply' % name, False, 'sw=%04X' % sw)
            continue
        expected = bjj.sw_mult(k, sw_g)
        got = (int.from_bytes(out[1:33], 'big'), int.from_bytes(out[33:65], 'big'))
        report('%s: Weierstrass point' % name, got == expected, '%.0f ms' % ms)

        out, sw, ms2 = card.exchange(INS_BJJ_PUBKEY, 1, k.to_bytes(32, 'big'), expect=1)
        if sw != 0x9000:
            report('%s: map to Edwards' % name, False, 'sw=%04X' % sw)
            continue
        Edwards = (int.from_bytes(out[65:97], 'big'), int.from_bytes(out[97:129], 'big'))
        report('%s: Edwards point' % name, Edwards == bjj.ed_mult(k, bjj.BASE),
               '%.0f ms (map alone %.0f ms)' % (ms2, ms2 - ms))

    print('\n3. what the card does with a scalar it should not be given')
    for name, k in (('l', bjj.L), ('l + 1', bjj.L + 1), ('2^255 - 1', 2 ** 255 - 1)):
        out, sw, ms = card.exchange(INS_BJJ_PUBKEY, 0, (k % (2 ** 256 - 1)).to_bytes(32, 'big'), expect=1)
        if sw == 0x9000:
            point = (int.from_bytes(out[1:33], 'big'), int.from_bytes(out[33:65], 'big'))
            report('%s accepted and answered a point' % name, point == bjj.sw_mult(k, sw_g),
                   'engine reduced or did not: %s' % ('matches k mod l' if point == bjj.sw_mult(k % bjj.L, sw_g) else 'matches nothing'))
        else:
            print('  %-52s refused  sw=%04X' % ('scalar %s' % name, sw))

    print('\n4. timings')
    for label, k in (('base point, no map', rnd.randrange(2, bjj.L)),
                     ('base point, mapped to Edwards', rnd.randrange(2, bjj.L))):
        p1 = 1 if 'mapped' in label else 0
        samples = []
        for _ in range(3):
            _, sw, ms = card.exchange(INS_BJJ_PUBKEY, p1, k.to_bytes(32, 'big'), expect=1)
            if sw == 0x9000:
                samples.append(ms)
        if samples:
            print('    %-38s %6.0f ms median of %d' % (label, sorted(samples)[len(samples) // 2], len(samples)))

    print()
    if FAILS:
        print('%d FAILURES: %s' % (len(FAILS), ', '.join(FAILS)))
        return 1
    print('%d/%d checks passed' % (TOTAL[0] - len(FAILS), TOTAL[0]))
    return 0


if __name__ == '__main__':
    sys.exit(main())
