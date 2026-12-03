package im.status.keycard.edpoc;

import javacard.framework.ISOException;
import javacard.framework.JCSystem;
import javacard.framework.Util;

/**
 * a^-1 mod m for the moduli that are not the field. RAILGUN's unblinding needs one: a note key is a
 * point multiplied by the inverse of the blinding scalar, and that scalar lives modulo n.
 *
 * This is Fermat, a^(m-2), walked as 252 squarings and 72 multiplications, and it is worth saying why
 * it beat the obvious alternative. Binary extended Euclid does no modular multiplication at all --
 * compares, shifts and subtracts over 32 bytes -- which on a machine with a hardware reducer looks
 * like the cheap option and measured **16 s** on this card, against the 0.5 s the reducer costs for
 * the exponentiation: the reducer is one call for a whole 256-bit product, and a byte loop is three
 * hundred nanoseconds per byte, times four arrays, times seven hundred rounds.
 *
 * n - 2 has 73 ones in it, out of 253 bits, which is roughly half what a number that size has by
 * accident: the group order was picked so that inverting it this way is not expensive. For a modulus
 * with a denser m - 2 this costs proportionally more, and the exponent is read from the modulus rather
 * than compiled in, so a caller can see what it is paying for.
 *
 * Not constant time: neither is the reducer, and the scalars inverted here are per-note blinding
 * factors, derived from a random the sender throws away.
 */
class InvertMod {
  /** The value shares no factor with the modulus, or is not one. */
  static final short SW_NOT_INVERTIBLE = (short)0x6597;

  private static final short LEN = Field25519.FE_LEN;
  private static final short E = 0;
  private static final short ACC = LEN;

  private Field25519 field;
  private byte[] w;

  InvertMod(Field25519 field) {
    this.field = field;
    w = JCSystem.makeTransientByteArray((short)(LEN * 2), JCSystem.CLEAR_ON_DESELECT);
  }

  void invert(byte[] out, short outOff, byte[] a, short aOff, byte[] modulus, short modulusOff) {
    if ((modulus[(short)(modulusOff + LEN - 1)] & 1) == 0
        || Util.arrayCompare(a, aOff, modulus, modulusOff, LEN) >= 0 || isZero(a, aOff)) {
      ISOException.throwIt(SW_NOT_INVERTIBLE);
    }

    Util.arrayCopyNonAtomic(modulus, modulusOff, w, E, LEN);
    decByTwo(w, E);
    Util.arrayCopyNonAtomic(a, aOff, w, ACC, LEN);

    short bit = topBit(w, E);

    while (--bit >= 0) {
      field.mulMod(w, ACC, w, ACC, modulus, modulusOff);

      if (((w[(short)(E + (LEN - 1 - (bit >>> 3)))] >>> (bit & 7)) & 1) != 0) {
        field.mulMod(w, ACC, a, aOff, modulus, modulusOff);
      }
    }

    Util.arrayCopyNonAtomic(w, ACC, out, outOff, LEN);
  }

  /** The position of the highest set bit, which is where the walk starts rather than at 255. */
  private short topBit(byte[] buf, short off) {
    for (short i = 0; i < LEN; i++) {
      byte v = buf[(short)(off + i)];

      if (v != 0) {
        short bit = (short)((LEN - 1 - i) * 8);

        while ((v & (byte)0xff) > 1) {
          v = (byte)(v >>> 1);
          bit++;
        }

        return bit;
      }
    }

    return 0;
  }

  private void decByTwo(byte[] buf, short off) {
    short borrow = 2;

    for (short i = (short)(LEN - 1); i >= 0 && borrow > 0; i = (short)(i - 1)) {
      short v = (short)((buf[(short)(off + i)] & 0xff) - borrow);

      if (v < 0) {
        v += 256;
        borrow = 1;
      } else {
        borrow = 0;
      }

      buf[(short)(off + i)] = (byte)v;
    }
  }

  private boolean isZero(byte[] buf, short off) {
    short acc = 0;

    for (short i = 0; i < LEN; i++) {
      acc |= buf[(short)(off + i)];
    }

    return acc == 0;
  }
}
