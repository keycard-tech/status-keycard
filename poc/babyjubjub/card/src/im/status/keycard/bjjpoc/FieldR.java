package im.status.keycard.bjjpoc;

import im.status.keycard.math.BigNumberMath;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.JCSystem;
import javacard.framework.Util;

/**
 * F_r for the Baby Jubjub field: 32-byte big-endian elements, kept reduced, modulus and Fermat
 * exponent handed in by the caller because neither is a compile-time shape the way 2^255-19 is.
 *
 * Inversion is exponentiation by r-2 over the bits of the exponent, which is what an arbitrary
 * modulus leaves without a published addition chain. The chain Field25519 uses for ed25519 needs
 * roughly a third of these multiplications; the difference is the price of the field being one nobody
 * optimised for.
 */
class FieldR {
  static final short LEN = 32;

  private BigNumberMath math;
  private byte[] modulus;
  private short modulusOff;
  private byte[] exponent;
  private short exponentOff;
  private byte[] scratch;

  /**
   * The modulus is the only thing required; the Fermat exponent is optional because a caller that
   * never divides never inverts.
   */
  FieldR(byte[] modulus, short modulusOff, byte[] exponent, short exponentOff) {
    this.modulus = modulus;
    this.modulusOff = modulusOff;
    this.exponent = exponent;
    this.exponentOff = exponentOff;
    math = new BigNumberMath();
    scratch = JCSystem.makeTransientByteArray((short)(LEN * 2), JCSystem.CLEAR_ON_DESELECT);
  }

  void copy(byte[] dst, short dstOff, byte[] src, short srcOff) {
    Util.arrayCopyNonAtomic(src, srcOff, dst, dstOff, LEN);
  }

  void add(byte[] dst, short dstOff, byte[] src, short srcOff) {
    math.modAdd(dst, dstOff, LEN, src, srcOff, LEN, modulus, modulusOff, LEN);
  }

  void sub(byte[] dst, short dstOff, byte[] src, short srcOff) {
    math.modSub(dst, dstOff, LEN, src, srcOff, LEN, modulus, modulusOff, LEN);
  }

  void mul(byte[] dst, short dstOff, byte[] src, short srcOff) {
    math.modMul(dst, dstOff, LEN, src, srcOff, LEN, modulus, modulusOff, LEN);
  }

  /** dst = dst mod n, for a value that may have arrived wider than the modulus. */
  void reduce(byte[] dst, short dstOff) {
    math.modRed(dst, dstOff, LEN, modulus, modulusOff, LEN);
  }

  /** dst = constant mod r, for the handful of small values the maps need. */
  void setSmall(byte[] dst, short dstOff, byte value) {
    Util.arrayFillNonAtomic(dst, dstOff, LEN, (byte)0);
    dst[(short)(dstOff + LEN - 1)] = value;
  }

  boolean isZero(byte[] src, short srcOff) {
    for (short i = 0; i < LEN; i++) {
      if (src[(short)(srcOff + i)] != 0) {
        return false;
      }
    }
    return true;
  }

  /**
   * dst = src^(r-2), so dst * src = 1 for every src but 0, where it answers 0 rather than throwing:
   * the callers all check the denominator before they divide.
   */
  void invert(byte[] dst, short dstOff, byte[] src, short srcOff) {
    if (exponent == null) {
      ISOException.throwIt(ISO7816.SW_FUNC_NOT_SUPPORTED);
    }

    byte[] acc = scratch;

    setSmall(acc, (short)0, (byte)1);
    Util.arrayCopyNonAtomic(src, srcOff, scratch, LEN, LEN);

    for (short i = 0; i < LEN; i++) {
      byte b = exponent[(short)(exponentOff + i)];
      for (short bit = 7; bit >= 0; bit--) {
        math.modMul(acc, (short)0, LEN, acc, (short)0, LEN, modulus, modulusOff, LEN);
        if (((b >>> bit) & 1) != 0) {
          math.modMul(acc, (short)0, LEN, scratch, LEN, LEN, modulus, modulusOff, LEN);
        }
      }
    }

    Util.arrayCopyNonAtomic(acc, (short)0, dst, dstOff, LEN);
  }
}
