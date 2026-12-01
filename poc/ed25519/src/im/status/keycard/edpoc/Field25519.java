package im.status.keycard.edpoc;

import im.status.keycard.math.BigNumberMath;
import javacard.framework.JCSystem;
import javacard.framework.Util;

/**
 * Arithmetic in the field of 2^255-19 elements, built from the modular add, subtract, multiply and
 * reduce that the math package exposes, and shared by both public key routes so that the modulus,
 * the inversion exponent and the operand discipline have exactly one home.
 *
 * Field elements are 32 bytes big-endian, which is what BigNumberMath takes, and are kept reduced.
 * op1 and op2 are the only operands ever handed to it, so no call has to reason about whether its
 * destination overlaps one of its inputs.
 */
class Field25519 {
  static final short FE_LEN = 32;

  static final byte[] FIELD_P = {
    (byte)0x7f, (byte)0xff, (byte)0xff, (byte)0xff, (byte)0xff, (byte)0xff, (byte)0xff, (byte)0xff,
    (byte)0xff, (byte)0xff, (byte)0xff, (byte)0xff, (byte)0xff, (byte)0xff, (byte)0xff, (byte)0xff,
    (byte)0xff, (byte)0xff, (byte)0xff, (byte)0xff, (byte)0xff, (byte)0xff, (byte)0xff, (byte)0xff,
    (byte)0xff, (byte)0xff, (byte)0xff, (byte)0xff, (byte)0xff, (byte)0xff, (byte)0xff, (byte)0xed
  };

  /*
   * Powers held for the inversion chain. Only invert() reads or writes them, and they are transient
   * rather than fields: the same chain on the persistent heap measured 2.4x slower on this card,
   * because every intermediate is then a write to Flash.
   */
  private static final short CHAIN_X = 0;
  private static final short CHAIN_ACC = FE_LEN;
  private static final short CHAIN_T1 = (short)(FE_LEN * 2);
  private static final short CHAIN_T2 = (short)(FE_LEN * 3);
  private static final short CHAIN_P5 = (short)(FE_LEN * 4);
  private static final short CHAIN_P10 = (short)(FE_LEN * 5);
  private static final short CHAIN_P20 = (short)(FE_LEN * 6);
  private static final short CHAIN_P40 = (short)(FE_LEN * 7);
  private static final short CHAIN_P50 = (short)(FE_LEN * 8);
  private static final short CHAIN_P100 = (short)(FE_LEN * 9);
  private static final short CHAIN_P200 = (short)(FE_LEN * 10);

  private BigNumberMath math;
  private byte[] op1;
  private byte[] op2;
  private byte[] chain;

  Field25519() {
    math = new BigNumberMath();
    op1 = JCSystem.makeTransientByteArray(FE_LEN, JCSystem.CLEAR_ON_DESELECT);
    op2 = JCSystem.makeTransientByteArray(FE_LEN, JCSystem.CLEAR_ON_DESELECT);
    chain = JCSystem.makeTransientByteArray((short)(FE_LEN * 11), JCSystem.CLEAR_ON_DESELECT);
  }

  /** dst = (dst + src) mod p, in place. */
  void add(byte[] dst, short dstOff, byte[] src, short srcOff) {
    operands(dst, dstOff, src, srcOff);
    math.modAdd(op1, (short)0, FE_LEN, op2, (short)0, FE_LEN, FIELD_P, (short)0, FE_LEN);
    Util.arrayCopyNonAtomic(op1, (short)0, dst, dstOff, FE_LEN);
  }

  /** dst = (dst - src) mod p, in place. */
  void sub(byte[] dst, short dstOff, byte[] src, short srcOff) {
    operands(dst, dstOff, src, srcOff);
    math.modSub(op1, (short)0, FE_LEN, op2, (short)0, FE_LEN, FIELD_P, (short)0, FE_LEN);
    Util.arrayCopyNonAtomic(op1, (short)0, dst, dstOff, FE_LEN);
  }

  /** dst = (dst * src) mod p, in place. */
  void mul(byte[] dst, short dstOff, byte[] src, short srcOff) {
    operands(dst, dstOff, src, srcOff);
    math.modMul(op1, (short)0, FE_LEN, op2, (short)0, FE_LEN, FIELD_P, (short)0, FE_LEN);
    Util.arrayCopyNonAtomic(op1, (short)0, dst, dstOff, FE_LEN);
  }

  /** dst = (x + y) mod p, leaving both operands alone. */
  void sum(byte[] dst, short dstOff, byte[] x, short xOff, byte[] y, short yOff) {
    operands(x, xOff, y, yOff);
    math.modAdd(op1, (short)0, FE_LEN, op2, (short)0, FE_LEN, FIELD_P, (short)0, FE_LEN);
    Util.arrayCopyNonAtomic(op1, (short)0, dst, dstOff, FE_LEN);
  }

  /** dst = (x - y) mod p, leaving both operands alone. */
  void difference(byte[] dst, short dstOff, byte[] x, short xOff, byte[] y, short yOff) {
    operands(x, xOff, y, yOff);
    math.modSub(op1, (short)0, FE_LEN, op2, (short)0, FE_LEN, FIELD_P, (short)0, FE_LEN);
    Util.arrayCopyNonAtomic(op1, (short)0, dst, dstOff, FE_LEN);
  }

  /** dst = (x * y) mod p, leaving both operands alone. */
  void product(byte[] dst, short dstOff, byte[] x, short xOff, byte[] y, short yOff) {
    operands(x, xOff, y, yOff);
    math.modMul(op1, (short)0, FE_LEN, op2, (short)0, FE_LEN, FIELD_P, (short)0, FE_LEN);
    Util.arrayCopyNonAtomic(op1, (short)0, dst, dstOff, FE_LEN);
  }

  /**
   * buf = buf^(p-2) mod p, in place, which is the only division available. The exponent is walked
   * with an addition chain rather than bit by bit, because a public key needs an inversion and a
   * signature needs one too, so the shape of this loop is the shape of the derivation:
   *
   *   p - 2 = 2^255 - 21 = (2^250 - 1) * 2^5 + 11
   *
   * 257 squarings and 14 multiplications, against 254 squarings and 252 multiplications for the
   * square-and-multiply the exponent's popcount would ask for. The measured difference is 1.02 s to
   * 0.55 s for a public key, which is why the chain is worth the eleven saved powers.
   */
  void invert(byte[] buf, short off) {
    Util.arrayCopyNonAtomic(buf, off, chain, CHAIN_X, FE_LEN);
    Util.arrayCopyNonAtomic(buf, off, chain, CHAIN_ACC, FE_LEN);

    for (short i = 1; i < 5; i++) {
      mul(chain, CHAIN_ACC, chain, CHAIN_ACC);
      mul(chain, CHAIN_ACC, chain, CHAIN_X);
    }

    keep(CHAIN_P5);
    shift((short)5, CHAIN_P5);
    keep(CHAIN_P10);
    shift((short)10, CHAIN_P10);
    keep(CHAIN_P20);
    shift((short)20, CHAIN_P20);
    keep(CHAIN_P40);
    shift((short)10, CHAIN_P10);
    keep(CHAIN_P50);
    shift((short)50, CHAIN_P50);
    keep(CHAIN_P100);
    shift((short)100, CHAIN_P100);
    keep(CHAIN_P200);
    shift((short)50, CHAIN_P50);

    for (short i = 0; i < 5; i++) {
      mul(chain, CHAIN_ACC, chain, CHAIN_ACC);
    }

    /* The last factor is x^11, assembled in the powers the chain has finished with. */
    product(chain, CHAIN_T1, chain, CHAIN_X, chain, CHAIN_X);
    product(chain, CHAIN_T2, chain, CHAIN_T1, chain, CHAIN_T1);
    product(chain, CHAIN_P100, chain, CHAIN_T2, chain, CHAIN_T2);
    mul(chain, CHAIN_P100, chain, CHAIN_T1);
    mul(chain, CHAIN_P100, chain, CHAIN_X);
    mul(chain, CHAIN_ACC, chain, CHAIN_P100);

    Util.arrayCopyNonAtomic(chain, CHAIN_ACC, buf, off, FE_LEN);
  }

  /** acc = acc^(2^n) * chain[other], which is how one saved power builds the next. */
  private void shift(short times, short other) {
    for (short i = 0; i < times; i++) {
      mul(chain, CHAIN_ACC, chain, CHAIN_ACC);
    }

    mul(chain, CHAIN_ACC, chain, other);
  }

  private void keep(short slot) {
    Util.arrayCopyNonAtomic(chain, CHAIN_ACC, chain, slot, FE_LEN);
  }

  /**
   * a = a mod modulus, in place. Not the field: the group order is a different modulus, and the
   * engine that does the point multiplication wants its scalars below it rather than merely short.
   */
  void reduce(byte[] a, short aOff, byte[] modulus, short modulusOff) {
    math.modRed(a, aOff, FE_LEN, modulus, modulusOff, FE_LEN);
  }

  boolean isZero(byte[] buf, short off) {
    short acc = 0;

    for (short i = 0; i < FE_LEN; i++) {
      acc |= buf[(short)(off + i)];
    }

    return acc == 0;
  }

  /** RFC 8032 is little-endian and the card is big-endian; this is the only place that knows it. */
  static void reverseInto(byte[] src, short srcOff, byte[] dst, short dstOff) {
    for (short i = 0; i < FE_LEN; i++) {
      dst[(short)(dstOff + i)] = src[(short)(srcOff + FE_LEN - 1 - i)];
    }
  }

  private void operands(byte[] x, short xOff, byte[] y, short yOff) {
    Util.arrayCopyNonAtomic(x, xOff, op1, (short)0, FE_LEN);
    Util.arrayCopyNonAtomic(y, yOff, op2, (short)0, FE_LEN);
  }
}
