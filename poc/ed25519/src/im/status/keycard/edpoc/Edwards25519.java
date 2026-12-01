package im.status.keycard.edpoc;

import javacard.framework.JCSystem;
import javacard.framework.Util;

/**
 * ed25519 public keys from nothing but modular arithmetic: double-and-add of the base point in
 * extended twisted Edwards coordinates. No point-multiplication primitive and no coordinate
 * transform, so it does not depend on the ed25519 module doing anything it refuses to do, and it
 * yields the parity of x on the way out instead of leaving the host to choose between two
 * candidates.
 *
 * Points are (X:Y:Z:T) with x = X/Z, y = Y/Z, xy = T/Z on -x^2 + y^2 = 1 + d x^2 y^2, so a = -1 in
 * the formulae. Field elements follow Field25519: 32 bytes big-endian, kept reduced.
 */
class Edwards25519 {
  static final short FE_LEN = Field25519.FE_LEN;

  static final byte BENCH_MUL = 0;
  static final byte BENCH_ADD = 1;
  static final byte BENCH_SUB = 2;
  // Reducing the same value twice does nothing the second time, so a repetition count here is for the
  // round trip, not for throughput. It exists to be checked, not measured.
  static final byte BENCH_REDUCE = 3;

  private static final short A = 0;
  private static final short B = (short)(FE_LEN * 1);
  private static final short C = (short)(FE_LEN * 2);
  private static final short D = (short)(FE_LEN * 3);
  private static final short E = (short)(FE_LEN * 4);
  private static final short F = (short)(FE_LEN * 5);
  private static final short G = (short)(FE_LEN * 6);
  private static final short H = (short)(FE_LEN * 7);

  private static final short ACC_X = 0;
  private static final short ACC_Y = FE_LEN;
  private static final short ACC_Z = (short)(FE_LEN * 2);
  private static final short ACC_T = (short)(FE_LEN * 3);

  /**
   * A clamped scalar has bit 254 set and is a multiple of eight, so after the shift by three used
   * below bit 251 is the top one and is always set -- the accumulator starts as the base point and
   * the loop runs from bit 250.
   */
  private static final short BIT_TOP = 251;

  /**
   * Affine coordinates. [8]B taken out of a projective doubling without dividing by Z is a pair of
   * numbers that is not the coordinates of anything, and the derivation then returns a wrong key
   * while every intermediate still satisfies the curve equation.
   */
  private static final byte[] BASE8_X = {
    (byte)0x67, (byte)0x42, (byte)0xe1, (byte)0x5f, (byte)0x97, (byte)0xd7, (byte)0x71, (byte)0xb6,
    (byte)0x42, (byte)0x86, (byte)0x2d, (byte)0x5c, (byte)0xf8, (byte)0x4e, (byte)0xcf, (byte)0x93,
    (byte)0xeb, (byte)0x3a, (byte)0xc6, (byte)0x7b, (byte)0x80, (byte)0x69, (byte)0x8b, (byte)0x99,
    (byte)0x3b, (byte)0x87, (byte)0xfd, (byte)0xbc, (byte)0x08, (byte)0xa5, (byte)0x84, (byte)0xc8
  };

  private static final byte[] BASE8_Y = {
    (byte)0x21, (byte)0xd3, (byte)0x06, (byte)0x00, (byte)0xc9, (byte)0xe5, (byte)0x73, (byte)0x79,
    (byte)0x6e, (byte)0xad, (byte)0x6f, (byte)0x09, (byte)0x66, (byte)0x8a, (byte)0xf3, (byte)0x8f,
    (byte)0x81, (byte)0x78, (byte)0x3c, (byte)0xfc, (byte)0x62, (byte)0x1e, (byte)0xe4, (byte)0x93,
    (byte)0x1e, (byte)0x2f, (byte)0x5b, (byte)0xa9, (byte)0xfc, (byte)0x37, (byte)0xb9, (byte)0xb4
  };

  /**
   * Addition is only ever against [8]B, whose z is 1. y-x, y+x and 2dxy are precisely what
   * add-2008-hwcd-3 reads off the second point, so x8 and y8 are never needed during the loop --
   * they are here just to seed the accumulator.
   */
  private static final byte[] BASE8_Y_MINUS_X = {
    (byte)0x3a, (byte)0x90, (byte)0x24, (byte)0xa1, (byte)0x32, (byte)0x0e, (byte)0x01, (byte)0xc3,
    (byte)0x2c, (byte)0x27, (byte)0x41, (byte)0xac, (byte)0x6e, (byte)0x3c, (byte)0x23, (byte)0xfb,
    (byte)0x96, (byte)0x3d, (byte)0x76, (byte)0x80, (byte)0xe1, (byte)0xb5, (byte)0x58, (byte)0xf9,
    (byte)0xe2, (byte)0xa7, (byte)0x5d, (byte)0xed, (byte)0xf3, (byte)0x92, (byte)0x34, (byte)0xd9
  };

  private static final byte[] BASE8_Y_PLUS_X = {
    (byte)0x09, (byte)0x15, (byte)0xe7, (byte)0x60, (byte)0x61, (byte)0xbc, (byte)0xe5, (byte)0x2f,
    (byte)0xb1, (byte)0x33, (byte)0x9c, (byte)0x66, (byte)0x5e, (byte)0xd9, (byte)0xc3, (byte)0x23,
    (byte)0x6c, (byte)0xb3, (byte)0x03, (byte)0x77, (byte)0xe2, (byte)0x88, (byte)0x70, (byte)0x2c,
    (byte)0x59, (byte)0xb7, (byte)0x59, (byte)0x66, (byte)0x04, (byte)0xdd, (byte)0x3e, (byte)0x8f
  };

  private static final byte[] BASE8_2D_TIMES_XY = {
    (byte)0x26, (byte)0x90, (byte)0x7c, (byte)0x5c, (byte)0x2e, (byte)0xcc, (byte)0x4e, (byte)0x95,
    (byte)0x63, (byte)0x64, (byte)0x12, (byte)0x19, (byte)0x0e, (byte)0xb6, (byte)0x2a, (byte)0x32,
    (byte)0xb8, (byte)0xa3, (byte)0x71, (byte)0x78, (byte)0x8b, (byte)0xcc, (byte)0xa7, (byte)0xd7,
    (byte)0xe7, (byte)0xc1, (byte)0xf5, (byte)0xd9, (byte)0xc9, (byte)0xa2, (byte)0x91, (byte)0x1a
  };

  private Field25519 field;
  private byte[] acc;
  private byte[] work;
  private byte[] scalar;
  private short next_bit;

  Edwards25519(Field25519 field) {
    this.field = field;
    acc = JCSystem.makeTransientByteArray((short)(FE_LEN * 4), JCSystem.CLEAR_ON_DESELECT);
    work = JCSystem.makeTransientByteArray((short)(FE_LEN * 8), JCSystem.CLEAR_ON_DESELECT);
    scalar = JCSystem.makeTransientByteArray(FE_LEN, JCSystem.CLEAR_ON_DESELECT);
  }

  /**
   * The public key of a clamped scalar: RFC 8032 order in, RFC 8032 order out.
   */
  void publicKey(byte[] scalarLE, short scalarOff, byte[] outLE, short outOff) {
    begin(scalarLE, scalarOff);
    run(BIT_TOP);
    finish(outLE, outOff);
  }

  /**
   * Starts a scalar multiplication without running it. run() then advances it in as many commands as
   * the reader can wait for, which matters because the whole loop is one command on the JCOP engine
   * and several minutes with the software reducer.
   */
  void begin(byte[] scalarLE, short scalarOff) {
    seed(scalarLE, scalarOff);
    next_bit = (short)(BIT_TOP - 1);
  }

  /**
   * Advances the loop by up to iterations doublings, adding the base point where the scalar says to.
   * Returns the doublings still to come, so 0 means the accumulator holds the result.
   */
  short run(short iterations) {
    for (short i = iterations; i > 0 && next_bit >= 0; i--, next_bit--) {
      doubleAccumulator();

      if (bitIsSet(scalar, (short)0, next_bit)) {
        addBase8();
      }
    }

    return (short)(next_bit + 1);
  }

  /**
   * The accumulator as it stands, in extended coordinates: four field elements, big-endian.
   */
  short accumulator(byte[] out, short outOff) {
    Util.arrayCopyNonAtomic(acc, (short)0, out, outOff, (short)(FE_LEN * 4));
    return (short)(FE_LEN * 4);
  }

  private void seed(byte[] scalarLE, short scalarOff) {
    Util.arrayFillNonAtomic(acc, (short)0, (short)acc.length, (byte)0);
    Field25519.reverseInto(scalarLE, scalarOff, scalar, (short)0);
    shiftRight3(scalar, (short)0);

    copy(acc, ACC_X, BASE8_X, (short)0);
    copy(acc, ACC_Y, BASE8_Y, (short)0);
    acc[(short)(ACC_Z + FE_LEN - 1)] = 1;
    copy(acc, ACC_T, BASE8_X, (short)0);
    fmul(acc, ACC_T, BASE8_Y, (short)0);
  }

  void finish(byte[] outLE, short outOff) {
    invert(acc, ACC_Z);
    fmul(acc, ACC_X, acc, ACC_Z);
    fmul(acc, ACC_Y, acc, ACC_Z);

    Field25519.reverseInto(acc, ACC_Y, outLE, outOff);
    outLE[(short)(outOff + FE_LEN - 1)] |= (byte)((acc[(short)(ACC_X + FE_LEN - 1)] & 1) << 7);
  }

  /**
   * add-2008-hwcd-3 with a = -1 and the second point fixed at [8]B, which turns D = z1 * 2 * z2
   * into a doubling.
   */
  private void addBase8() {
    copy(work, A, acc, ACC_Y);
    fsub(work, A, acc, ACC_X);
    fmul(work, A, BASE8_Y_MINUS_X, (short)0);

    copy(work, B, acc, ACC_Y);
    fadd(work, B, acc, ACC_X);
    fmul(work, B, BASE8_Y_PLUS_X, (short)0);

    copy(work, C, acc, ACC_T);
    fmul(work, C, BASE8_2D_TIMES_XY, (short)0);

    copy(work, D, acc, ACC_Z);
    fadd(work, D, acc, ACC_Z);

    fsubT(E, B, A);
    fsubT(F, D, C);
    faddT(G, D, C);
    faddT(H, B, A);

    mulTo(acc, ACC_X, E, F);
    mulTo(acc, ACC_Y, G, H);
    mulTo(acc, ACC_T, E, H);
    mulTo(acc, ACC_Z, F, G);
  }

  /**
   * dbl-2008-hwcd with a = -1, which makes D simply -A.
   */
  private void doubleAccumulator() {
    copy(work, A, acc, ACC_X);
    fmul(work, A, acc, ACC_X);

    copy(work, B, acc, ACC_Y);
    fmul(work, B, acc, ACC_Y);

    copy(work, C, acc, ACC_Z);
    fmul(work, C, acc, ACC_Z);
    fadd(work, C, work, C);

    Util.arrayFillNonAtomic(work, D, FE_LEN, (byte)0);
    fsub(work, D, work, A);

    copy(work, E, acc, ACC_X);
    fadd(work, E, acc, ACC_Y);
    fmul(work, E, work, E);
    fsub(work, E, work, A);
    fsub(work, E, work, B);

    faddT(G, D, B);
    fsubT(F, G, C);
    fsubT(H, D, B);

    mulTo(acc, ACC_X, E, F);
    mulTo(acc, ACC_Y, G, H);
    mulTo(acc, ACC_T, E, H);
    mulTo(acc, ACC_Z, F, G);
  }

  private void fadd(byte[] dst, short dstOff, byte[] src, short srcOff) {
    field.add(dst, dstOff, src, srcOff);
  }

  private void fsub(byte[] dst, short dstOff, byte[] src, short srcOff) {
    field.sub(dst, dstOff, src, srcOff);
  }

  private void fmul(byte[] dst, short dstOff, byte[] src, short srcOff) {
    field.mul(dst, dstOff, src, srcOff);
  }

  private void faddT(short dstSlot, short xSlot, short ySlot) {
    field.sum(work, dstSlot, work, xSlot, work, ySlot);
  }

  private void fsubT(short dstSlot, short xSlot, short ySlot) {
    field.difference(work, dstSlot, work, xSlot, work, ySlot);
  }

  private void mulTo(byte[] dst, short dstOff, short xSlot, short ySlot) {
    field.product(dst, dstOff, work, xSlot, work, ySlot);
  }

  private void invert(byte[] buf, short off) {
    field.invert(buf, off);
  }

  private void copy(byte[] dst, short dstOff, byte[] src, short srcOff) {
    Util.arrayCopyNonAtomic(src, srcOff, dst, dstOff, FE_LEN);
  }

  /**
   * In-place shift right by three bits. Big-endian, so a byte picks up the low three bits of the
   * byte before it, not the one after; the scalar is clamped so nothing is lost.
   */
  private void shiftRight3(byte[] buf, short off) {
    byte carry = 0;

    for (short i = 0; i < FE_LEN; i++) {
      short at = (short)(off + i);
      byte low = (byte)(buf[at] & 0x07);

      buf[at] = (byte)(((buf[at] & 0xFF) >>> 3) | ((carry & 0xFF) << 5));
      carry = low;
    }
  }

  private boolean bitIsSet(byte[] buf, short off, short bit) {
    short index = (short)(off + FE_LEN - 1 - (bit / 8));
    return ((buf[index] >>> (bit % 8)) & 1) != 0;
  }

  /**
   * Per-operation cost, measured the way the loop will hit it: same buffers, same modulus, and the
   * APDU round trip amortised over the requested number of operations.
   */
  short bench(byte op, byte[] a, short aOff, byte[] b, short bOff, short count, byte[] out, short outOff) {
    for (short i = 0; i < count; i++) {
      if (op == BENCH_MUL) {
        fmul(a, aOff, b, bOff);
      } else if (op == BENCH_ADD) {
        fadd(a, aOff, b, bOff);
      } else if (op == BENCH_REDUCE) {
        field.reduce(a, aOff, b, bOff);
      } else {
        fsub(a, aOff, b, bOff);
      }
    }

    copy(out, outOff, a, aOff);

    return FE_LEN;
  }
}
