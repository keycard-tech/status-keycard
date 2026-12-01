package im.status.keycard.bjjpoc;

import javacard.framework.APDU;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.JCSystem;
import javacard.framework.Util;

/**
 * What this card costs per primitive, measured by the host across one APDU, before writing a software
 * hash or any other loop over words.
 *
 * The answers, in the order they surprised. Arithmetic is free: int and short operations on locals
 * measure below the resolution of the timer. Memory is not: one array access is about 60 microseconds,
 * and everything measured costs what it costs in array cells touched. Therefore four shorts beat eight
 * bytes for a 64-bit word by roughly two to one, a word worked on in the frame beats one worked on in
 * an array by about three, and Util.arrayCopyNonAtomic beats a hand-rolled copy by seven. It is the
 * opposite of the usual instinct to pack into wider words and unroll: what has to be minimised is
 * traffic, not instruction count. Blake512 is written to that conclusion.
 *
 * Two things this also exists to have established, because they are not what the language says. The
 * converter narrows an int sum it believes to be narrow, so a carry read from the sign of `(a ^ BIAS) +
 * (b ^ BIAS)` reports a carry where there is none -- unsigned overflow has to be a biased *compare*.
 * And `short >>> n` does promote to int, so it leaks sign bits into the answer, which is why the
 * rotations in Blake512 mask after shifting rather than before.
 *
 * INS BENCH runs one operation N times and answers with a checksum of the result, so the loop cannot be
 * optimised away and the host can see the work happened.
 */
class Bench {

  static final byte BASELINE = 0;
  static final byte BYTE_ADD = 1;
  static final byte SHORT_ADD = 2;
  static final byte BYTE_XOR = 3;
  static final byte SHORT_XOR = 4;
  static final byte BYTE_ROT32 = 5;
  static final byte SHORT_ROT32 = 6;
  static final byte BYTE_ROT24 = 7;
  static final byte SHORT_ROT24 = 8;
  static final byte BYTE_ROT1 = 9;
  static final byte SHORT_ROT1 = 10;
  /** The yardstick: one call into the bignum engine, which is what a Poseidon round does. */
  static final byte MODMUL = 11;
  /** Eight bytes moved through a transient array, no arithmetic: the price of array traffic. */
  static final byte COPY8 = 12;
  static final byte MATH_INT = 13;
  static final byte MATH_SHORT = 14;
  static final byte COPY8_PERSISTENT = 15;
  /** The same eight bytes in one Util.arrayCopyNonAtomic. */
  static final byte COPY8_NATIVE = 16;
  /** A word add, xor and rotate in the frame, against the same work in an array. */
  static final byte LOCAL_WORD = 17;
  static final byte ARRAY_WORD = 18;

  /** Bias that turns an unsigned compare into a signed one; java.lang.Short does not exist here. */
  private static final short BIAS = -32768;

  /** The word under test at 0..7, its operand at 8..15, the result at 16..23. */
  private byte[] data;
  /** The same three words as shorts: a at 0..3, b at 4..7, result at 8..11. */
  private short[] limbs;
  private byte[] kept = new byte[16];

  private FieldR field;

  Bench(FieldR elements) {
    field = elements;
    data = JCSystem.makeTransientByteArray((short)32, JCSystem.CLEAR_ON_DESELECT);
    limbs = JCSystem.makeTransientShortArray((short)12, JCSystem.CLEAR_ON_DESELECT);
  }

  void run(APDU apdu) {
    byte[] buf = apdu.getBuffer();
    byte op = buf[ISO7816.OFFSET_P1];
    short times = Util.getShort(buf, ISO7816.OFFSET_CDATA);

    for (short i = 0; i < 8; i++) {
      data[i] = (byte)(i * 37 + 11);
      data[(short)(8 + i)] = (byte)(i * 91 + 5);
    }
    for (short i = 0; i < 4; i++) {
      limbs[i] = (short)(i * 8191 + 3);
      limbs[(short)(4 + i)] = (short)(i * 1237 + 7);
    }

    short check = 0;
    for (short n = 0; n < times; n++) {
      switch (op) {
        case BASELINE:
          check += data[(short)(n & 7)];
          break;
        case BYTE_ADD:
          check += byteAdd();
          break;
        case SHORT_ADD:
          check += shortAdd();
          break;
        case BYTE_XOR:
          check += byteXor();
          break;
        case SHORT_XOR:
          check += shortXor();
          break;
        case BYTE_ROT32:
          check += byteRot((byte)4);
          break;
        case BYTE_ROT24:
          check += byteRot((byte)3);
          break;
        case SHORT_ROT32:
          check += shortSwap();
          break;
        case SHORT_ROT24:
          check += shortRot();
          break;
        case BYTE_ROT1:
          check += byteRot1();
          break;
        case SHORT_ROT1:
          check += shortRot1();
          break;
        case COPY8:
          for (short i = 0; i < 8; i++) {
            data[(short)(16 + i)] = data[i];
          }
          check += data[16];
          break;
        case COPY8_PERSISTENT:
          for (short i = 0; i < 8; i++) {
            kept[i] = kept[(short)(8 + i)];
          }
          check += kept[0];
          break;
        case COPY8_NATIVE:
          Util.arrayCopyNonAtomic(data, (short)0, data, (short)16, (short)8);
          check += data[16];
          break;
        case MATH_INT: {
          int sum = (check & 0xFF) + 7;
          check = (short)(sum >>> 3);
          break;
        }
        case MATH_SHORT: {
          short x = check;
          x = (short)(x + 7);
          if (x > 100) {
            x = (short)(x - 3);
          }
          check = x;
          break;
        }
        case LOCAL_WORD:
          check += localWord();
          break;
        case ARRAY_WORD:
          check += arrayWord();
          break;
        case MODMUL:
          field.mul(data, (short)16, data, (short)0);
          check += data[16];
          break;
        default:
          ISOException.throwIt(ISO7816.SW_WRONG_P1P2);
      }
      if ((n & 4095) == 4095) {
        APDU.waitExtension();
      }
    }

    Util.setShort(buf, (short)0, check);
    Util.setShort(buf, (short)2, times);
    apdu.setOutgoingAndSend((short)0, (short)4);
  }

  /** Little-endian, so the carry walks from byte 0 upwards. */
  private short byteAdd() {
    short carry = 0;
    for (short i = 0; i < 8; i++) {
      int sum = (data[i] & 0xFF) + (data[(short)(8 + i)] & 0xFF) + carry;
      data[(short)(16 + i)] = (byte)sum;
      carry = (short)(sum >>> 8);
    }
    return data[16];
  }

  /**
   * The same over four shorts. Unsigned overflow has to be a biased compare -- `& 0xFFFF` is an int
   * constant the converter refuses -- and not the sign of a widened sum, because the converter narrows
   * sums it believes are narrow and the sign is then the sign of something else.
   */
  private short shortAdd() {
    short carry = 0;
    for (short i = 0; i < 4; i++) {
      short a = limbs[i];
      limbs[i] = (short)(a + limbs[(short)(4 + i)] + carry);
      carry = (short)(((short)(limbs[i] ^ BIAS) < (short)(a ^ BIAS)) ? 1 : 0);
    }
    return (byte)limbs[0];
  }

  private short byteXor() {
    for (short i = 0; i < 8; i++) {
      data[(short)(16 + i)] = (byte)(data[i] ^ data[(short)(8 + i)]);
    }
    return data[16];
  }

  private short shortXor() {
    for (short i = 0; i < 4; i++) {
      limbs[(short)(8 + i)] = (short)(limbs[i] ^ limbs[(short)(4 + i)]);
    }
    return (byte)limbs[8];
  }

  /** rotr by 32 or 24: a cyclic permutation of the eight bytes, so loads and stores and no shifts. */
  private short byteRot(byte by) {
    for (short i = 0; i < 8; i++) {
      short from = (short)(i + by);
      if (from > 7) {
        from = (short)(from - 8);
      }
      data[(short)(16 + i)] = data[from];
    }
    return data[16];
  }

  /** rotr by 32 over shorts is swapping limbs 0/2 and 1/3. */
  private short shortSwap() {
    short t = limbs[0];
    limbs[8] = limbs[2];
    limbs[9] = limbs[3];
    limbs[10] = t;
    limbs[11] = limbs[1];
    return (byte)limbs[8];
  }

  /** rotr by 24 is not a limb permutation, so each result limb mixes two source limbs. */
  private short shortRot() {
    for (short i = 0; i < 4; i++) {
      short lo = limbs[i];
      short hi = limbs[(short)((i + 1) & 3)];
      limbs[(short)(8 + i)] = (short)(((lo >>> 8) & 0xFF) | (hi << 8));
    }
    return (byte)limbs[8];
  }

  /** rotl by 1. */
  private short byteRot1() {
    short carry = (short)(data[(short)7] & 1);
    for (short i = 7; i >= 0; i--) {
      short b = (short)(data[i] & 0xFF);
      data[(short)(16 + i)] = (byte)((b << 1) | carry);
      carry = (short)(b >>> 7);
    }
    return data[16];
  }

  private short shortRot1() {
    short carry = (short)(limbs[3] & 1);
    for (short i = 3; i >= 0; i--) {
      short w = limbs[i];
      limbs[(short)(8 + i)] = (short)((w << 1) | carry);
      carry = (short)((w >>> 15) & 1);
    }
    return (byte)limbs[8];
  }

  /** A word's add, xor and rotate with the word in the frame: two limbs per half, held across all of it. */
  private short localWord() {
    short x0 = limbs[0], x1 = limbs[1], x2 = limbs[2], x3 = limbs[3];
    short y0 = limbs[4], y1 = limbs[5], y2 = limbs[6], y3 = limbs[7];
    short carry = 0;
    short keep = x0;
    x0 = (short)(x0 + y0);
    carry = (short)(((short)(x0 ^ BIAS) < (short)(keep ^ BIAS)) ? 1 : 0);
    keep = x1;
    x1 = (short)(x1 + y1 + carry);
    carry = (short)(((short)(x1 ^ BIAS) < (short)(keep ^ BIAS)) ? 1 : 0);
    keep = x2;
    x2 = (short)(x2 + y2 + carry);
    carry = (short)(((short)(x2 ^ BIAS) < (short)(keep ^ BIAS)) ? 1 : 0);
    x3 = (short)(x3 + y3 + carry);
    x0 ^= y0; x1 ^= y1; x2 ^= y2; x3 ^= y3;
    short u = x0, v = x1;
    x0 = (short)(((x1 >>> 8) & 0xFF) | (x2 << 8));
    x1 = (short)(((x2 >>> 8) & 0xFF) | (x3 << 8));
    x2 = (short)(((x3 >>> 8) & 0xFF) | (u << 8));
    x3 = (short)(((u >>> 8) & 0xFF) | (v << 8));
    return (short)(x0 + x1 + x2 + x3);
  }

  /** The same work, in the array. */
  private short arrayWord() {
    short carry = 0;
    for (short i = 0; i < 4; i++) {
      short a = limbs[i];
      limbs[i] = (short)(a + limbs[(short)(4 + i)] + carry);
      carry = (short)(((short)(limbs[i] ^ BIAS) < (short)(a ^ BIAS)) ? 1 : 0);
    }
    for (short i = 0; i < 4; i++) {
      limbs[i] = (short)(limbs[i] ^ limbs[(short)(4 + i)]);
    }
    short u = limbs[0], v = limbs[1];
    limbs[0] = (short)(((limbs[1] >>> 8) & 0xFF) | (limbs[2] << 8));
    limbs[1] = (short)(((limbs[2] >>> 8) & 0xFF) | (limbs[3] << 8));
    limbs[2] = (short)(((limbs[3] >>> 8) & 0xFF) | (u << 8));
    limbs[3] = (short)(((u >>> 8) & 0xFF) | (v << 8));
    return (short)(limbs[0] + limbs[3]);
  }
}
