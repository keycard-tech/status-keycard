package im.status.keycard.bjjpoc;

import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.JCSystem;
import javacard.framework.Util;

/**
 * BLAKE-512 -- the original BLAKE, which is what Semaphore and RAILGUN use for the secret scalar and
 * for the signature nonce. The algorithm is specified in blake512.py beside the probes: that is where
 * the tables below come from and where a disagreement between card and host is settled. What belongs
 * here is the representation.
 *
 * A 64-bit word is four shorts, least significant limb first, because the converter has no long, no
 * int[] and no 32-bit constants. Addition is a carry walk in which both operands are biased by 32768
 * so that the sign of the sum answers the unsigned carry question. Rotations by 16 and 32 are limb
 * permutations and free; 25 and 11 -- BLAKE-512's pair, not BLAKE2's 24 and 63 -- are a byte shuffle
 * and a bit shuffle, and a short's right shift has to be corrected because it sign-extends.
 *
 * What the card charges for is array access, roughly 60 microseconds a cell (INS BENCH measures it),
 * so the round function loads its four words once, works entirely in its locals and stores them back:
 * 4.3 ms per round function against 10.6 ms for the same arithmetic done in the state array.
 */
class Blake512 {

  static final short BLOCK = 128;
  static final short DIGEST = 64;
  private static final short WORDS = 16;
  private static final short LIMBS = 4;
  /** Bias that turns an unsigned compare into a signed one; java.lang.Short does not exist here. */
  private static final short BIAS = -32768;

  private static final byte[] IV = {
    0x6a, 0x09, (byte)0xe6, 0x67, (byte)0xf3, (byte)0xbc, (byte)0xc9, 0x08,
    (byte)0xbb, 0x67, (byte)0xae, (byte)0x85, (byte)0x84, (byte)0xca, (byte)0xa7, 0x3b,
    0x3c, 0x6e, (byte)0xf3, 0x72, (byte)0xfe, (byte)0x94, (byte)0xf8, 0x2b,
    (byte)0xa5, 0x4f, (byte)0xf5, 0x3a, 0x5f, 0x1d, 0x36, (byte)0xf1,
    0x51, 0x0e, 0x52, 0x7f, (byte)0xad, (byte)0xe6, (byte)0x82, (byte)0xd1,
    (byte)0x9b, 0x05, 0x68, (byte)0x8c, 0x2b, 0x3e, 0x6c, 0x1f,
    0x1f, (byte)0x83, (byte)0xd9, (byte)0xab, (byte)0xfb, 0x41, (byte)0xbd, 0x6b,
    0x5b, (byte)0xe0, (byte)0xcd, 0x19, 0x13, 0x7e, 0x21, 0x79};

  /** The digits of pi: the first eight initialise v8..v15, all sixteen are mixed into the message. */
  private static final byte[] U = {
    0x24, 0x3f, 0x6a, (byte)0x88, (byte)0x85, (byte)0xa3, 0x08, (byte)0xd3,
    0x13, 0x19, (byte)0x8a, 0x2e, 0x03, 0x70, 0x73, 0x44,
    (byte)0xa4, 0x09, 0x38, 0x22, 0x29, (byte)0x9f, 0x31, (byte)0xd0,
    0x08, 0x2e, (byte)0xfa, (byte)0x98, (byte)0xec, 0x4e, 0x6c, (byte)0x89,
    0x45, 0x28, 0x21, (byte)0xe6, 0x38, (byte)0xd0, 0x13, 0x77,
    (byte)0xbe, 0x54, 0x66, (byte)0xcf, 0x34, (byte)0xe9, 0x0c, 0x6c,
    (byte)0xc0, (byte)0xac, 0x29, (byte)0xb7, (byte)0xc9, 0x7c, 0x50, (byte)0xdd,
    0x3f, (byte)0x84, (byte)0xd5, (byte)0xb5, (byte)0xb5, 0x47, 0x09, 0x17,
    (byte)0x92, 0x16, (byte)0xd5, (byte)0xd9, (byte)0x89, 0x79, (byte)0xfb, 0x1b,
    (byte)0xd1, 0x31, 0x0b, (byte)0xa6, (byte)0x98, (byte)0xdf, (byte)0xb5, (byte)0xac,
    0x2f, (byte)0xfd, 0x72, (byte)0xdb, (byte)0xd0, 0x1a, (byte)0xdf, (byte)0xb7,
    (byte)0xb8, (byte)0xe1, (byte)0xaf, (byte)0xed, 0x6a, 0x26, 0x7e, (byte)0x96,
    (byte)0xba, 0x7c, (byte)0x90, 0x45, (byte)0xf1, 0x2c, 0x7f, (byte)0x99,
    0x24, (byte)0xa1, (byte)0x99, 0x47, (byte)0xb3, (byte)0x91, 0x6c, (byte)0xf7,
    0x08, 0x01, (byte)0xf2, (byte)0xe2, (byte)0x85, (byte)0x8e, (byte)0xfc, 0x16,
    0x63, 0x69, 0x20, (byte)0xd8, 0x71, 0x57, 0x4e, 0x69};

  private static final byte[] SIGMA = {
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
    0x0e, 0x0a, 0x04, 0x08, 0x09, 0x0f, 0x0d, 0x06, 0x01, 0x0c, 0x00, 0x02, 0x0b, 0x07, 0x05, 0x03,
    0x0b, 0x08, 0x0c, 0x00, 0x05, 0x02, 0x0f, 0x0d, 0x0a, 0x0e, 0x03, 0x06, 0x07, 0x01, 0x09, 0x04,
    0x07, 0x09, 0x03, 0x01, 0x0d, 0x0c, 0x0b, 0x0e, 0x02, 0x06, 0x05, 0x0a, 0x04, 0x00, 0x0f, 0x08,
    0x09, 0x00, 0x05, 0x07, 0x02, 0x04, 0x0a, 0x0f, 0x0e, 0x01, 0x0b, 0x0c, 0x06, 0x08, 0x03, 0x0d,
    0x02, 0x0c, 0x06, 0x0a, 0x00, 0x0b, 0x08, 0x03, 0x04, 0x0d, 0x07, 0x05, 0x0f, 0x0e, 0x01, 0x09,
    0x0c, 0x05, 0x01, 0x0f, 0x0e, 0x0d, 0x04, 0x0a, 0x00, 0x07, 0x06, 0x03, 0x09, 0x02, 0x08, 0x0b,
    0x0d, 0x0b, 0x07, 0x0e, 0x0c, 0x01, 0x03, 0x09, 0x05, 0x00, 0x0f, 0x04, 0x08, 0x06, 0x02, 0x0a,
    0x06, 0x0f, 0x0e, 0x09, 0x0b, 0x03, 0x00, 0x08, 0x0c, 0x02, 0x0d, 0x07, 0x01, 0x04, 0x0a, 0x05,
    0x0a, 0x02, 0x08, 0x04, 0x07, 0x06, 0x01, 0x05, 0x0f, 0x0b, 0x09, 0x0e, 0x03, 0x0c, 0x0d, 0x00};

  private short[] h;
  private short[] v;
  private short[] m;
  private byte[] block;
  /** Bytes waiting in `block`, and the message length so far; the counter is eight times the latter. */
  private short filled;
  private short bytesSoFar;

  /** Nothing here has to outlive the command that asked for it, so the smaller deselect pool serves. */
  Blake512() {
    h = JCSystem.makeTransientShortArray((short)(8 * LIMBS), JCSystem.CLEAR_ON_DESELECT);
    v = JCSystem.makeTransientShortArray((short)(WORDS * LIMBS), JCSystem.CLEAR_ON_DESELECT);
    m = JCSystem.makeTransientShortArray((short)(WORDS * LIMBS), JCSystem.CLEAR_ON_DESELECT);
    block = JCSystem.makeTransientByteArray(BLOCK, JCSystem.CLEAR_ON_DESELECT);
    reset();
  }

  void reset() {
    for (short w = 0; w < 8; w++) {
      h[(short)(w * LIMBS)] = Util.getShort(IV, (short)(w * 8 + 6));
      h[(short)(w * LIMBS + 1)] = Util.getShort(IV, (short)(w * 8 + 4));
      h[(short)(w * LIMBS + 2)] = Util.getShort(IV, (short)(w * 8 + 2));
      h[(short)(w * LIMBS + 3)] = Util.getShort(IV, (short)(w * 8));
    }
    filled = 0;
    bytesSoFar = 0;
  }

  /**
   * Feed the hash. The last block is never compressed here: only finish() knows whether it will need a
   * block of padding of its own, which is the case whenever it holds more than 111 bytes.
   */
  void update(byte[] src, short off, short len) {
    if ((short)(bytesSoFar + len) < 0) {
      // The counter is a message bit length held in one limb, which bounds the message at 4095 bytes.
      ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
    }
    short flushed = (short)(bytesSoFar - filled);
    for (short i = 0; i < len; i++) {
      if (filled == BLOCK) {
        compress((short)((flushed + BLOCK) * 8), true, (short)16);
        flushed = (short)(flushed + BLOCK);
        filled = 0;
      }
      block[filled] = src[(short)(off + i)];
      filled++;
    }
    bytesSoFar = (short)(flushed + filled);
  }

  /** The padded end of the message, then the chaining value out as eight big-endian words. */
  void finish(byte[] out, short outOff) {
    short bits = (short)(bytesSoFar * 8);
    if (filled <= 111) {
      block[filled] = (byte)0x80;
      zeroFrom((short)(filled + 1));
      block[111] |= 0x01;
      putLength(bits);
      compress(bits, true, (short)16);
    } else {
      if (filled < BLOCK) {
        block[filled] = (byte)0x80;
        zeroFrom((short)(filled + 1));
      }
      compress(bits, true, (short)16);
      zeroFrom((short)0);
      if (filled == BLOCK) {
        // The message filled its block exactly, so the bit that ends the message starts the next one.
        block[0] = (byte)0x80;
      }
      block[111] = 0x01;
      putLength(bits);
      compress((short)0, false, (short)16);
    }

    for (short w = 0; w < 8; w++) {
      for (short l = 0; l < LIMBS; l++) {
        Util.setShort(out, (short)(outOff + w * 8 + (LIMBS - 1 - l) * 2), h[(short)(w * LIMBS + l)]);
      }
    }
    reset();
  }

  /**
   * One compression of a block the caller supplies, from the initial chaining value. Probes use this
   * to compare against blake512.py one block at a time instead of only seeing a whole digest.
   */
  void compressBlock(byte[] src, short off, short counter, byte[] out, short outOff) {
    reset();
    Util.arrayCopyNonAtomic(src, off, block, (short)0, BLOCK);
    compress(counter, true, (short)16);
    writeWords(h, out, outOff);
  }

  /** Eight words out as big-endian, which is how the digest and the state are read. */
  private void writeWords(short[] from, byte[] out, short outOff) {
    for (short w = 0; w < 8; w++) {
      for (short l = 0; l < LIMBS; l++) {
        Util.setShort(out, (short)(outOff + w * 8 + (LIMBS - 1 - l) * 2), from[(short)(w * LIMBS + l)]);
      }
    }
  }

  private void zeroFrom(short from) {
    for (short i = from; i < BLOCK; i++) {
      block[i] = 0;
    }
  }

  private void putLength(short bits) {
    block[126] = (byte)(bits >>> 8);
    block[127] = (byte)bits;
  }

  /** One compression: the schedule and the state, sixteen rounds, then the XOR back into the chain. */
  private void compress(short counter, boolean withCounter, short stopAfter) {
    loadSchedule();
    initState(counter, withCounter);
    for (short r = 0; r < stopAfter; r++) {
      roundSet((short)((r % 10) * 16));
    }
    for (short i = 0; i < 8 * LIMBS; i++) {
      h[i] = (short)(h[i] ^ v[i] ^ v[(short)(32 + i)]);
    }
  }

  /** The block as sixteen big-endian words, limbs least significant first. */
  private void loadSchedule() {
    for (short w = 0; w < WORDS; w++) {
      short base = (short)(w * 8);
      m[(short)(w * LIMBS)] = Util.getShort(block, (short)(base + 6));
      m[(short)(w * LIMBS + 1)] = Util.getShort(block, (short)(base + 4));
      m[(short)(w * LIMBS + 2)] = Util.getShort(block, (short)(base + 2));
      m[(short)(w * LIMBS + 3)] = Util.getShort(block, base);
    }
  }

  /** v0..v7 is the chain, v8..v15 the first eight digits of pi, and the counter joins v12 and v13 --
   *  messages this card hashes never reach 4096 bytes, so it lives in one limb of each. */
  private void initState(short counter, boolean withCounter) {
    for (short i = 0; i < 8 * LIMBS; i++) {
      v[i] = h[i];
    }
    for (short w = 0; w < 8; w++) {
      v[(short)(32 + w * LIMBS)] = Util.getShort(U, (short)(w * 8 + 6));
      v[(short)(32 + w * LIMBS + 1)] = Util.getShort(U, (short)(w * 8 + 4));
      v[(short)(32 + w * LIMBS + 2)] = Util.getShort(U, (short)(w * 8 + 2));
      v[(short)(32 + w * LIMBS + 3)] = Util.getShort(U, (short)(w * 8));
    }
    if (withCounter) {
      v[48] ^= counter;
      v[52] ^= counter;
    }
  }


  private void roundSet(short row) {
    round(row, (short)0, (short)4, (short)8, (short)12, (short)0, (short)1);
    round(row, (short)1, (short)5, (short)9, (short)13, (short)2, (short)3);
    round(row, (short)2, (short)6, (short)10, (short)14, (short)4, (short)5);
    round(row, (short)3, (short)7, (short)11, (short)15, (short)6, (short)7);
    round(row, (short)0, (short)5, (short)10, (short)15, (short)8, (short)9);
    round(row, (short)1, (short)6, (short)11, (short)12, (short)10, (short)11);
    round(row, (short)2, (short)7, (short)8, (short)13, (short)12, (short)13);
    round(row, (short)3, (short)4, (short)9, (short)14, (short)14, (short)15);
  }

  /**
   * The round function on words a, b, c and d of the state. The message words come in crossed with the
   * pi constants -- m[sigma 2i] ^ u[sigma 2i+1] in the first half of the round, the pair the other way
   * in the second -- and everything between loading the four words and storing them is in the frame.
   */
  private void round(short row, short oa, short ob, short oc, short od, short si, short sj) {
    short ai = (short)(oa * LIMBS), bi = (short)(ob * LIMBS);
    short ci = (short)(oc * LIMBS), di = (short)(od * LIMBS);
    short a0 = v[ai], a1 = v[(short)(ai + 1)], a2 = v[(short)(ai + 2)], a3 = v[(short)(ai + 3)];
    short b0 = v[bi], b1 = v[(short)(bi + 1)], b2 = v[(short)(bi + 2)], b3 = v[(short)(bi + 3)];
    short c0 = v[ci], c1 = v[(short)(ci + 1)], c2 = v[(short)(ci + 2)], c3 = v[(short)(ci + 3)];
    short d0 = v[di], d1 = v[(short)(di + 1)], d2 = v[(short)(di + 2)], d3 = v[(short)(di + 3)];

    short wi = (short)(SIGMA[(short)(row + si)] & 0xFF);
    short wj = (short)(SIGMA[(short)(row + sj)] & 0xFF);
    short mi = (short)(wi * LIMBS), mj = (short)(wj * LIMBS);
    short ui = (short)(wi * 8), uj = (short)(wj * 8);
    short x0 = (short)(m[mi] ^ Util.getShort(U, (short)(uj + 6)));
    short x1 = (short)(m[(short)(mi + 1)] ^ Util.getShort(U, (short)(uj + 4)));
    short x2 = (short)(m[(short)(mi + 2)] ^ Util.getShort(U, (short)(uj + 2)));
    short x3 = (short)(m[(short)(mi + 3)] ^ Util.getShort(U, uj));
    short y0 = (short)(m[mj] ^ Util.getShort(U, (short)(ui + 6)));
    short y1 = (short)(m[(short)(mj + 1)] ^ Util.getShort(U, (short)(ui + 4)));
    short y2 = (short)(m[(short)(mj + 2)] ^ Util.getShort(U, (short)(ui + 2)));
    short y3 = (short)(m[(short)(mj + 3)] ^ Util.getShort(U, ui));

    short carry;
    short t0, t1, t2, t3;

    /*
     * Six word additions, each a carry walk over four limbs. The carry cannot be read from the sign of
     * an int sum: the converter narrows a sum it believes to be narrow, so a + b of two small limbs
     * lands at 2 rather than -65534 and reads as a carry. The walk therefore never widens -- it adds in
     * shorts (a wrapped low 16 bits is the right answer anyway) and asks the question a biased compare
     * answers: did the sum come out below the operand it started from, which is unsigned overflow.
     */
    t0 = a0;
    a0 = (short)(a0 + b0);
    carry = (short)(((short)(a0 ^ BIAS) < (short)(t0 ^ BIAS)) ? 1 : 0);
    t0 = a1;
    a1 = (short)(a1 + b1 + carry);
    carry = (short)(((short)(a1 ^ BIAS) < (short)(t0 ^ BIAS)) ? 1 : 0);
    t0 = a2;
    a2 = (short)(a2 + b2 + carry);
    carry = (short)(((short)(a2 ^ BIAS) < (short)(t0 ^ BIAS)) ? 1 : 0);
    t0 = a3;
    a3 = (short)(a3 + b3 + carry);
    t0 = a0;
    a0 = (short)(a0 + x0);
    carry = (short)(((short)(a0 ^ BIAS) < (short)(t0 ^ BIAS)) ? 1 : 0);
    t0 = a1;
    a1 = (short)(a1 + x1 + carry);
    carry = (short)(((short)(a1 ^ BIAS) < (short)(t0 ^ BIAS)) ? 1 : 0);
    t0 = a2;
    a2 = (short)(a2 + x2 + carry);
    carry = (short)(((short)(a2 ^ BIAS) < (short)(t0 ^ BIAS)) ? 1 : 0);
    t0 = a3;
    a3 = (short)(a3 + x3 + carry);
    d0 ^= a0; d1 ^= a1; d2 ^= a2; d3 ^= a3;
    t0 = d0; d0 = d2; d2 = t0;
    t1 = d1; d1 = d3; d3 = t1;
    t0 = c0;
    c0 = (short)(c0 + d0);
    carry = (short)(((short)(c0 ^ BIAS) < (short)(t0 ^ BIAS)) ? 1 : 0);
    t0 = c1;
    c1 = (short)(c1 + d1 + carry);
    carry = (short)(((short)(c1 ^ BIAS) < (short)(t0 ^ BIAS)) ? 1 : 0);
    t0 = c2;
    c2 = (short)(c2 + d2 + carry);
    carry = (short)(((short)(c2 ^ BIAS) < (short)(t0 ^ BIAS)) ? 1 : 0);
    t0 = c3;
    c3 = (short)(c3 + d3 + carry);
    b0 ^= c0; b1 ^= c1; b2 ^= c2; b3 ^= c3;
    // rotr 25 is rotr 24 -- a limb shift with a byte shuffle -- and then rotr 1.
    t0 = (short)(((b1 >>> 8) & 0xFF) | (b2 << 8));
    t1 = (short)(((b2 >>> 8) & 0xFF) | (b3 << 8));
    t2 = (short)(((b3 >>> 8) & 0xFF) | (b0 << 8));
    t3 = (short)(((b0 >>> 8) & 0xFF) | (b1 << 8));
    b0 = (short)(shr1(t0) | (short)(t1 << 15));
    b1 = (short)(shr1(t1) | (short)(t2 << 15));
    b2 = (short)(shr1(t2) | (short)(t3 << 15));
    b3 = (short)(shr1(t3) | (short)(t0 << 15));
    t0 = a0;
    a0 = (short)(a0 + b0);
    carry = (short)(((short)(a0 ^ BIAS) < (short)(t0 ^ BIAS)) ? 1 : 0);
    t0 = a1;
    a1 = (short)(a1 + b1 + carry);
    carry = (short)(((short)(a1 ^ BIAS) < (short)(t0 ^ BIAS)) ? 1 : 0);
    t0 = a2;
    a2 = (short)(a2 + b2 + carry);
    carry = (short)(((short)(a2 ^ BIAS) < (short)(t0 ^ BIAS)) ? 1 : 0);
    t0 = a3;
    a3 = (short)(a3 + b3 + carry);
    t0 = a0;
    a0 = (short)(a0 + y0);
    carry = (short)(((short)(a0 ^ BIAS) < (short)(t0 ^ BIAS)) ? 1 : 0);
    t0 = a1;
    a1 = (short)(a1 + y1 + carry);
    carry = (short)(((short)(a1 ^ BIAS) < (short)(t0 ^ BIAS)) ? 1 : 0);
    t0 = a2;
    a2 = (short)(a2 + y2 + carry);
    carry = (short)(((short)(a2 ^ BIAS) < (short)(t0 ^ BIAS)) ? 1 : 0);
    t0 = a3;
    a3 = (short)(a3 + y3 + carry);
    d0 ^= a0; d1 ^= a1; d2 ^= a2; d3 ^= a3;
    t0 = d0; d0 = d1; d1 = d2; d2 = d3; d3 = t0;
    t0 = c0;
    c0 = (short)(c0 + d0);
    carry = (short)(((short)(c0 ^ BIAS) < (short)(t0 ^ BIAS)) ? 1 : 0);
    t0 = c1;
    c1 = (short)(c1 + d1 + carry);
    carry = (short)(((short)(c1 ^ BIAS) < (short)(t0 ^ BIAS)) ? 1 : 0);
    t0 = c2;
    c2 = (short)(c2 + d2 + carry);
    carry = (short)(((short)(c2 ^ BIAS) < (short)(t0 ^ BIAS)) ? 1 : 0);
    t0 = c3;
    c3 = (short)(c3 + d3 + carry);
    b0 ^= c0; b1 ^= c1; b2 ^= c2; b3 ^= c3;
    // rotr 11 is rotr 8 and then rotr 3.
    t0 = (short)(((b0 >>> 8) & 0xFF) | (b1 << 8));
    t1 = (short)(((b1 >>> 8) & 0xFF) | (b2 << 8));
    t2 = (short)(((b2 >>> 8) & 0xFF) | (b3 << 8));
    t3 = (short)(((b3 >>> 8) & 0xFF) | (b0 << 8));
    b0 = (short)(shr3(t0) | (short)(t1 << 13));
    b1 = (short)(shr3(t1) | (short)(t2 << 13));
    b2 = (short)(shr3(t2) | (short)(t3 << 13));
    b3 = (short)(shr3(t3) | (short)(t0 << 13));
    v[ai] = a0; v[(short)(ai + 1)] = a1; v[(short)(ai + 2)] = a2; v[(short)(ai + 3)] = a3;
    v[bi] = b0; v[(short)(bi + 1)] = b1; v[(short)(bi + 2)] = b2; v[(short)(bi + 3)] = b3;
    v[ci] = c0; v[(short)(ci + 1)] = c1; v[(short)(ci + 2)] = c2; v[(short)(ci + 3)] = c3;
    v[di] = d0; v[(short)(di + 1)] = d1; v[(short)(di + 2)] = d2; v[(short)(di + 3)] = d3;
  }

  /**
   * Logical right shift of a short. The bytecode shifts an arithmetic-promoted int, so the sign bits
   * have to be removed again; three bits and eight bits are the only distances the rotations above
   * need, and eight of them fit a byte mask.
   */
  private static short shr1(short x) {
    return (short)((x < 0) ? ((x >>> 1) ^ BIAS) : (x >>> 1));
  }

  private static short shr3(short x) {
    return (short)((x < 0) ? ((x >>> 3) ^ (short)-8192) : (x >>> 3));
  }
}
