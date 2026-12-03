package im.status.keycard.edpoc;

import im.status.keycard.math.CurveMath;
import javacard.framework.ISOException;
import javacard.framework.JCSystem;
import javacard.framework.Util;

/**
 * ed25519 public keys from the card's own EC engine. The curve in PARAMS is the short Weierstrass
 * curve birational to ed25519,
 *
 *   Y^2 = X^3 + aX + b   over 2^255-19,  a = (3 - A^2)/3,  b = (2A^3 - 9A)/27,  A = 486662
 *
 * with the map
 *
 *   u = (1 + y) / (1 - y)   phi(x, y) = (u + A/3, L u / x)   and   L^2 = -486664
 *
 * so the engine multiplies the image of the ed25519 base point and gets the same point the Edwards
 * loop would, in milliseconds rather than seconds, and both coordinates come back -- the parity of
 * x survives, so unlike the ladder there is one answer and nothing for the host to choose between.
 *
 * What is left is the inverse map, which needs two divisions:
 *
 *   u = X - A/3    y = (u - 1) / (u + 1)    x = L u / Y
 *
 * Both denominators go through a single Fermat inversion (Montgomery's trick: invert the product,
 * then multiply each denominator by the other to recover its own inverse), which is what makes this
 * route cost half a second on the card instead of a full one.
 *
 * decode() is the other direction, for a point that arrives as 32 bytes rather than as the generator:
 *
 *   x^2 = (y^2 - 1) / (d y^2 + 1)    u = (1 + y) / (1 - y)    (X, Y) = (u + A/3, L u / x)
 *
 * a square root and three divisions, and what RAILGUN's blinding asks for: it hands over blinded
 * viewing keys as encodings and wants points back. multiplyDecoded() then multiplies whatever
 * decode() left behind, so the pair covers an arbitrary point rather than only the base point.
 *
 * The map is a bijection only off a handful of points: the identity and the 2-torsion, where
 * either Y or u + 1 is zero. A nonzero scalar reduced mod the group order cannot reach either, but
 * both are checked: multiplyDecoded() takes its point from the interface, and the alternative to
 * checking is returning a wrong point with no sign of it.
 */
class Weierstrass25519 {
  /** The scalar was a multiple of the group order, so the point is the identity. */
  static final short SW_SCALAR_IS_ZERO = (short)0x6594;
  /** The point came back on the small-order part, where the map to Edwards is not defined. */
  static final short SW_TRANSFORM_UNDEFINED = (short)0x6595;
  /** The 32 bytes named no point: that y has no x on this curve. */
  static final short SW_NOT_ON_CURVE = (short)0x6596;

  private static final short FE_LEN = Field25519.FE_LEN;
  private static final short POINT_LEN = (short)(FE_LEN * 2 + 1);

  private static final short PX = (short)1;
  private static final short PY = (short)(FE_LEN + 1);

  private static final short U = 0;
  private static final short V = FE_LEN;
  private static final short INV_U1 = (short)(FE_LEN * 2);
  private static final short INV_Y = (short)(FE_LEN * 3);
  private static final short EDWARDS_Y = (short)(FE_LEN * 4);

  /**
   * The domain parameters CurveMath wants, in the order its constructor reads them:
   * p | a | b | 04 Gx Gy | r. The generator is an ANSI X9.62 uncompressed point, so
   * two bytes longer than the fields around it.
   */
  static final byte[] PARAMS = {
    (byte)0x7f, (byte)0xff, (byte)0xff, (byte)0xff, (byte)0xff, (byte)0xff, (byte)0xff, (byte)0xff,
    (byte)0xff, (byte)0xff, (byte)0xff, (byte)0xff, (byte)0xff, (byte)0xff, (byte)0xff, (byte)0xff,
    (byte)0xff, (byte)0xff, (byte)0xff, (byte)0xff, (byte)0xff, (byte)0xff, (byte)0xff, (byte)0xff,
    (byte)0xff, (byte)0xff, (byte)0xff, (byte)0xff, (byte)0xff, (byte)0xff, (byte)0xff, (byte)0xed,
    (byte)0x2a, (byte)0xaa, (byte)0xaa, (byte)0xaa, (byte)0xaa, (byte)0xaa, (byte)0xaa, (byte)0xaa,
    (byte)0xaa, (byte)0xaa, (byte)0xaa, (byte)0xaa, (byte)0xaa, (byte)0xaa, (byte)0xaa, (byte)0xaa,
    (byte)0xaa, (byte)0xaa, (byte)0xaa, (byte)0xaa, (byte)0xaa, (byte)0xaa, (byte)0xaa, (byte)0xaa,
    (byte)0xaa, (byte)0xaa, (byte)0xaa, (byte)0x98, (byte)0x49, (byte)0x14, (byte)0xa1, (byte)0x44,
    (byte)0x7b, (byte)0x42, (byte)0x5e, (byte)0xd0, (byte)0x97, (byte)0xb4, (byte)0x25, (byte)0xed,
    (byte)0x09, (byte)0x7b, (byte)0x42, (byte)0x5e, (byte)0xd0, (byte)0x97, (byte)0xb4, (byte)0x25,
    (byte)0xed, (byte)0x09, (byte)0x7b, (byte)0x42, (byte)0x5e, (byte)0xd0, (byte)0x97, (byte)0xb4,
    (byte)0x26, (byte)0x0b, (byte)0x5e, (byte)0x9c, (byte)0x77, (byte)0x10, (byte)0xc8, (byte)0x64,
    (byte)0x04, (byte)0x2a, (byte)0xaa, (byte)0xaa, (byte)0xaa, (byte)0xaa, (byte)0xaa, (byte)0xaa,
    (byte)0xaa, (byte)0xaa, (byte)0xaa, (byte)0xaa, (byte)0xaa, (byte)0xaa, (byte)0xaa, (byte)0xaa,
    (byte)0xaa, (byte)0xaa, (byte)0xaa, (byte)0xaa, (byte)0xaa, (byte)0xaa, (byte)0xaa, (byte)0xaa,
    (byte)0xaa, (byte)0xaa, (byte)0xaa, (byte)0xaa, (byte)0xaa, (byte)0xaa, (byte)0xad, (byte)0x24,
    (byte)0x5a, (byte)0x5f, (byte)0x51, (byte)0xe6, (byte)0x5e, (byte)0x47, (byte)0x5f, (byte)0x79,
    (byte)0x4b, (byte)0x1f, (byte)0xe1, (byte)0x22, (byte)0xd3, (byte)0x88, (byte)0xb7, (byte)0x2e,
    (byte)0xb3, (byte)0x6d, (byte)0xc2, (byte)0xb2, (byte)0x81, (byte)0x92, (byte)0x83, (byte)0x9e,
    (byte)0x4d, (byte)0xd6, (byte)0x16, (byte)0x3a, (byte)0x5d, (byte)0x81, (byte)0x31, (byte)0x2c,
    (byte)0x14, (byte)0x10, (byte)0x00, (byte)0x00, (byte)0x00, (byte)0x00, (byte)0x00, (byte)0x00,
    (byte)0x00, (byte)0x00, (byte)0x00, (byte)0x00, (byte)0x00, (byte)0x00, (byte)0x00, (byte)0x00,
    (byte)0x00, (byte)0x14, (byte)0xde, (byte)0xf9, (byte)0xde, (byte)0xa2, (byte)0xf7, (byte)0x9c,
    (byte)0xd6, (byte)0x58, (byte)0x12, (byte)0x63, (byte)0x1a, (byte)0x5c, (byte)0xf5, (byte)0xd3,
    (byte)0xed
  };

  static final short G = 96;
  static final short ORDER = 161;

  static final byte[] MAP_L = {
    (byte)0x0f, (byte)0x26, (byte)0xed, (byte)0xf4, (byte)0x60, (byte)0xa0, (byte)0x06, (byte)0xbb,
    (byte)0xd2, (byte)0x7b, (byte)0x08, (byte)0xdc, (byte)0x03, (byte)0xfc, (byte)0x4f, (byte)0x7e,
    (byte)0xc5, (byte)0xa1, (byte)0xd3, (byte)0xd1, (byte)0x4b, (byte)0x7d, (byte)0x1a, (byte)0x82,
    (byte)0xcc, (byte)0x6e, (byte)0x04, (byte)0xaa, (byte)0xff, (byte)0x45, (byte)0x7e, (byte)0x06
  };

  static final byte[] MAP_A_OVER_3 = {
    (byte)0x2a, (byte)0xaa, (byte)0xaa, (byte)0xaa, (byte)0xaa, (byte)0xaa, (byte)0xaa, (byte)0xaa,
    (byte)0xaa, (byte)0xaa, (byte)0xaa, (byte)0xaa, (byte)0xaa, (byte)0xaa, (byte)0xaa, (byte)0xaa,
    (byte)0xaa, (byte)0xaa, (byte)0xaa, (byte)0xaa, (byte)0xaa, (byte)0xaa, (byte)0xaa, (byte)0xaa,
    (byte)0xaa, (byte)0xaa, (byte)0xaa, (byte)0xaa, (byte)0xaa, (byte)0xad, (byte)0x24, (byte)0x51
  };

  static final byte[] ONE = {
    (byte)0x00, (byte)0x00, (byte)0x00, (byte)0x00, (byte)0x00, (byte)0x00, (byte)0x00, (byte)0x00,
    (byte)0x00, (byte)0x00, (byte)0x00, (byte)0x00, (byte)0x00, (byte)0x00, (byte)0x00, (byte)0x00,
    (byte)0x00, (byte)0x00, (byte)0x00, (byte)0x00, (byte)0x00, (byte)0x00, (byte)0x00, (byte)0x00,
    (byte)0x00, (byte)0x00, (byte)0x00, (byte)0x00, (byte)0x00, (byte)0x00, (byte)0x00, (byte)0x01
  };

  /** The curve has this cofactor, its generator does not: scalars
   * reduce modulo r. */
  static final byte COFACTOR = 8;

  /** d = -121665/121666, the ed25519 twist, for recovering x from y. */
  private static final byte[] EDWARDS_D = {
    (byte)0x52, (byte)0x03, (byte)0x6c, (byte)0xee, (byte)0x2b, (byte)0x6f, (byte)0xfe, (byte)0x73,
    (byte)0x8c, (byte)0xc7, (byte)0x40, (byte)0x79, (byte)0x77, (byte)0x79, (byte)0xe8, (byte)0x98,
    (byte)0x00, (byte)0x70, (byte)0x0a, (byte)0x4d, (byte)0x41, (byte)0x41, (byte)0xd8, (byte)0xab,
    (byte)0x75, (byte)0xeb, (byte)0x4d, (byte)0xca, (byte)0x13, (byte)0x59, (byte)0x78, (byte)0xa3
  };


  private Field25519 field;
  private CurveMath curve;
  private byte[] point;
  private byte[] src;
  private byte[] slot;
  private byte[] scalar;

  /* The accumulator of a sum, in Jacobian coordinates: (X/Z^2, Y/Z^3) standing for one point. */
  private static final short J_X = 0;
  private static final short J_Y = FE_LEN;
  private static final short J_Z = (short)(FE_LEN * 2);

  private static final short A_X = 0;
  private static final short A_Y = FE_LEN;

  private static final short T0 = 0;
  private static final short T1 = FE_LEN;
  private static final short T2 = (short)(FE_LEN * 2);
  private static final short T3 = (short)(FE_LEN * 3);
  private static final short T4 = (short)(FE_LEN * 4);
  private static final short T5 = (short)(FE_LEN * 5);
  private static final short T6 = (short)(FE_LEN * 6);

  private byte[] jac;
  private byte[] addend;
  private byte[] tmp;

  /**
   * Builds the curve on the card. On a math package without the point multiplication this throws
   * ISOException SW_FUNC_NOT_SUPPORTED, which the applet catches once and answers with the Edwards
   * loop instead.
   */
  Weierstrass25519(Field25519 field) {
    this.field = field;
    curve = new CurveMath(PARAMS, (short)0, (short)256, COFACTOR);
    point = JCSystem.makeTransientByteArray(POINT_LEN, JCSystem.CLEAR_ON_DESELECT);
    src = JCSystem.makeTransientByteArray(POINT_LEN, JCSystem.CLEAR_ON_DESELECT);
    slot = JCSystem.makeTransientByteArray((short)(FE_LEN * 5), JCSystem.CLEAR_ON_DESELECT);
    scalar = JCSystem.makeTransientByteArray(FE_LEN, JCSystem.CLEAR_ON_DESELECT);
    jac = JCSystem.makeTransientByteArray((short)(FE_LEN * 3), JCSystem.CLEAR_ON_DESELECT);
    addend = JCSystem.makeTransientByteArray((short)(FE_LEN * 2), JCSystem.CLEAR_ON_DESELECT);
    tmp = JCSystem.makeTransientByteArray((short)(FE_LEN * 7), JCSystem.CLEAR_ON_DESELECT);
  }

  /**
   * The public key of a clamped scalar: RFC 8032 order in, RFC 8032 order out.
   */
  void publicKey(byte[] scalarLE, short scalarOff, byte[] outLE, short outOff) {
    prepareScalar(scalarLE, scalarOff);
    curve.pointMultiply(PARAMS, G, scalar, (short)0, point, (short)0);
    encode(outLE, outOff);
  }

  /**
   * decode()'s point times a scalar, encoded again. Not to be called before decode(), which is what
   * fills the buffer the engine reads; the multiplication is the one the isogeny makes possible,
   * [k]phi(P) mapping back to phi([k]P), so an ed25519 point is multiplied on the curve engine
   * without any ed25519 arithmetic.
   */
  void multiplyDecoded(byte[] scalarLE, short scalarOff, byte[] outLE, short outOff) {
    multiplyRaw(scalarLE, scalarOff);
    encode(outLE, outOff);
  }

  /**
   * Two scalar multiplications and their sum: [a]P + [b]Q, encodings in and out. This is the shape a
   * verification is (sB - cA) and the shape every member of a ring signature is (sG + cP), and it is
   * the reason addition lives here rather than in the Edwards domain: the engine's products arrive as
   * affine points on the Weierstrass image, and taking each of them back through the map to Edwards
   * to add them and forward again would spend an inversion per point. In Jacobian coordinates the sum
   * needs no division at all and the one inversion goes to the point that leaves the card.
   */
  void combo(byte[] encP, short pOff, byte[] scalarLE, short sOff,
             byte[] encQ, short qOff, byte[] scalarLE2, short s2Off,
             byte[] outLE, short outOff) {
    decode(encP, pOff, null, (short)0);
    multiplyRaw(scalarLE, sOff);
    Util.arrayCopyNonAtomic(point, PX, jac, J_X, FE_LEN);
    Util.arrayCopyNonAtomic(point, PY, jac, J_Y, FE_LEN);
    Util.arrayCopyNonAtomic(ONE, (short)0, jac, J_Z, FE_LEN);

    decode(encQ, qOff, null, (short)0);
    multiplyRaw(scalarLE2, s2Off);

    jacAddAffine(point, PX, point, PY);
    encodeSum(outLE, outOff);
  }

  /** The sum starts at P, and Q is what gets added to it, both as encodings. */
  void prepareAdd(byte[] encP, short pOff, byte[] encQ, short qOff) {
    decode(encP, pOff, null, (short)0);
    Util.arrayCopyNonAtomic(src, PX, jac, J_X, FE_LEN);
    Util.arrayCopyNonAtomic(src, PY, jac, J_Y, FE_LEN);
    Util.arrayCopyNonAtomic(ONE, (short)0, jac, J_Z, FE_LEN);

    decode(encQ, qOff, null, (short)0);
    Util.arrayCopyNonAtomic(src, PX, addend, A_X, FE_LEN);
    Util.arrayCopyNonAtomic(src, PY, addend, A_Y, FE_LEN);
  }

  short addTimes(short times) {
    for (short i = 0; i < times; i++) {
      jacAddAffine(addend, A_X, addend, A_Y);
    }

    return times;
  }

  /**
      * An ed25519 encoding to the point it names, left in the engine's own buffer, with the coordinates
   * written out big-endian as x then y for whoever asked -- or into nothing, when the caller only
   * wants the point. The sign bit is the top bit of the last little-endian byte and is the only thing
   * that tells the two roots apart.
   */
  void decode(byte[] encLE, short encOff, byte[] outXY, short xyOff) {
    short sign = (short)((encLE[(short)(encOff + FE_LEN - 1)] >>> 7) & 1);

    Field25519.reverseInto(encLE, encOff, slot, U);
    slot[0] &= (byte)0x7f;

    field.product(slot, INV_U1, slot, U, slot, U);
    field.mul(slot, INV_U1, EDWARDS_D, (short)0);
    field.add(slot, INV_U1, ONE, (short)0);
    field.product(slot, INV_Y, slot, U, slot, U);
    field.sub(slot, INV_Y, ONE, (short)0);
    field.invert(slot, INV_U1);
    field.product(slot, INV_Y, slot, INV_Y, slot, INV_U1);

    if (!field.sqrt(slot, INV_Y)) {
      ISOException.throwIt(SW_NOT_ON_CURVE);
    }

    if ((slot[(short)(INV_Y + FE_LEN - 1)] & 1) != sign) {
      if (field.isZero(slot, INV_Y)) {
        ISOException.throwIt(SW_NOT_ON_CURVE);
      }

      field.difference(slot, INV_Y, Field25519.FIELD_P, (short)0, slot, INV_Y);
    }

    if (outXY != null) {
      Util.arrayCopyNonAtomic(slot, INV_Y, outXY, xyOff, FE_LEN);
      Util.arrayCopyNonAtomic(slot, U, outXY, (short)(xyOff + FE_LEN), FE_LEN);
    }

    Util.arrayCopyNonAtomic(slot, INV_Y, slot, EDWARDS_Y, FE_LEN);
    field.sum(slot, INV_U1, slot, U, ONE, (short)0);
    field.difference(slot, V, ONE, (short)0, slot, U);

    if (field.isZero(slot, V)) {
      ISOException.throwIt(SW_TRANSFORM_UNDEFINED);
    }

    field.invert(slot, V);
    field.product(slot, INV_U1, slot, INV_U1, slot, V);
    field.invert(slot, EDWARDS_Y);
    field.product(slot, V, slot, INV_U1, MAP_L, (short)0);
    field.mul(slot, V, slot, EDWARDS_Y);

    src[0] = (byte)0x04;
    field.sum(src, PX, slot, INV_U1, MAP_A_OVER_3, (short)0);
    Util.arrayCopyNonAtomic(slot, V, src, PY, FE_LEN);
  }

  /** RFC 8032 order in, big-endian and below the group order, which is what the engine takes. */
  private void prepareScalar(byte[] scalarLE, short scalarOff) {
    Field25519.reverseInto(scalarLE, scalarOff, scalar, (short)0);
    field.reduce(scalar, (short)0, PARAMS, ORDER);

    if (field.isZero(scalar, (short)0)) {
      ISOException.throwIt(SW_SCALAR_IS_ZERO);
    }
  }

  /** decode()'s point times a scalar, left affine in the engine's buffer. */
  private void multiplyRaw(byte[] scalarLE, short scalarOff) {
    prepareScalar(scalarLE, scalarOff);
    curve.pointMultiply(src, (short)0, scalar, (short)0, point, (short)0);
  }

  /**
   * acc = acc + (x2, y2), the added point affine and the accumulator Jacobian, which is the cheaper
   * half of the pair: eleven multiplications and no inversion, since Z2 is one.
   *
   * H = 0 with R = 0 is the doubling this formula does not cover, and H = 0 with R nonzero is P + (-P),
   * the point at infinity, which has no coordinates to return.
   */
  private void jacAddAffine(byte[] x2, short x2Off, byte[] y2, short y2Off) {
    Util.arrayCopyNonAtomic(jac, J_Z, tmp, T0, FE_LEN);
    field.mul(tmp, T0, tmp, T0);
    field.product(tmp, T1, x2, x2Off, tmp, T0);
    field.product(tmp, T2, y2, y2Off, tmp, T0);
    field.mul(tmp, T2, jac, J_Z);
    field.difference(tmp, T3, tmp, T1, jac, J_X);
    field.difference(tmp, T4, tmp, T2, jac, J_Y);

    if (field.isZero(tmp, T3)) {
      if (field.isZero(tmp, T4)) {
        jacDouble();
        return;
      }

      ISOException.throwIt(SW_TRANSFORM_UNDEFINED);
    }

    field.product(tmp, T5, tmp, T3, tmp, T3);
    field.product(tmp, T6, tmp, T3, tmp, T5);
    field.product(tmp, T1, jac, J_X, tmp, T5);
    field.product(tmp, T0, tmp, T4, tmp, T4);
    field.difference(tmp, T0, tmp, T0, tmp, T6);
    field.sum(jac, J_X, tmp, T1, tmp, T1);
    field.difference(jac, J_X, tmp, T0, jac, J_X);

    field.difference(tmp, T2, tmp, T1, jac, J_X);
    field.mul(tmp, T2, tmp, T4);
    field.mul(tmp, T6, jac, J_Y);
    field.difference(jac, J_Y, tmp, T2, tmp, T6);
    field.mul(jac, J_Z, tmp, T3);
  }

  /** acc = 2 acc, generic a because the Weierstrass image of ed25519 has no special coefficient. */
  private void jacDouble() {
    field.product(tmp, T0, jac, J_X, jac, J_X);
    field.product(tmp, T1, jac, J_Y, jac, J_Y);
    field.product(tmp, T2, jac, J_Z, jac, J_Z);
    field.product(tmp, T5, tmp, T1, tmp, T1);

    field.sum(tmp, T3, jac, J_X, tmp, T1);
    field.mul(tmp, T3, tmp, T3);
    field.difference(tmp, T3, tmp, T3, tmp, T0);
    field.sub(tmp, T3, tmp, T5);
    field.sum(tmp, T3, tmp, T3, tmp, T3);

    field.product(tmp, T4, tmp, T2, tmp, T2);
    field.mul(tmp, T4, PARAMS, FE_LEN);
    field.sum(tmp, T6, tmp, T0, tmp, T0);
    field.add(tmp, T6, tmp, T0);
    field.add(tmp, T4, tmp, T6);

    /* 8 YYYY and 2 Y Z while Y and Z are still the old ones. */
    field.sum(tmp, T1, tmp, T5, tmp, T5);
    field.sum(tmp, T1, tmp, T1, tmp, T1);
    field.sum(tmp, T1, tmp, T1, tmp, T1);
    field.product(tmp, T6, jac, J_Y, jac, J_Z);
    field.sum(tmp, T6, tmp, T6, tmp, T6);

    field.product(jac, J_X, tmp, T4, tmp, T4);
    field.sum(tmp, T2, tmp, T3, tmp, T3);
    field.sub(jac, J_X, tmp, T2);

    field.difference(tmp, T3, tmp, T3, jac, J_X);
    field.mul(tmp, T3, tmp, T4);
    field.difference(jac, J_Y, tmp, T3, tmp, T1);
    Util.arrayCopyNonAtomic(tmp, T6, jac, J_Z, FE_LEN);
  }

  /**
   * The accumulated point as an ed25519 encoding.
   *
   *   u = X/Z^2 - A/3 = (X - (A/3)Z^2) / Z^2 = U/Z^2
   *
   * so the map's two denominators are U + Z^2 and Y, and one inverted product serves both -- which is
   * what keeps a sum of n points at one division however many were added.
   */
  void encodeSum(byte[] outLE, short outOff) {
    if (field.isZero(jac, J_Z)) {
      ISOException.throwIt(SW_TRANSFORM_UNDEFINED);
    }

    Util.arrayCopyNonAtomic(jac, J_Z, tmp, T0, FE_LEN);
    field.mul(tmp, T0, tmp, T0);
    field.product(tmp, T1, MAP_A_OVER_3, (short)0, tmp, T0);
    field.difference(tmp, T1, jac, J_X, tmp, T1);

    field.sum(tmp, T2, tmp, T1, tmp, T0);

    if (field.isZero(tmp, T2) || field.isZero(jac, J_Y)) {
      ISOException.throwIt(SW_TRANSFORM_UNDEFINED);
    }

    field.product(tmp, T3, tmp, T2, jac, J_Y);
    field.invert(tmp, T3);
    field.product(tmp, T4, tmp, T3, jac, J_Y);
    field.product(tmp, T5, tmp, T3, tmp, T2);

    field.difference(tmp, T2, tmp, T1, tmp, T0);
    field.mul(tmp, T2, tmp, T4);

    field.mul(tmp, T1, MAP_L, (short)0);
    field.mul(tmp, T1, jac, J_Z);
    field.mul(tmp, T1, tmp, T5);

    Field25519.reverseInto(tmp, T2, outLE, outOff);
    outLE[(short)(outOff + FE_LEN - 1)] |= (byte)((tmp[(short)(T1 + FE_LEN - 1)] & 1) << 7);
  }

  /** The product, as an ed25519 encoding: the map back, with one inversion for both denominators. */
  private void encode(byte[] outLE, short outOff) {
    if (field.isZero(point, PY)) {
      ISOException.throwIt(SW_TRANSFORM_UNDEFINED);
    }

    Util.arrayCopyNonAtomic(point, PX, slot, U, FE_LEN);
    field.sub(slot, U, MAP_A_OVER_3, (short)0);

    Util.arrayCopyNonAtomic(slot, U, slot, V, FE_LEN);
    field.add(slot, V, ONE, (short)0);

    // u = -1 is outside the image of the Edwards curve, so nothing decode() produces reaches it; the
    // check stays because the alternative is dividing by zero and returning a point that looks fine.
    if (field.isZero(slot, V)) {
      ISOException.throwIt(SW_TRANSFORM_UNDEFINED);
    }

    Util.arrayCopyNonAtomic(slot, V, slot, INV_U1, FE_LEN);
    field.mul(slot, INV_U1, point, PY);
    field.invert(slot, INV_U1);

    Util.arrayCopyNonAtomic(slot, INV_U1, slot, INV_Y, FE_LEN);
    field.mul(slot, INV_Y, slot, V);
    field.mul(slot, INV_U1, point, PY);

    Util.arrayCopyNonAtomic(slot, U, slot, EDWARDS_Y, FE_LEN);
    field.sub(slot, EDWARDS_Y, ONE, (short)0);
    field.mul(slot, EDWARDS_Y, slot, INV_U1);

    Util.arrayCopyNonAtomic(slot, INV_Y, slot, V, FE_LEN);
    field.mul(slot, V, MAP_L, (short)0);
    field.mul(slot, V, slot, U);

    Field25519.reverseInto(slot, EDWARDS_Y, outLE, outOff);
    outLE[(short)(outOff + FE_LEN - 1)] |= (byte)((slot[(short)(V + FE_LEN - 1)] & 1) << 7);
  }
}
