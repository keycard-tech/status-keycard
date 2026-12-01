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
 * The map is a bijection only off a handful of points: the identity and the 2-torsion, where
 * either Y or u + 1 is zero. A nonzero scalar reduced mod the group order cannot reach either, but
 * both are checked, because the alternative to checking is returning a wrong key.
 */
class Weierstrass25519 {
  /** The scalar was a multiple of the group order, so the point is the identity. */
  static final short SW_SCALAR_IS_ZERO = (short)0x6594;
  /** The point came back on the small-order part, where the map to Edwards is not defined. */
  static final short SW_TRANSFORM_UNDEFINED = (short)0x6595;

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


  private Field25519 field;
  private CurveMath curve;
  private byte[] point;
  private byte[] slot;
  private byte[] scalar;

  /**
   * Builds the curve on the card. On a math package without the point multiplication this throws
   * ISOException SW_FUNC_NOT_SUPPORTED, which the applet catches once and answers with the Edwards
   * loop instead.
   */
  Weierstrass25519(Field25519 field) {
    this.field = field;
    curve = new CurveMath(PARAMS, (short)0, (short)256, COFACTOR);
    point = JCSystem.makeTransientByteArray(POINT_LEN, JCSystem.CLEAR_ON_DESELECT);
    slot = JCSystem.makeTransientByteArray((short)(FE_LEN * 5), JCSystem.CLEAR_ON_DESELECT);
    scalar = JCSystem.makeTransientByteArray(FE_LEN, JCSystem.CLEAR_ON_DESELECT);
  }

  /**
   * The public key of a clamped scalar: RFC 8032 order in, RFC 8032 order out.
   */
  void publicKey(byte[] scalarLE, short scalarOff, byte[] outLE, short outOff) {
    Field25519.reverseInto(scalarLE, scalarOff, scalar, (short)0);
    field.reduce(scalar, (short)0, PARAMS, ORDER);

    if (field.isZero(scalar, (short)0)) {
      ISOException.throwIt(SW_SCALAR_IS_ZERO);
    }

    curve.pointMultiply(PARAMS, G, scalar, (short)0, point, (short)0);

    if (field.isZero(point, PY)) {
      ISOException.throwIt(SW_TRANSFORM_UNDEFINED);
    }

    Util.arrayCopyNonAtomic(point, PX, slot, U, FE_LEN);
    field.sub(slot, U, MAP_A_OVER_3, (short)0);

    Util.arrayCopyNonAtomic(slot, U, slot, V, FE_LEN);
    field.add(slot, V, ONE, (short)0);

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
