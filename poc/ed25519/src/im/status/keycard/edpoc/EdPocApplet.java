package im.status.keycard.edpoc;

import javacard.framework.*;
import javacard.security.*;

import im.status.keycard.math.Ed25519;
import im.status.keycard.math.X25519;

/**
 * Standalone probe for ed25519 and Curve25519 on JCOP45, built on
 * {@code im.status.keycard.math} and on nothing else: no third-party crypto package is imported, and
 * the card's own module is reached only through that one.
 *
 * What the module cannot do is recorded in docs/ed25519.md, measured there before this applet stopped
 * depending on the package that used to paper over it:
 *
 *   - it stores a seed and signs with it, but it has no call that turns a secret into an ed25519 point,
 *     so the public key here comes from the card's point multiplication or from the Edwards loop.
 *   - Curve25519 has exactly one entry point, and it wants big-endian values; {@code X25519} hides that.
 *
 * Three routes to one public key are kept side by side on purpose — point multiplication, Edwards
 * double-and-add, Montgomery ladder — so each can be checked against the other two on the same card.
 */
public class EdPocApplet extends Applet {
  static final byte VERSION = 0x01;

  static final byte INS_INFO = (byte)0xA0;
  static final byte INS_LOAD_SEED = (byte)0xB0;
  static final byte INS_SET_PATH = (byte)0xB1;
  static final byte INS_GET_PUBKEY = (byte)0xB2;
  static final byte INS_SIGN = (byte)0xB4;
  static final byte INS_DERIVE_PUBKEY = (byte)0xB6;
  static final byte INS_DERIVE_PUBKEY_EDWARDS = (byte)0xB8;
  static final byte INS_DERIVE_PUBKEY_W255 = (byte)0xBA;
  static final byte INS_FIELD = (byte)0xD0;
  static final byte INS_ED_MULT = (byte)0xD2;
  static final byte INS_ED_STATE = (byte)0xD4;
  static final byte INS_W255_MULT = (byte)0xD8;
  static final byte INS_W255_PUBKEY = (byte)0xDA;
  static final byte INS_ED_SHIM_SIGN = (byte)0xDC;
  static final byte INS_ED_SHIM_VERIFY = (byte)0xDE;
  static final byte INS_X25519 = (byte)0xE0;
  static final byte INS_ED_DECODE = (byte)0xE2;
  static final byte INS_SCALAR_INVERT = (byte)0xE4;
  static final byte INS_ED_MULT_POINT = (byte)0xE6;
  static final byte INS_NOTE_KEY = (byte)0xE8;
  static final byte INS_SHARED_KEY = (byte)0xEA;
  static final byte INS_ED_ADD = (byte)0xEC;
  static final byte INS_ED_COMBO = (byte)0xEE;
  static final byte INS_MEM = (byte)0xF8;

  /** Hand the 32 bytes to setS() unchanged. */
  static final byte SECRET_SEED = 0x00;
  /** SHA-512 the 32 bytes, clamp the lower half the RFC 8032 way, then setS() that. */
  static final byte SECRET_EXPANDED = 0x01;

  static final short KEY_LEN = 32;
  static final short MAX_PATH_ELEMS = 10;
  // Beyond 96 bytes of message the library stops hashing the fixed part and the message in one
  // command-sized copy, so this is what puts its streaming path on the card.
  static final short MAX_MSG = 192;

  private static final short HMAC_OUT_SIZE = 64;
  private static final short HMAC_OUT_OFF = 0;
  private static final short CKD_IN_OFF = 64;
  private static final short SIG_LEN = 64;
  private static final short SIG_OUT_OFF = 128;
  private static final short HMAC_BLOCK_SIZE = 128;
  /* Scratch for the viewing path: one value, a digest and its halves, and room to throw coordinates
   * away. The scalars the engine produces are big-endian, the engine here is not, so one of these is
   * always a reversed copy of another. */
  private static final short SCRATCH_SIZE = 224;
  private static final short VIEW_A_OFF = 0;
  private static final short VIEW_DIGEST_OFF = 32;
  private static final short VIEW_B_OFF = 96;
  private static final short VIEW_POINT_OFF = 128;
  private static final short VIEW_SCALAR_LE_OFF = 192;

  /** 2^256 mod n, for the high half of a SHA-512 reduced modulo the group order. */
  private static final byte[] TWO_256_MOD_N = {
    (byte)0x0f, (byte)0xff, (byte)0xff, (byte)0xff, (byte)0xff, (byte)0xff, (byte)0xff, (byte)0xff,
    (byte)0xff, (byte)0xff, (byte)0xff, (byte)0xff, (byte)0xff, (byte)0xff, (byte)0xff, (byte)0xfe,
    (byte)0xc6, (byte)0xef, (byte)0x5b, (byte)0xf4, (byte)0x73, (byte)0x7d, (byte)0xcf, (byte)0x70,
    (byte)0xd6, (byte)0xec, (byte)0x31, (byte)0x74, (byte)0x8d, (byte)0x98, (byte)0x95, (byte)0x1d
  };

  private static final short FE_LEN = Edwards25519.FE_LEN;
  private static final short SW_PUBKEY_LEN = (short)0x6581;
  private static final short SW_MODULE = (short)0x6580;

  private static final byte HMAC_IPAD = 0x36;
  private static final byte HMAC_OPAD = 0x5C;

  private static final byte[] SLIP10_CURVE = {
    'e','d','2','5','5','1','9',' ','s','e','e','d'
  };

  /**
   * The X25519 base point, which is the ed25519 base point seen from the Montgomery curve.
   */
  private static final byte[] W_FIELD_P = {
    (byte)0x7f, (byte)0xff, (byte)0xff, (byte)0xff, (byte)0xff, (byte)0xff, (byte)0xff, (byte)0xff,
    (byte)0xff, (byte)0xff, (byte)0xff, (byte)0xff, (byte)0xff, (byte)0xff, (byte)0xff, (byte)0xff,
    (byte)0xff, (byte)0xff, (byte)0xff, (byte)0xff, (byte)0xff, (byte)0xff, (byte)0xff, (byte)0xff,
    (byte)0xff, (byte)0xff, (byte)0xff, (byte)0xff, (byte)0xff, (byte)0xff, (byte)0xff, (byte)0xed
  };

  private static final byte[] W_A = {
    (byte)0x2a, (byte)0xaa, (byte)0xaa, (byte)0xaa, (byte)0xaa, (byte)0xaa, (byte)0xaa, (byte)0xaa,
    (byte)0xaa, (byte)0xaa, (byte)0xaa, (byte)0xaa, (byte)0xaa, (byte)0xaa, (byte)0xaa, (byte)0xaa,
    (byte)0xaa, (byte)0xaa, (byte)0xaa, (byte)0xaa, (byte)0xaa, (byte)0xaa, (byte)0xaa, (byte)0xaa,
    (byte)0xaa, (byte)0xaa, (byte)0xaa, (byte)0x98, (byte)0x49, (byte)0x14, (byte)0xa1, (byte)0x44
  };

  private static final byte[] W_B = {
    (byte)0x7b, (byte)0x42, (byte)0x5e, (byte)0xd0, (byte)0x97, (byte)0xb4, (byte)0x25, (byte)0xed,
    (byte)0x09, (byte)0x7b, (byte)0x42, (byte)0x5e, (byte)0xd0, (byte)0x97, (byte)0xb4, (byte)0x25,
    (byte)0xed, (byte)0x09, (byte)0x7b, (byte)0x42, (byte)0x5e, (byte)0xd0, (byte)0x97, (byte)0xb4,
    (byte)0x26, (byte)0x0b, (byte)0x5e, (byte)0x9c, (byte)0x77, (byte)0x10, (byte)0xc8, (byte)0x64
  };

  private static final byte[] W_ORDER_N = {
    (byte)0x10, (byte)0x00, (byte)0x00, (byte)0x00, (byte)0x00, (byte)0x00, (byte)0x00, (byte)0x00,
    (byte)0x00, (byte)0x00, (byte)0x00, (byte)0x00, (byte)0x00, (byte)0x00, (byte)0x00, (byte)0x00,
    (byte)0x14, (byte)0xde, (byte)0xf9, (byte)0xde, (byte)0xa2, (byte)0xf7, (byte)0x9c, (byte)0xd6,
    (byte)0x58, (byte)0x12, (byte)0x63, (byte)0x1a, (byte)0x5c, (byte)0xf5, (byte)0xd3, (byte)0xed
  };

  private static final byte[] W_GENERATOR = {
    (byte)0x04, (byte)0x2a, (byte)0xaa, (byte)0xaa, (byte)0xaa, (byte)0xaa, (byte)0xaa, (byte)0xaa,
    (byte)0xaa, (byte)0xaa, (byte)0xaa, (byte)0xaa, (byte)0xaa, (byte)0xaa, (byte)0xaa, (byte)0xaa,
    (byte)0xaa, (byte)0xaa, (byte)0xaa, (byte)0xaa, (byte)0xaa, (byte)0xaa, (byte)0xaa, (byte)0xaa,
    (byte)0xaa, (byte)0xaa, (byte)0xaa, (byte)0xaa, (byte)0xaa, (byte)0xaa, (byte)0xad, (byte)0x24,
    (byte)0x5a, (byte)0x5f, (byte)0x51, (byte)0xe6, (byte)0x5e, (byte)0x47, (byte)0x5f, (byte)0x79,
    (byte)0x4b, (byte)0x1f, (byte)0xe1, (byte)0x22, (byte)0xd3, (byte)0x88, (byte)0xb7, (byte)0x2e,
    (byte)0xb3, (byte)0x6d, (byte)0xc2, (byte)0xb2, (byte)0x81, (byte)0x92, (byte)0x83, (byte)0x9e,
    (byte)0x4d, (byte)0xd6, (byte)0x16, (byte)0x3a, (byte)0x5d, (byte)0x81, (byte)0x31, (byte)0x2c,
    (byte)0x14
  };

  private static final byte[] P256_FIELD_P = {
(byte)0xff, (byte)0xff, (byte)0xff, (byte)0xff, (byte)0x00, (byte)0x00, (byte)0x00, (byte)0x01,
(byte)0x00, (byte)0x00, (byte)0x00, (byte)0x00, (byte)0x00, (byte)0x00, (byte)0x00, (byte)0x00,
(byte)0x00, (byte)0x00, (byte)0x00, (byte)0x00, (byte)0xff, (byte)0xff, (byte)0xff, (byte)0xff,
(byte)0xff, (byte)0xff, (byte)0xff, (byte)0xff, (byte)0xff, (byte)0xff, (byte)0xff, (byte)0xff
  };
  private static final byte[] P256_A = {
(byte)0xff, (byte)0xff, (byte)0xff, (byte)0xff, (byte)0x00, (byte)0x00, (byte)0x00, (byte)0x01,
(byte)0x00, (byte)0x00, (byte)0x00, (byte)0x00, (byte)0x00, (byte)0x00, (byte)0x00, (byte)0x00,
(byte)0x00, (byte)0x00, (byte)0x00, (byte)0x00, (byte)0xff, (byte)0xff, (byte)0xff, (byte)0xff,
(byte)0xff, (byte)0xff, (byte)0xff, (byte)0xff, (byte)0xff, (byte)0xff, (byte)0xff, (byte)0xfc
  };
  private static final byte[] P256_B = {
(byte)0x5a, (byte)0xc6, (byte)0x35, (byte)0xd8, (byte)0xaa, (byte)0x3a, (byte)0x93, (byte)0xe7,
(byte)0xb3, (byte)0xeb, (byte)0xbd, (byte)0x55, (byte)0x76, (byte)0x98, (byte)0x86, (byte)0xbc,
(byte)0x65, (byte)0x1d, (byte)0x06, (byte)0xb0, (byte)0xcc, (byte)0x53, (byte)0xb0, (byte)0xf6,
(byte)0x3b, (byte)0xce, (byte)0x3c, (byte)0x3e, (byte)0x27, (byte)0xd2, (byte)0x60, (byte)0x4b
  };
  private static final byte[] P256_ORDER_N = {
(byte)0xff, (byte)0xff, (byte)0xff, (byte)0xff, (byte)0x00, (byte)0x00, (byte)0x00, (byte)0x00,
(byte)0xff, (byte)0xff, (byte)0xff, (byte)0xff, (byte)0xff, (byte)0xff, (byte)0xff, (byte)0xff,
(byte)0xbc, (byte)0xe6, (byte)0xfa, (byte)0xad, (byte)0xa7, (byte)0x17, (byte)0x9e, (byte)0x84,
(byte)0xf3, (byte)0xb9, (byte)0xca, (byte)0xc2, (byte)0xfc, (byte)0x63, (byte)0x25, (byte)0x51
  };
  private static final byte[] P256_GENERATOR = {
(byte)0x04, (byte)0x6b, (byte)0x17, (byte)0xd1, (byte)0xf2, (byte)0xe1, (byte)0x2c, (byte)0x42,
(byte)0x47, (byte)0xf8, (byte)0xbc, (byte)0xe6, (byte)0xe5, (byte)0x63, (byte)0xa4, (byte)0x40,
(byte)0xf2, (byte)0x77, (byte)0x03, (byte)0x7d, (byte)0x81, (byte)0x2d, (byte)0xeb, (byte)0x33,
(byte)0xa0, (byte)0xf4, (byte)0xa1, (byte)0x39, (byte)0x45, (byte)0xd8, (byte)0x98, (byte)0xc2,
(byte)0x96, (byte)0x4f, (byte)0xe3, (byte)0x42, (byte)0xe2, (byte)0xfe, (byte)0x1a, (byte)0x7f,
(byte)0x9b, (byte)0x8e, (byte)0xe7, (byte)0xeb, (byte)0x4a, (byte)0x7c, (byte)0x0f, (byte)0x9e,
(byte)0x16, (byte)0x2b, (byte)0xce, (byte)0x33, (byte)0x57, (byte)0x6b, (byte)0x31, (byte)0x5e,
(byte)0xce, (byte)0xcb, (byte)0xb6, (byte)0x40, (byte)0x68, (byte)0x37, (byte)0xbf, (byte)0x51,
(byte)0xf5
  };

  private Ed25519 shim;
  private X25519 x25519;
  private ECPrivateKey wPriv;
  private ECPublicKey wPub;
  private KeyAgreement wAgreement;

  private MessageDigest sha512;
  private MessageDigest sha256;
  private Signature hmac512;
  private HMACKey hmacKey;
  private byte[] hmacBlock;
  private Edwards25519 edwards;
  private Weierstrass25519 w255;
  private InvertMod invertMod;
  private Field25519 field;

  private byte[] masterSecret;
  private byte[] masterChainCode;
  private byte[] secret;
  private byte[] chainCode;
  private byte[] path;
  private byte[] scratch;

  private boolean hasNativeHmac;
  private boolean hasSeed;

  public static void install(byte[] bArray, short bOffset, byte bLength) {
    new EdPocApplet().register();
  }

  private EdPocApplet() {
    scratch = JCSystem.makeTransientByteArray(SCRATCH_SIZE, JCSystem.CLEAR_ON_DESELECT);
    masterSecret = JCSystem.makeTransientByteArray(KEY_LEN, JCSystem.CLEAR_ON_DESELECT);
    masterChainCode = JCSystem.makeTransientByteArray(KEY_LEN, JCSystem.CLEAR_ON_DESELECT);
    secret = JCSystem.makeTransientByteArray(KEY_LEN, JCSystem.CLEAR_ON_DESELECT);
    chainCode = JCSystem.makeTransientByteArray(KEY_LEN, JCSystem.CLEAR_ON_DESELECT);
    path = JCSystem.makeTransientByteArray((short)(1 + MAX_PATH_ELEMS * 4), JCSystem.CLEAR_ON_DESELECT);

    sha512 = MessageDigest.getInstance(MessageDigest.ALG_SHA_512, false);
    sha256 = MessageDigest.getInstance(MessageDigest.ALG_SHA_256, false);
    Field25519 field = new Field25519();
    this.field = field;
    invertMod = new InvertMod(field);
    edwards = new Edwards25519(field);

    try {
      w255 = new Weierstrass25519(field);
    } catch (Exception e) {
      w255 = null;
    }

    // Poseidon lives in a package of its own (poc/babyjubjub/card): after the ed25519 buffers this
    // applet has 247 bytes of transient heap left, which is not enough for the t=6 table, and a
    // failed allocation during install takes the applet down as surely as success would raise it.

    try {
      hmac512 = Signature.getInstance(Signature.ALG_HMAC_SHA_512, false);
      hmacKey = (HMACKey) KeyBuilder.buildKey(KeyBuilder.TYPE_HMAC_TRANSIENT_DESELECT, KeyBuilder.LENGTH_AES_256, false);
      hasNativeHmac = true;
    } catch (CryptoException e) {
      hmac512 = null;
      hasNativeHmac = false;
      hmacBlock = JCSystem.makeTransientByteArray(HMAC_BLOCK_SIZE, JCSystem.CLEAR_ON_DESELECT);
    }

    try {
      shim = new Ed25519(JCSystem.MEMORY_TYPE_PERSISTENT);
    } catch (Exception e) {
      shim = null;
    }

    try {
      x25519 = new X25519(JCSystem.MEMORY_TYPE_PERSISTENT);
    } catch (Exception e) {
      x25519 = null;
    }
  }

  public void process(APDU apdu) throws ISOException {
    if (selectingApplet()) {
      return;
    }

    byte[] buf = apdu.getBuffer();
    apdu.setIncomingAndReceive();

    switch (buf[ISO7816.OFFSET_INS]) {
      case INS_INFO:
        info(apdu);
        break;
      case INS_LOAD_SEED:
        loadSeed(apdu);
        break;
      case INS_SET_PATH:
        setPath(apdu);
        break;
      case INS_GET_PUBKEY:
        sendPubkey(apdu);
        break;
      case INS_SIGN:
        sign(apdu);
        break;
      case INS_DERIVE_PUBKEY:
        derivePubkey(apdu);
        break;
      case INS_DERIVE_PUBKEY_EDWARDS:
        derivePubkeyEdwards(apdu);
        break;
      case INS_DERIVE_PUBKEY_W255:
        derivePubkeyW255(apdu);
        break;
      case INS_FIELD:
        field(apdu);
        break;
      case INS_ED_MULT:
        edMult(apdu);
        break;
      case INS_ED_SHIM_SIGN:
        edShimSign(apdu);
        break;
      case INS_ED_SHIM_VERIFY:
        edShimVerify(apdu);
        break;
      case INS_X25519:
        x25519Shim(apdu);
        break;
      case INS_W255_PUBKEY:
        w255Pubkey(apdu);
        break;
      case INS_ED_STATE:
        edState(apdu);
        break;
      case INS_W255_MULT:
        w255Mult(apdu);
        break;
      case INS_ED_DECODE:
        edDecode(apdu);
        break;
      case INS_SCALAR_INVERT:
        scalarInvert(apdu);
        break;
      case INS_ED_MULT_POINT:
        edMultPoint(apdu);
        break;
      case INS_NOTE_KEY:
        noteKey(apdu);
        break;
      case INS_SHARED_KEY:
        sharedKey(apdu);
        break;
      case INS_ED_ADD:
        edAdd(apdu);
        break;
      case INS_ED_COMBO:
        edCombo(apdu);
        break;
      case INS_MEM:
        memory(apdu);
        break;
      default:
        ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
    }
  }

  private void info(APDU apdu) {
    byte[] buf = apdu.getBuffer();

    buf[0] = 'E';
    buf[1] = 'D';
    buf[2] = VERSION;
    buf[3] = (byte)(shim != null ? 1 : 0);
    buf[4] = (byte)(x25519 != null ? 1 : 0);
    buf[5] = (byte)(w255 != null ? 1 : 0);
    buf[6] = (byte)(edwards != null ? 1 : 0);
    buf[7] = (byte)(hasNativeHmac ? 1 : 0);
    buf[8] = (byte)(hasSeed ? 1 : 0);
    buf[9] = path[0];

    apdu.setOutgoingAndSend((short)0, (short)10);
  }

  private void loadSeed(APDU apdu) {
    byte[] buf = apdu.getBuffer();
    short len = incomingLength(buf);

    if (len < 16 || len > 64) {
      ISOException.throwIt(ISO7816.SW_WRONG_DATA);
    }

    hmacSHA512(SLIP10_CURVE, (short)0, (short)SLIP10_CURVE.length, buf, ISO7816.OFFSET_CDATA, len, scratch, HMAC_OUT_OFF);
    Util.arrayCopyNonAtomic(scratch, HMAC_OUT_OFF, masterSecret, (short)0, KEY_LEN);
    Util.arrayCopyNonAtomic(scratch, (short)(HMAC_OUT_OFF + KEY_LEN), masterChainCode, (short)0, KEY_LEN);
    path[0] = 0;
    hasSeed = true;

    sendPubkey(apdu);
  }

  private void setPath(APDU apdu) {
    byte[] buf = apdu.getBuffer();
    short len = incomingLength(buf);

    if ((len % 4) != 0 || len > (short)(MAX_PATH_ELEMS * 4) || !hasSeed) {
      ISOException.throwIt(ISO7816.SW_WRONG_DATA);
    }

    for (short i = 0; i < len; i += 4) {
      if ((buf[(short)(ISO7816.OFFSET_CDATA + i)] & (byte)0x80) == 0) {
        ISOException.throwIt(ISO7816.SW_WRONG_DATA);
      }
    }

    path[0] = (byte)len;
    Util.arrayCopyNonAtomic(buf, ISO7816.OFFSET_CDATA, path, (short)1, len);

    sendPubkey(apdu);
  }

  /**
   * Derives the SLIP-0010 key of the current path into secret/chainCode, starting from the master
   * so that the same path can be derived again. Hardened only, since SLIP-0010 defines no
   * non-hardened step for ed25519.
   */
  private void deriveCurrentPath() {
    short pathLen = (short)(path[0] & 0xFF);

    Util.arrayCopyNonAtomic(masterSecret, (short)0, secret, (short)0, KEY_LEN);
    Util.arrayCopyNonAtomic(masterChainCode, (short)0, chainCode, (short)0, KEY_LEN);

    for (short i = 0; i < pathLen; i += 4) {
      scratch[CKD_IN_OFF] = 0;
      short off = Util.arrayCopyNonAtomic(secret, (short)0, scratch, (short)(CKD_IN_OFF + 1), KEY_LEN);
      off = Util.arrayCopyNonAtomic(path, (short)(1 + i), scratch, off, (short)4);
      hmacSHA512(chainCode, (short)0, KEY_LEN, scratch, CKD_IN_OFF, (short)(off - CKD_IN_OFF), scratch, HMAC_OUT_OFF);
      Util.arrayCopyNonAtomic(scratch, HMAC_OUT_OFF, secret, (short)0, KEY_LEN);
      Util.arrayCopyNonAtomic(scratch, (short)(HMAC_OUT_OFF + KEY_LEN), chainCode, (short)0, KEY_LEN);
    }
  }

  /**
   * The public key of the secret currently held, which the ed25519 module cannot produce: it has no
   * call that turns a secret into a point. The card's own point multiplication answers; expects the
   * SLIP-0010 derivation to have run.
   */
  private void pathPubkey(byte[] out, short outOff) {
    if (w255 == null) {
      // The only other route is the Edwards loop, which is a 13 minute command on a card whose math
      // package has no engine and whose last inversion cannot be split at all. A command may not start
      // one: INS ED_STATE is the version of that loop that fits a reader, and it is the caller's.
      ISOException.throwIt(ISO7816.SW_FUNC_NOT_SUPPORTED);
    }

    expandAndClamp();
    w255.publicKey(scratch, HMAC_OUT_OFF, out, outOff);
  }

  private void sendPubkey(APDU apdu) {
    byte[] buf = apdu.getBuffer();

    if (!hasSeed) {
      ISOException.throwIt(ISO7816.SW_CONDITIONS_NOT_SATISFIED);
    }

    deriveCurrentPath();
    pathPubkey(buf, (short)0);
    apdu.setOutgoingAndSend((short)0, KEY_LEN);
  }

  /**
   * Signs the 32-byte digest in the data field, which is what Keycard SIGN carries. The response is
   * the public key followed by the signature, so the host can verify without knowing the path.
   */
  private void sign(APDU apdu) {
    byte[] buf = apdu.getBuffer();
    short len = incomingLength(buf);

    if (len != KEY_LEN) {
      ISOException.throwIt(ISO7816.SW_WRONG_DATA);
    }
    if (shim == null) {
      ISOException.throwIt(ISO7816.SW_FUNC_NOT_SUPPORTED);
    }

    deriveCurrentPath();

    shim.setSeed(secret, (short)0);
    short sigLen = shim.sign(buf, ISO7816.OFFSET_CDATA, len, scratch, SIG_OUT_OFF);
    shim.clear();

    // The public key lands on top of the digest, and the digest is only spent once signing is done.
    pathPubkey(buf, (short)0);
    Util.arrayCopyNonAtomic(scratch, SIG_OUT_OFF, buf, KEY_LEN, sigLen);
    apdu.setOutgoingAndSend((short)0, (short)(KEY_LEN + sigLen));
  }

  private static void copyOut(byte[] from, short fromOff, byte[] to, short toOff, short len) {
    if (len > 0) {
      Util.arrayCopyNonAtomic(from, fromOff, to, toOff, len);
    }
  }

  /**
   * The ed25519 public key as a plain point multiplication, on the short Weierstrass curve that is
   * isomorphic to the Edwards curve, with the domain parameters set by hand and the multiplication
   * done by the ECDH primitive applied to the generator. Standard API only: no the vendor extension and no
   * point arithmetic of our own, so the whole derivation would be a set of parameters and one call.
   *
   * Data: 32 byte scalar, big-endian. P1 0 asks for both coordinates, P1 1 for the x coordinate
   * only, which is the difference between an exact answer and one whose sign the host has to find.
   */
  private void w255Mult(APDU apdu) {
    byte[] buf = apdu.getBuffer();
    byte mode = buf[ISO7816.OFFSET_P1];
    byte algorithm = (byte)((mode & 1) == 1 ? KeyAgreement.ALG_EC_SVDP_DH_PLAIN
                                            : KeyAgreement.ALG_EC_SVDP_DH_PLAIN_XY);
    byte curve = (byte)((mode >= 2) ? 1 : 0);
    byte[] field = (curve == 0 ? W_FIELD_P : P256_FIELD_P);
    byte[] a = (curve == 0 ? W_A : P256_A);
    byte[] b = (curve == 0 ? W_B : P256_B);
    byte[] order = (curve == 0 ? W_ORDER_N : P256_ORDER_N);
    byte[] generator = (curve == 0 ? W_GENERATOR : P256_GENERATOR);
    byte step = 1;
    short len = 0;

    if (incomingLength(buf) != KEY_LEN) {
      ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
    }

    try {
      if (wPriv == null) {
        wPriv = (ECPrivateKey)KeyBuilder.buildKey(KeyBuilder.TYPE_EC_FP_PRIVATE, (short)(FE_LEN * 8), false);
        wPub = (ECPublicKey)KeyBuilder.buildKey(KeyBuilder.TYPE_EC_FP_PUBLIC, (short)(FE_LEN * 8), false);
      }
      step = 2;
      setParams(wPriv, field, a, b, order, generator);
      wPriv.setS(buf, ISO7816.OFFSET_CDATA, KEY_LEN);
      step = 3;
      setParams(wPub, field, a, b, order, generator);
      step = 4;
      wAgreement = KeyAgreement.getInstance(algorithm, false);
      step = 5;
      wAgreement.init(wPriv);
      step = 6;
      len = wAgreement.generateSecret(generator, (short)0, (short)(1 + FE_LEN * 2), scratch, (short)0);
    } catch (CryptoException e) {
      buf[0] = step;
      buf[1] = (byte)e.getReason();
      buf[2] = 1;
      apdu.setOutgoingAndSend((short)0, (short)3);
      return;
    } catch (Exception e) {
      buf[0] = step;
      buf[1] = (byte)((e instanceof SystemException) ? 2 : 3);
      buf[2] = 0;
      apdu.setOutgoingAndSend((short)0, (short)3);
      return;
    }

    buf[0] = 0;
    buf[1] = 0;
    Util.arrayCopyNonAtomic(scratch, (short)0, buf, (short)2, len);
    apdu.setOutgoingAndSend((short)0, (short)(2 + len));
  }

  /**
   * The whole curve on the key, generator included. A platform is entitled to consider a key whose
   * curve is only half described unusable, and one does: without setG the agreement's init answers
   * UNINITIALIZED_KEY.
   */
  private static void setParams(ECKey key, byte[] field, byte[] a, byte[] b, byte[] order,
      byte[] generator) {
    key.setFieldFP(field, (short)0, FE_LEN);
    key.setA(a, (short)0, FE_LEN);
    key.setB(b, (short)0, FE_LEN);
    key.setG(generator, (short)0, (short)(1 + FE_LEN * 2));
    key.setR(order, (short)0, FE_LEN);
    key.setK((short)(field == W_FIELD_P ? 8 : 1));
  }

  

  

  

  /**
   * The current path's public key, as a Montgomery u coordinate.
   *
   * setS() never fills in the EdDSA public key and genKeyPair() only produces random pairs, so the
   * module cannot turn a secret into an ed25519 point. X25519 is a plain scalar multiplication
   * though, and its base point is the ed25519 base point seen from the Montgomery curve, where
   * u = (1+y)/(1-y) for an Edwards y. The ladder gets the point and the host takes it back to
   * Edwards form. The sign of x is lost on the way, which leaves two candidates for the host to
   * check against a signature.
   *
   * Two module quirks to get right here: it stores the seed and expands it only inside sign(), so
   * RFC 8032 5.1.5 has to be done by hand, and the ladder reads the scalar big-endian.
   *
   * Response: 32 byte u coordinate.
   */
  /**
   * The Montgomery u of the current path's point, which is the same point ed25519 uses as its public
   * key: the ladder is a scalar multiplication too, and the two curves are birational. It loses the
   * sign of x, so a host that wants the Edwards coordinates needs a square root and something to pick
   * between the two answers — which is why DERIVE_PUBKEY_W255 exists and is the route that ships.
   */
  private void derivePubkey(APDU apdu) {
    byte[] buf = apdu.getBuffer();

    if (x25519 == null) {
      ISOException.throwIt(ISO7816.SW_FUNC_NOT_SUPPORTED);
    }

    deriveCurrentPath();
    expandAndClamp();

    x25519.setPrivate(scratch, HMAC_OUT_OFF);
    short len = x25519.getPublic(buf, (short)0);
    x25519.clear();
    apdu.setOutgoingAndSend((short)0, len);
  }

  /**
   * Multiplies the base point by a clamped scalar given in the command, so the group law can be
   * checked without going through SLIP-0010 at all. Data: 32 byte clamped scalar, RFC 8032 order.
   */
  private void edMult(APDU apdu) {
    byte[] buf = apdu.getBuffer();

    if (incomingLength(buf) != Edwards25519.FE_LEN) {
      ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
    }

    edwards.publicKey(buf, ISO7816.OFFSET_CDATA, buf, (short)0);
    apdu.setOutgoingAndSend((short)0, Edwards25519.FE_LEN);
  }

  /**
   * The same public key as DERIVE_PUBKEY_EDWARDS, from the card's point multiplication and the map
   * back to Edwards. Two independent implementations of one function, so either failing shows up.
   */
  private void w255Pubkey(APDU apdu) {
    byte[] buf = apdu.getBuffer();

    if (w255 == null) {
      ISOException.throwIt(ISO7816.SW_FUNC_NOT_SUPPORTED);
    }

    if (incomingLength(buf) != Edwards25519.FE_LEN) {
      ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
    }

    w255.publicKey(buf, ISO7816.OFFSET_CDATA, buf, (short)0);
    apdu.setOutgoingAndSend((short)0, Edwards25519.FE_LEN);
  }

  /**
   * An ed25519 encoding to its coordinates, on its own because the square root is the part with two
   * answers: a decode that finds x and gets the sign wrong multiplies to a wrong point just as
   * confidently, and it is cheaper to see here than through a multiplication.
   */
  private void edDecode(APDU apdu) {
    byte[] buf = apdu.getBuffer();

    if (w255 == null) {
      ISOException.throwIt(ISO7816.SW_FUNC_NOT_SUPPORTED);
    }

    if (incomingLength(buf) != FE_LEN) {
      ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
    }

    w255.decode(buf, ISO7816.OFFSET_CDATA, buf, (short)0);
    apdu.setOutgoingAndSend((short)0, (short)(FE_LEN * 2));
  }

  /** a^-1 mod n, the operation RAILGUN does to a blinding scalar before it touches a point. */
  private void scalarInvert(APDU apdu) {
    byte[] buf = apdu.getBuffer();

    if (incomingLength(buf) != FE_LEN) {
      ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
    }

    invertMod.invert(buf, (short)0, buf, ISO7816.OFFSET_CDATA, W_ORDER_N, (short)0);
    apdu.setOutgoingAndSend((short)0, FE_LEN);
  }

  /**
   * A point the interface named, times a scalar: the blinding itself, without the RAILGUN scalar
   * derivation around it. Point then scalar, the scalar big-endian as the engine's own come out.
   */
  private void edMultPoint(APDU apdu) {
    byte[] buf = apdu.getBuffer();

    if (w255 == null) {
      ISOException.throwIt(ISO7816.SW_FUNC_NOT_SUPPORTED);
    }

    if (incomingLength(buf) != (short)(FE_LEN * 2)) {
      ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
    }

    w255.decode(buf, ISO7816.OFFSET_CDATA, scratch, VIEW_POINT_OFF);
    Field25519.reverseInto(buf, (short)(ISO7816.OFFSET_CDATA + FE_LEN), scratch, VIEW_A_OFF);
    w255.multiplyDecoded(scratch, VIEW_A_OFF, buf, (short)0);
    apdu.setOutgoingAndSend((short)0, FE_LEN);
  }

  /**
   * unblindNoteKey: the point multiplied by the inverse of the blinding scalar, which is the SHA-512
   * of the two randoms XORed, reduced mod n. Point, shared random, sender random.
   */
  private void noteKey(APDU apdu) {
    byte[] buf = apdu.getBuffer();

    if (w255 == null) {
      ISOException.throwIt(ISO7816.SW_FUNC_NOT_SUPPORTED);
    }

    if (incomingLength(buf) != (short)(FE_LEN * 3)) {
      ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
    }

    short shared = (short)(ISO7816.OFFSET_CDATA + FE_LEN);
    short sender = (short)(shared + FE_LEN);

    w255.decode(buf, ISO7816.OFFSET_CDATA, scratch, VIEW_POINT_OFF);

    for (short i = 0; i < FE_LEN; i++) {
      scratch[(short)(VIEW_A_OFF + i)] = (byte)(buf[(short)(shared + i)] ^ buf[(short)(sender + i)]);
    }

    sha512.doFinal(scratch, VIEW_A_OFF, FE_LEN, scratch, VIEW_DIGEST_OFF);
    digestModN(VIEW_DIGEST_OFF);
    invertMod.invert(scratch, VIEW_B_OFF, scratch, VIEW_DIGEST_OFF, W_ORDER_N, (short)0);
    Field25519.reverseInto(scratch, VIEW_B_OFF, scratch, VIEW_A_OFF);
    w255.multiplyDecoded(scratch, VIEW_A_OFF, buf, (short)0);
    apdu.setOutgoingAndSend((short)0, FE_LEN);
  }

  /**
   * getSharedSymmetricKey: the private viewing key turned into a scalar the way the engine does it --
   * SHA-512, first half, clamped little-endian, mod n -- times the other party's blinded key, and
   * SHA-256 of the point that comes out. Private key then blinded point.
   */
  private void sharedKey(APDU apdu) {
    byte[] buf = apdu.getBuffer();

    if (w255 == null) {
      ISOException.throwIt(ISO7816.SW_FUNC_NOT_SUPPORTED);
    }

    if (incomingLength(buf) != (short)(FE_LEN * 2)) {
      ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
    }

    sha512.doFinal(buf, ISO7816.OFFSET_CDATA, FE_LEN, scratch, VIEW_DIGEST_OFF);
    scratch[VIEW_DIGEST_OFF] &= (byte)0xf8;
    scratch[(short)(VIEW_DIGEST_OFF + 31)] &= (byte)0x7f;
    scratch[(short)(VIEW_DIGEST_OFF + 31)] |= (byte)0x40;
    Field25519.reverseInto(scratch, VIEW_DIGEST_OFF, scratch, VIEW_A_OFF);
    field.reduce(scratch, VIEW_A_OFF, W_ORDER_N, (short)0);
    Field25519.reverseInto(scratch, VIEW_A_OFF, scratch, VIEW_SCALAR_LE_OFF);

    w255.decode(buf, (short)(ISO7816.OFFSET_CDATA + FE_LEN), scratch, VIEW_POINT_OFF);
    w255.multiplyDecoded(scratch, VIEW_SCALAR_LE_OFF, scratch, VIEW_B_OFF);
    sha256.doFinal(scratch, VIEW_B_OFF, FE_LEN, buf, (short)0);
    apdu.setOutgoingAndSend((short)0, FE_LEN);
  }

  /**
   * digest[off..off+63] read as one big-endian integer, reduced mod n and left in its first half. The
   * platform reduces 32 bytes at a time, so the halves come separately and 2^256 mod n joins them --
   * the same arithmetic RFC 8032's nonce goes through, and the reason seedToScalar is not a clamp.
   */
  private void digestModN(short off) {
    field.reduce(scratch, off, W_ORDER_N, (short)0);
    field.mulMod(scratch, off, TWO_256_MOD_N, (short)0, W_ORDER_N, (short)0);
    field.reduce(scratch, (short)(off + FE_LEN), W_ORDER_N, (short)0);
    field.addMod(scratch, off, scratch, (short)(off + FE_LEN), W_ORDER_N, (short)0);
  }

  /**
   * Jacobian accumulation, measured by its slope: one addition on its own is smaller than the round
   * trip that would ask for it, exactly as with D0 FIELD.
   *
   * P1 0: P then Q, 64 bytes of encodings; the accumulator starts at P.
   * P1 1: P2 additions of Q, answering with the number performed.
   * P1 2: the accumulator, encoded.
   */
  private void edAdd(APDU apdu) {
    byte[] buf = apdu.getBuffer();
    byte phase = buf[ISO7816.OFFSET_P1];

    if (w255 == null) {
      ISOException.throwIt(ISO7816.SW_FUNC_NOT_SUPPORTED);
    }

    if (phase == 0) {
      if (incomingLength(buf) != (short)(FE_LEN * 2)) {
        ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
      }

      w255.prepareAdd(buf, ISO7816.OFFSET_CDATA, buf, (short)(ISO7816.OFFSET_CDATA + FE_LEN));

      return;
    }

    if (phase == 1) {
      if (incomingLength(buf) != 0) {
        ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
      }

      Util.setShort(buf, (short)0, w255.addTimes((short)(buf[ISO7816.OFFSET_P2] & 0xff)));
      apdu.setOutgoingAndSend((short)0, (short)2);

      return;
    }

    if (phase == 2) {
      w255.encodeSum(buf, (short)0);
      apdu.setOutgoingAndSend((short)0, FE_LEN);

      return;
    }

    ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
  }

  /** [a]P + [b]Q: two multiplications and a sum, encoded once. Points and big-endian scalars. */
  private void edCombo(APDU apdu) {
    byte[] buf = apdu.getBuffer();
    short data = ISO7816.OFFSET_CDATA;

    if (w255 == null) {
      ISOException.throwIt(ISO7816.SW_FUNC_NOT_SUPPORTED);
    }

    if (incomingLength(buf) != (short)(FE_LEN * 4)) {
      ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
    }

    Field25519.reverseInto(buf, (short)(data + FE_LEN), scratch, VIEW_A_OFF);
    Field25519.reverseInto(buf, (short)(data + FE_LEN * 3), scratch, VIEW_SCALAR_LE_OFF);

    w255.combo(buf, data, scratch, VIEW_A_OFF, buf, (short)(data + FE_LEN * 2),
               scratch, VIEW_SCALAR_LE_OFF, buf, (short)0);
    apdu.setOutgoingAndSend((short)0, FE_LEN);
  }

  /** The current path's public key, through the point multiplication. */
  private void derivePubkeyW255(APDU apdu) {
    if (w255 == null) {
      ISOException.throwIt(ISO7816.SW_FUNC_NOT_SUPPORTED);
    }

    deriveCurrentPath();
    expandAndClamp();

    w255.publicKey(scratch, HMAC_OUT_OFF, apdu.getBuffer(), (short)0);
    apdu.setOutgoingAndSend((short)0, Edwards25519.FE_LEN);
  }

  /**
   * The Edwards loop driven from outside, in chunks a reader can wait for. P1 is the phase, P2 the
   * number of doublings to advance. One whole multiplication takes 11 s on the JCOP engine and about
   * five minutes with the software reducer, which is longer than a T=1 reader waits for a block, so a
   * derivation that works on either build cannot be one command.
   *
   * P1 0: start again with the little-endian scalar in the data, then advance P2 doublings.
   * P1 1: advance P2 more doublings.
   * P1 2: finish, answering with the 32 byte public key.
   * P1 0 and P1 1 answer with the doublings still to come, as two big-endian bytes.
   */
  private void edState(APDU apdu) {
    byte[] buf = apdu.getBuffer();
    byte phase = buf[ISO7816.OFFSET_P1];

    if (phase == 0) {
      if (incomingLength(buf) != Edwards25519.FE_LEN) {
        ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
      }
      edwards.begin(buf, ISO7816.OFFSET_CDATA);
    } else if (phase != 1 && phase != 2) {
      ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
    }

    if (phase == 2) {
      edwards.finish(buf, (short)0);
      apdu.setOutgoingAndSend((short)0, Edwards25519.FE_LEN);
      return;
    }

    short remaining = edwards.run((short)(buf[ISO7816.OFFSET_P2] & 0xFF));
    Util.setShort(buf, (short)0, remaining);
    apdu.setOutgoingAndSend((short)0, (short)2);
  }

  /**
   * sha512(secret), lower half clamped the RFC 8032 way, left in scratch in little-endian order.
   */
  private void expandAndClamp() {
    sha512.doFinal(secret, (short)0, KEY_LEN, scratch, HMAC_OUT_OFF);
    scratch[HMAC_OUT_OFF] &= (byte)0xF8;
    scratch[(short)(HMAC_OUT_OFF + KEY_LEN - 1)] &= (byte)0x7F;
    scratch[(short)(HMAC_OUT_OFF + KEY_LEN - 1)] |= (byte)0x40;
  }

  /**
   * Derivation that never touches the ed25519 module: the clamped scalar stays on the card and the
   * base point is multiplied by it there, with nothing but modular arithmetic.
   */
  private void derivePubkeyEdwards(APDU apdu) {
    byte[] buf = apdu.getBuffer();

    deriveCurrentPath();
    expandAndClamp();
    edwards.publicKey(scratch, HMAC_OUT_OFF, buf, (short)0);
    apdu.setOutgoingAndSend((short)0, Edwards25519.FE_LEN);
  }

  /**
   * Field operation cost, run the way the loop above hits it so the APDU round trip is amortised.
   * Data: operand then second operand, big-endian. P1: 0 mul, 1 add, 2 sub. P2: repetitions.
   */
  private void field(APDU apdu) {
    byte[] buf = apdu.getBuffer();
    short count = (short)(buf[ISO7816.OFFSET_P2] & 0xFF);

    if (count == 0) {
      count = 1;
    }

    edwards.bench(buf[ISO7816.OFFSET_P1], buf, ISO7816.OFFSET_CDATA, buf,
                  (short)(ISO7816.OFFSET_CDATA + Edwards25519.FE_LEN), count, buf, (short)0);
    apdu.setOutgoingAndSend((short)0, Edwards25519.FE_LEN);
  }

  

  

  

  /**
   * Turns a module CryptoException reason into a distinct status word, so the host can tell the
   * failure modes apart instead of seeing 6F00 for all of them.
   */
  private short moduleError(CryptoException e) {
    return (short)(SW_MODULE | (short)(e.getReason() & 0x1F));
  }

  private short incomingLength(byte[] buf) {
    return (short)(buf[ISO7816.OFFSET_LC] & 0xFF);
  }

  /** What the card still has, so the size limits are measured rather than assumed. */
  private void memory(APDU apdu) {
    byte[] buf = apdu.getBuffer();
    short transReset = JCSystem.getAvailableMemory(JCSystem.MEMORY_TYPE_TRANSIENT_RESET);
    short transDeselect = JCSystem.getAvailableMemory(JCSystem.MEMORY_TYPE_TRANSIENT_DESELECT);
    short persistent = JCSystem.getAvailableMemory(JCSystem.MEMORY_TYPE_PERSISTENT);

    Util.setShort(buf, (short)0, transReset);
    Util.setShort(buf, (short)2, transDeselect);
    Util.setShort(buf, (short)4, persistent);
    apdu.setOutgoingAndSend((short)0, (short)6);
  }

  /**
   * HMAC-SHA512, native where the card has it and RFC 2104 over SHA-512 where it does not. Keys
   * longer than the block size are not supported, which is fine because only chain codes are used
   * as keys here.
   */
  private void hmacSHA512(byte[] key, short keyOff, short keyLen, byte[] in, short inOff, short inLen, byte[] out, short outOff) {
    if (hasNativeHmac) {
      hmacKey.setKey(key, keyOff, keyLen);
      hmac512.init(hmacKey, Signature.MODE_SIGN);
      hmac512.sign(in, inOff, inLen, out, outOff);
      return;
    }

    for (byte i = 0; i < 2; i++) {
      Util.arrayFillNonAtomic(hmacBlock, (short)0, HMAC_BLOCK_SIZE, (i == 0 ? HMAC_IPAD : HMAC_OPAD));

      for (short j = 0; j < keyLen; j++) {
        hmacBlock[j] ^= key[(short)(keyOff + j)];
      }

      sha512.update(hmacBlock, (short)0, HMAC_BLOCK_SIZE);

      if (i == 0) {
        sha512.doFinal(in, inOff, inLen, out, outOff);
      } else {
        sha512.doFinal(out, outOff, MessageDigest.LENGTH_SHA_512, out, outOff);
      }
    }
  }

  /**
   * Sign through the wrapper package rather than the vendored one, which is the check that decides
   * whether the wrapper can replace it: same seed, same message, byte for byte. Data is the seed then
   * the message, the answer the 64 byte signature alone in RFC 8032 order.
   */
  private void edShimSign(APDU apdu) {
    byte[] buf = apdu.getBuffer();
    short len = incomingLength(buf);

    if (shim == null) {
      ISOException.throwIt(ISO7816.SW_FUNC_NOT_SUPPORTED);
    }
    if (len < KEY_LEN || len > (short)(KEY_LEN + MAX_MSG)) {
      ISOException.throwIt(ISO7816.SW_WRONG_DATA);
    }

    shim.setSeed(buf, ISO7816.OFFSET_CDATA);
    short sigLen = shim.sign(buf, (short)(ISO7816.OFFSET_CDATA + KEY_LEN),
        (short)(len - KEY_LEN), scratch, SIG_OUT_OFF);

    Util.arrayCopyNonAtomic(scratch, SIG_OUT_OFF, buf, (short)0, sigLen);
    apdu.setOutgoingAndSend((short)0, sigLen);
  }

  /** The same through the wrapper's verify. Data: public key, signature, message; answer 1 byte. */
  private void edShimVerify(APDU apdu) {
    byte[] buf = apdu.getBuffer();
    short len = incomingLength(buf);

    if (shim == null) {
      ISOException.throwIt(ISO7816.SW_FUNC_NOT_SUPPORTED);
    }
    if (len <= (short)(KEY_LEN + SIG_LEN) || len > (short)(KEY_LEN + SIG_LEN + MAX_MSG)) {
      ISOException.throwIt(ISO7816.SW_WRONG_DATA);
    }

    shim.setPublicKey(buf, ISO7816.OFFSET_CDATA);
    buf[0] = (byte)(shim.verify(buf, (short)(ISO7816.OFFSET_CDATA + KEY_LEN + SIG_LEN),
        (short)(len - KEY_LEN - SIG_LEN),
        buf, (short)(ISO7816.OFFSET_CDATA + KEY_LEN)) ? 1 : 0);
    apdu.setOutgoingAndSend((short)0, (short)1);
  }

  /**
   * The same package's Curve25519. P1 0 takes a scalar and a peer u, both RFC 7748 order, and answers
   * the shared secret; P1 1 takes only the scalar and answers the public value belonging to it, which
   * the module itself has no call for. The scalar is wiped afterwards, which is the only way to reach
   * the copy the module is holding.
   */
  private void x25519Shim(APDU apdu) {
    byte[] buf = apdu.getBuffer();
    short len = incomingLength(buf);

    if (x25519 == null) {
      ISOException.throwIt(ISO7816.SW_FUNC_NOT_SUPPORTED);
    }
    if (len != KEY_LEN && len != (short)(KEY_LEN * 2)) {
      ISOException.throwIt(ISO7816.SW_WRONG_DATA);
    }

    x25519.setPrivate(buf, ISO7816.OFFSET_CDATA);
    short outLen;
    try {
      outLen = len == KEY_LEN
          ? x25519.getPublic(scratch, SIG_OUT_OFF)
          : x25519.sharedSecret(buf, (short)(ISO7816.OFFSET_CDATA + KEY_LEN), scratch, SIG_OUT_OFF);
    } catch (CryptoException e) {
      // A peer the curve refuses. Left alone it is a 6F00 with nothing to explain it, which is the
      // thing this applet exists to find out how to avoid.
      ISOException.throwIt(ISO7816.SW_WRONG_DATA);
      return;
    }
    x25519.clear();

    Util.arrayCopyNonAtomic(scratch, SIG_OUT_OFF, buf, (short)0, outLen);
    apdu.setOutgoingAndSend((short)0, outLen);
  }
}
