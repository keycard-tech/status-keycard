package im.status.keycard.bjjpoc;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.JCSystem;
import javacard.framework.Util;

/**
 * What a Semaphore signature costs on this card, measured one primitive at a time.
 *
 * The point of the package is that it is not the ed25519 probe. Baby Jubjub needed a 14 KB Poseidon
 * table and the ed25519 applet had 247 bytes of transient heap left; a package of its own gets its
 * own heaps, the same reason the ed25519 probe has a package of its own.
 *
 * The commands are deliberately staged -- multiply, map to Edwards, hash, combine -- so that the price
 * of each part of a signature is a separate number rather than one total nobody can act on. SIGN puts
 * them together: R = r*B, A = (s>>3)*B, both mapped to Edwards coordinates, c = Poseidon6(Rx, Ry, Ax,
 * Ay, message), S = r + c*s, which is Semaphore's, including the fact that the public key carries the
 * division by the cofactor and the response does not.
 *
 * Both halves of the secret arrive two ways. SIGN takes the scalar and the nonce as inputs, which is
 * what makes the arithmetic checkable against poc/babyjubjub/semaphore.py; SIGN_MSG takes only the
 * message and derives them inside from an identity loaded once with IDENTITY, the way Semaphore itself
 * derives them, so the scalar crosses no interface. A card that cannot answer for its own public key
 * would be useless, so IDENTITY also hands out the point the scalar belongs to.
 */
public class BjjPocApplet extends Applet {
  static final byte INS_INFO = (byte)0xA0;
  static final byte INS_MEM = (byte)0xA2;
  static final byte INS_PUBKEY = (byte)0xF0;
  static final byte INS_CONSTS = (byte)0xF2;
  static final byte INS_POSEIDON = (byte)0xF4;
  static final byte INS_SIGN = (byte)0xF6;
  static final byte INS_IDENTITY = (byte)0xF7;
  static final byte INS_SIGN_MSG = (byte)0xFA;
  static final byte INS_DIGEST = (byte)0xF8;
  static final byte INS_DIGEST_BLOCK = (byte)0xF9;
  static final byte INS_BENCH = (byte)0xFB;

  private static final byte VERSION = 1;
  private static final short FE = FieldR.LEN;

  /** The hash asks the reader to keep waiting after this many rounds; see PoseidonHash.hash. */
  private static final byte WTX_EVERY_ROUND = 8;

  /** Reply layout of SIGN, which is also the input layout of the challenge hash. */
  private static final short RX = 0;
  private static final short RY = FE;
  private static final short AX = (short)(FE * 2);
  private static final short AY = (short)(FE * 3);
  private static final short C = (short)(FE * 4);
  private static final short S = (short)(FE * 5);
  private static final short SIGN_LEN = (short)(FE * 6);

  /** Scratch: the reduced nonce, the shifted and reduced secret, s, and the hash input the nonce
   *  is derived from, which is two halves long. */
  private static final short NONCE = 0;
  private static final short SHIFTED = FE;
  private static final short SECRET = (short)(FE * 2);
  private static final short MESSAGE = (short)(FE * 3);
  private static final short SCRATCH_LEN = (short)(FE * 5);

  private BabyJubjub bjj;
  private PoseidonT6 poseidon6;
  private PoseidonT3 poseidon3;
  private Bench bench;
  private Blake512 blake;
  private FieldR elements;
  private FieldR scalars;
  private byte[] weierstrassA;
  private byte[] weierstrassR;
  private byte[] reply;
  private byte[] scratch;
  /**
   * 2^256 mod l. A nonce is `int_le(digest)` over a 64-byte BLAKE output, which is wider than the
   * engine's operands, so it is split at 2^256 and recombined: `lo + 2^256 * hi` with both halves
   * already below l.
   */
  private static final byte[] TWO_256_MOD_L = {
      (byte)0x01, (byte)0xf1, (byte)0x64, (byte)0x24, (byte)0xe1, (byte)0xbb, (byte)0x77, (byte)0x24,
      (byte)0xf8, (byte)0x5a, (byte)0x92, (byte)0x01, (byte)0xd8, (byte)0x18, (byte)0xf0, (byte)0x15,
      (byte)0xe7, (byte)0xac, (byte)0xff, (byte)0xc6, (byte)0xa0, (byte)0x98, (byte)0xf2, (byte)0x4b,
      (byte)0x07, (byte)0x33, (byte)0x15, (byte)0xde, (byte)0xa0, (byte)0x8f, (byte)0x9c, (byte)0x76
  };

  /**
   * The Semaphore private key, 32 bytes, in ordinary persistent memory. This is a probe, so secret
   * storage means an array no command reads out; a wallet would hold these bytes in a secure file
   * behind an access condition, or keep them only for the length of one command.
   */
  private byte[] privateKey;
  private boolean identity;

  private BjjPocApplet() {
    // The field arithmetic needs only the math package's modular operations; the point multiply needs
    // the engine's curve API, which is a newer export than those. A card can have one and not the
    // other, so each half is set up on its own and reports its own absence.
    try {
      elements = new FieldR(BabyJubjub.PARAMS, (short)0, BabyJubjub.R_MINUS_2, (short)0);
      poseidon6 = new PoseidonT6(elements);
      poseidon3 = new PoseidonT3(elements);
      bench = new Bench(elements);
    } catch (Exception e) {
      poseidon6 = null;
      poseidon3 = null;
      bench = null;
    }

    try {
      bjj = new BabyJubjub();
      scalars = new FieldR(BabyJubjub.PARAMS, BabyJubjub.ORDER, null, (short)0);
    } catch (Exception e) {
      bjj = null;
    }

    weierstrassA = JCSystem.makeTransientByteArray(BabyJubjub.POINT_LEN, JCSystem.CLEAR_ON_DESELECT);
    weierstrassR = JCSystem.makeTransientByteArray(BabyJubjub.POINT_LEN, JCSystem.CLEAR_ON_DESELECT);
    reply = JCSystem.makeTransientByteArray(SIGN_LEN, JCSystem.CLEAR_ON_DESELECT);
    scratch = JCSystem.makeTransientByteArray(SCRATCH_LEN, JCSystem.CLEAR_ON_DESELECT);
    blake = new Blake512();
    privateKey = new byte[FE];
  }

  public static void install(byte[] bArray, short bOffset, byte bLength) {
    new BjjPocApplet().register();
  }

  public void process(APDU apdu) {
    if (selectingApplet()) {
      return;
    }

    byte[] buf = apdu.getBuffer();
    apdu.setIncomingAndReceive();

    switch (buf[ISO7816.OFFSET_INS]) {
      case INS_INFO:
        info(apdu);
        break;
      case INS_MEM:
        memory(apdu);
        break;
      case INS_CONSTS:
        constants(apdu);
        break;
      case INS_POSEIDON:
        hash(apdu);
        break;
      case INS_PUBKEY:
        pubkey(apdu);
        break;
      case INS_DIGEST_BLOCK:
        digestBlock(apdu);
        break;
      case INS_DIGEST:
        digest(apdu);
        break;
      case INS_BENCH:
        bench.run(apdu);
        break;
      case INS_SIGN:
        sign(apdu);
        break;
      case INS_SIGN_MSG:
        signMessage(apdu);
        break;
      case INS_IDENTITY:
        identityCommand(apdu);
        break;
      default:
        ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
    }
  }

  /** Flags first, then what the card still has: the numbers that decided this package's shape. */
  private void info(APDU apdu) {
    byte[] buf = apdu.getBuffer();
    buf[0] = (byte)'B';
    buf[1] = (byte)'J';
    buf[2] = VERSION;
    buf[3] = (byte)(bjj == null ? 0 : 1);
    buf[4] = (byte)(poseidon6 == null ? 0 : 1);
    buf[5] = (byte)(poseidon6 != null && poseidon6.ready() ? 1 : 0);
    Util.setShort(buf, (short)6, JCSystem.getAvailableMemory(JCSystem.MEMORY_TYPE_TRANSIENT_RESET));
    Util.setShort(buf, (short)8, JCSystem.getAvailableMemory(JCSystem.MEMORY_TYPE_TRANSIENT_DESELECT));
    Util.setShort(buf, (short)10, JCSystem.getAvailableMemory(JCSystem.MEMORY_TYPE_PERSISTENT));
    buf[12] = (byte)(poseidon3 == null ? 0 : 1);
    buf[13] = (byte)(poseidon3 != null && poseidon3.ready() ? 1 : 0);
    buf[14] = (byte)(blake == null ? 0 : 1);
    buf[15] = (byte)(identity ? 1 : 0);
    apdu.setOutgoingAndSend((short)0, (short)16);
  }

  private void memory(APDU apdu) {
    byte[] buf = apdu.getBuffer();
    Util.setShort(buf, (short)0, JCSystem.getAvailableMemory(JCSystem.MEMORY_TYPE_TRANSIENT_RESET));
    Util.setShort(buf, (short)2, JCSystem.getAvailableMemory(JCSystem.MEMORY_TYPE_TRANSIENT_DESELECT));
    Util.setShort(buf, (short)4, JCSystem.getAvailableMemory(JCSystem.MEMORY_TYPE_PERSISTENT));
    apdu.setOutgoingAndSend((short)0, (short)6);
  }

  /**
   * The next piece of a round-constant table, P2 the state width it belongs to, P1 1 first to start
   * over. Persistent, so a table survives deselect and this is provisioning rather than per-session
   * work.
   */
  private void constants(APDU apdu) {
    byte[] buf = apdu.getBuffer();
    PoseidonHash hash = width(buf[ISO7816.OFFSET_P2]);

    if (buf[ISO7816.OFFSET_P1] == 1) {
      hash.reset();
    }

    hash.loadConstants(buf, ISO7816.OFFSET_CDATA, (short)(buf[ISO7816.OFFSET_LC] & 0xFF));
  }

  /** The hash of one state width. Widths are separate tables, so the width is part of the command. */
  private PoseidonHash width(byte stateWidth) {
    if (stateWidth == 6) {
      if (poseidon6 == null) {
        ISOException.throwIt(ISO7816.SW_FUNC_NOT_SUPPORTED);
      }
      return poseidon6;
    }

    if (stateWidth == 3) {
      if (poseidon3 == null) {
        ISOException.throwIt(ISO7816.SW_FUNC_NOT_SUPPORTED);
      }
      return poseidon3;
    }

    ISOException.throwIt(ISO7816.SW_WRONG_P1P2);
    return null;
  }

  private void hash(APDU apdu) {
    byte[] buf = apdu.getBuffer();
    byte stateWidth = buf[ISO7816.OFFSET_P2];
    PoseidonHash hash = width(stateWidth);
    short len = (short)((stateWidth - 1) * FE);

    if ((short)(buf[ISO7816.OFFSET_LC] & 0xFF) != len) {
      ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
    }

    // P1 repeats the hash, to measure what one command survives. The input moves to the reply buffer
    // first, because hashing into the APDU buffer would overwrite the input it is given.
    Util.arrayCopyNonAtomic(buf, ISO7816.OFFSET_CDATA, reply, (short)0, len);
    short repeat = buf[ISO7816.OFFSET_P1];
    for (short n = (short)(repeat == 0 ? 1 : repeat); n > 0; n--) {
      hash.hash(reply, (short)0, reply, len, WTX_EVERY_ROUND);
    }
    Util.arrayCopyNonAtomic(reply, len, buf, (short)0, FE);
    apdu.setOutgoingAndSend((short)0, FE);
  }

  /** scalar * base point, answered twice: as the engine computes it and as Edwards wants it. */
  private void pubkey(APDU apdu) {
    byte[] buf = apdu.getBuffer();

    if (bjj == null) {
      ISOException.throwIt(ISO7816.SW_FUNC_NOT_SUPPORTED);
    }

    if ((short)(buf[ISO7816.OFFSET_LC] & 0xFF) != FE) {
      ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
    }

    // Read before the multiply writes over the header the answer lands in.
    byte mapped = buf[ISO7816.OFFSET_P1];

    Util.arrayCopyNonAtomic(buf, ISO7816.OFFSET_CDATA, scratch, NONCE, FE);
    scalars.reduce(scratch, NONCE);

    short len = BabyJubjub.POINT_LEN;
    bjj.multiply(scratch, NONCE, buf, (short)0);

    if (mapped == 1) {
      bjj.toEdwards(buf, (short)0, buf, BabyJubjub.POINT_LEN);
      len = (short)(BabyJubjub.POINT_LEN + FE * 2);
    }

    apdu.setOutgoingAndSend((short)0, len);
  }

  /**
   * A Semaphore signature over one field element: 96 bytes in -- secret scalar, nonce, message -- and
   * Rx || Ry || Ax || Ay || c || S out. The message is reduced into the field, as Semaphore does; the
   * scalars are reduced mod l, which the engine insists on rather than doing for you.
   */
  /** Hash what the host sent, the way blake512.py does. Nothing about it needs the crypto engine. */
  private void digest(APDU apdu) {
    byte[] buf = apdu.getBuffer();
    short len = (short)(buf[ISO7816.OFFSET_LC] & 0xFF);
    blake.reset();
    blake.update(buf, ISO7816.OFFSET_CDATA, len);
    blake.finish(reply, (short)0);
    Util.arrayCopyNonAtomic(reply, (short)0, buf, (short)0, Blake512.DIGEST);
    apdu.setOutgoingAndSend((short)0, Blake512.DIGEST);
  }

  /** The compression function on its own, for the probes. */
  private void digestBlock(APDU apdu) {
    byte[] buf = apdu.getBuffer();
    short len = (short)(buf[ISO7816.OFFSET_LC] & 0xFF);
    if (len != 130) {
      ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
    }
    blake.compressBlock(buf, ISO7816.OFFSET_CDATA,
                        Util.getShort(buf, (short)(ISO7816.OFFSET_CDATA + 128)), reply, (short)0);
    Util.arrayCopyNonAtomic(reply, (short)0, buf, (short)0, Blake512.DIGEST);
    apdu.setOutgoingAndSend((short)0, Blake512.DIGEST);
  }

  /**
   * Semaphore's signature from an identity already loaded: the host sends the message and gets back
   * what it would get from `sign`, and nothing in this command carries the scalar or the nonce.
   *
   * Both are the hashes Semaphore itself uses -- `s = int_le(prune(blake512(prv)[0..32]))` and
   * `r = int_le(blake512(blake512(prv)[32..64] || le(msg))) mod l` -- so the scheme stays the
   * deterministic one circomlib signs with, and the price is two hash blocks, 2.0 s on top of the
   * 8.7 s a signature already costs here.
   */
  private void signMessage(APDU apdu) {
    byte[] buf = apdu.getBuffer();

    if (bjj == null || poseidon6 == null) {
      ISOException.throwIt(ISO7816.SW_FUNC_NOT_SUPPORTED);
    }
    if (!identity) {
      ISOException.throwIt(ISO7816.SW_CONDITIONS_NOT_SATISFIED);
    }
    if ((short)(buf[ISO7816.OFFSET_LC] & 0xFF) != FE) {
      ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
    }

    deriveScalar();

    // h1[32..64] and the message reversed, which is the whole input of the nonce hash and exactly one
    // block. Copying the half out first is what makes `reply` free to reuse for the digest.
    Util.arrayCopyNonAtomic(reply, FE, scratch, MESSAGE, FE);
    reverseInto(buf, ISO7816.OFFSET_CDATA, scratch, (short)(MESSAGE + FE), FE);
    blake.reset();
    blake.update(scratch, MESSAGE, (short)(FE * 2));
    blake.finish(reply, (short)0);

    // The digest is read little-endian and in full: 64 bytes, wider than anything the modular engine
    // reduces, so the two halves are reduced separately and joined by 2^256 mod l.
    reverseInto(reply, (short)0, scratch, MESSAGE, FE);
    reverseInto(reply, FE, scratch, (short)(MESSAGE + FE), FE);
    scalars.reduce(scratch, MESSAGE);
    scalars.reduce(scratch, (short)(MESSAGE + FE));
    Util.arrayCopyNonAtomic(TWO_256_MOD_L, (short)0, scratch, NONCE, FE);
    scalars.mul(scratch, (short)(MESSAGE + FE), scratch, NONCE);
    scalars.add(scratch, (short)(MESSAGE + FE), scratch, MESSAGE);
    Util.arrayCopyNonAtomic(scratch, (short)(MESSAGE + FE), scratch, NONCE, FE);

    signBody(apdu, buf, ISO7816.OFFSET_CDATA);
  }

  /**
   * h1 = blake512(privateKey) in `reply` -- which the caller reads before anything else writes there
   * -- and the secret scalar, big-endian, in scratch. The prune is defined on the little-endian array,
   * so in this copy circomlib's byte 0 is the last byte and its byte 31 the first.
   */
  private void deriveScalar() {
    blake.reset();
    blake.update(privateKey, (short)0, FE);
    blake.finish(reply, (short)0);
    reverseInto(reply, (short)0, scratch, SECRET, FE);
    scratch[(short)(SECRET + FE - 1)] &= (byte)0xF8;
    scratch[SECRET] &= (byte)0x7F;
    scratch[SECRET] |= (byte)0x40;
  }

  private static void reverseInto(byte[] from, short fromOff, byte[] to, short toOff, short len) {
    for (short i = 0; i < len; i++) {
      to[(short)(toOff + i)] = from[(short)(fromOff + len - 1 - i)];
    }
  }

  /**
   * The identity's public key, `(s >> 3) * B` in Edwards coordinates, derived from the stored key: the
   * answer a host needs and cannot compute for itself without the scalar.
   */
  private void identityPublicKey(APDU apdu) {
    byte[] buf = apdu.getBuffer();

    if (bjj == null) {
      ISOException.throwIt(ISO7816.SW_FUNC_NOT_SUPPORTED);
    }

    deriveScalar();
    Util.arrayCopyNonAtomic(scratch, SECRET, scratch, SHIFTED, FE);
    shiftRight3(scratch, SHIFTED);
    scalars.reduce(scratch, SHIFTED);
    bjj.multiply(scratch, SHIFTED, buf, (short)0);
    bjj.toEdwards(buf, (short)0, buf, BabyJubjub.POINT_LEN);
    // The map appends the Edwards coordinates behind the Weierstrass point the multiply produced, so
    // the identity's key is what follows -- and only that, since it is a point in the group a host
    // will use, not the coordinates the engine happened to work in.
    apdu.setOutgoingAndSend(BabyJubjub.POINT_LEN, (short)(FE * 2));
  }

  /**
   * P1 1 stores the 32-byte Semaphore private key, P1 0 wipes it, P1 2 answers the public key that
   * goes with it. No command reads the key or its hash back out.
   */
  private void identityCommand(APDU apdu) {
    byte[] buf = apdu.getBuffer();
    byte mode = buf[ISO7816.OFFSET_P1];

    if (mode == 2) {
      identityPublicKey(apdu);
      return;
    }

    if (mode == 1) {
      if ((short)(buf[ISO7816.OFFSET_LC] & 0xFF) != FE) {
        ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
      }
      Util.arrayCopyNonAtomic(buf, ISO7816.OFFSET_CDATA, privateKey, (short)0, FE);
      identity = true;
    } else {
      Util.arrayFillNonAtomic(privateKey, (short)0, FE, (byte)0);
      identity = false;
    }
  }

  /** The scalar and the nonce as inputs, for checking the arithmetic on its own. */
  private void sign(APDU apdu) {
    byte[] buf = apdu.getBuffer();

    if (bjj == null || poseidon6 == null) {
      ISOException.throwIt(ISO7816.SW_FUNC_NOT_SUPPORTED);
    }

    if ((short)(buf[ISO7816.OFFSET_LC] & 0xFF) != (short)(FE * 3)) {
      ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
    }

    short in = ISO7816.OFFSET_CDATA;
    Util.arrayCopyNonAtomic(buf, (short)(in + FE), scratch, NONCE, FE);
    Util.arrayCopyNonAtomic(buf, in, scratch, SECRET, FE);

    signBody(apdu, buf, (short)(in + FE * 2));
  }

  /**
   * R = r*B, A = (s>>3)*B, c = Poseidon6(Rx, Ry, Ax, Ay, message), S = r + c*s, from the nonce and the
   * scalar already in scratch. The message is copied from wherever its caller keeps it, which is the
   * only difference between the two commands that reach here.
   */
  private void signBody(APDU apdu, byte[] msgBuf, short msgOff) {
    byte[] buf = apdu.getBuffer();

    scalars.reduce(scratch, NONCE);
    bjj.multiply(scratch, NONCE, weierstrassR, (short)0);
    bjj.toEdwards(weierstrassR, (short)0, reply, RX);

    Util.arrayCopyNonAtomic(scratch, SECRET, scratch, SHIFTED, FE);
    shiftRight3(scratch, SHIFTED);
    scalars.reduce(scratch, SHIFTED);
    scalars.reduce(scratch, SECRET);
    bjj.multiply(scratch, SHIFTED, weierstrassA, (short)0);
    bjj.toEdwards(weierstrassA, (short)0, reply, AX);

    Util.arrayCopyNonAtomic(msgBuf, msgOff, reply, C, FE);
    elements.reduce(reply, C);
    poseidon6.hash(reply, RX, scratch, SHIFTED, WTX_EVERY_ROUND);

    // The raw hash is what the host has to see to check the challenge; the scalar arithmetic wants it
    // reduced mod l, which is a different value, so the copy answers the host and the slot is reduced.
    Util.arrayCopyNonAtomic(scratch, SHIFTED, reply, C, FE);
    scalars.reduce(scratch, SHIFTED);

    Util.arrayCopyNonAtomic(scratch, SHIFTED, reply, S, FE);
    scalars.mul(reply, S, scratch, SECRET);
    scalars.add(reply, S, scratch, NONCE);

    Util.arrayCopyNonAtomic(reply, (short)0, buf, (short)0, SIGN_LEN);
    apdu.setOutgoingAndSend((short)0, SIGN_LEN);
  }

  /** Big-endian, so the bits a byte loses are the ones the byte before it gains: walk backwards. */
  private static void shiftRight3(byte[] buf, short off) {
    for (short i = (short)(off + FE - 1); i > off; i--) {
      buf[i] = (byte)((((buf[i] & 0xFF) >>> 3) | ((buf[(short)(i - 1)] & 0x07) << 5)) & 0xFF);
    }
    buf[off] = (byte)((buf[off] & 0xFF) >>> 3);
  }
}
