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
 * The secret scalar and the nonce are inputs. That is a probe's convenience, not a design: on a real
 * card the scalar would come from its own key hierarchy and the nonce from its own generator. It is
 * what makes the results checkable against poc/babyjubjub/semaphore.py, which verifies the signatures
 * this card produces.
 */
public class BjjPocApplet extends Applet {
  static final byte INS_INFO = (byte)0xA0;
  static final byte INS_MEM = (byte)0xA2;
  static final byte INS_PUBKEY = (byte)0xF0;
  static final byte INS_CONSTS = (byte)0xF2;
  static final byte INS_POSEIDON = (byte)0xF4;
  static final byte INS_SIGN = (byte)0xF6;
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

  /** Scratch: the reduced nonce, the shifted and reduced secret, and s reduced. */
  private static final short NONCE = 0;
  private static final short SHIFTED = FE;
  private static final short SECRET = (short)(FE * 2);
  private static final short SCRATCH_LEN = (short)(FE * 3);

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
    apdu.setOutgoingAndSend((short)0, (short)15);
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
    scalars.reduce(scratch, NONCE);
    bjj.multiply(scratch, NONCE, weierstrassR, (short)0);
    bjj.toEdwards(weierstrassR, (short)0, reply, RX);

    Util.arrayCopyNonAtomic(buf, in, scratch, SHIFTED, FE);
    Util.arrayCopyNonAtomic(buf, in, scratch, SECRET, FE);
    shiftRight3(scratch, SHIFTED);
    scalars.reduce(scratch, SHIFTED);
    scalars.reduce(scratch, SECRET);
    bjj.multiply(scratch, SHIFTED, weierstrassA, (short)0);
    bjj.toEdwards(weierstrassA, (short)0, reply, AX);

    Util.arrayCopyNonAtomic(buf, (short)(in + FE * 2), reply, C, FE);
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
