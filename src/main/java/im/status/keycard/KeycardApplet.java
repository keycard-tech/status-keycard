package im.status.keycard;

import javacard.framework.*;
import javacard.security.*;

import static im.status.keycard.SecureChannelV2.PUBKEY_SIZE;
import static im.status.keycard.SecureChannelV2.SC_MAX_RESPONSE_LENGTH;
import static javacard.framework.ISO7816.OFFSET_CDATA;
import static javacard.framework.ISO7816.OFFSET_P1;
import static javacard.framework.ISO7816.OFFSET_P2;

/**
 * The applet's main class. All incoming commands are processed by this class.
 */
public class KeycardApplet extends Applet {
  static final short APPLICATION_VERSION = (short) 0x0400;

  static final byte INS_GET_STATUS = (byte) 0xF2;
  static final byte INS_INIT = (byte) 0xFE;
  static final byte INS_FACTORY_RESET = (byte) 0xFD;
  static final byte INS_VERIFY_PIN = (byte) 0x20;
  static final byte INS_CHANGE_PIN = (byte) 0x21;
  static final byte INS_UNBLOCK_PIN = (byte) 0x22;
  static final byte INS_LOAD_KEY = (byte) 0xD0;
  static final byte INS_DERIVE_KEY = (byte) 0xD1;
  static final byte INS_GENERATE_MNEMONIC = (byte) 0xD2;
  static final byte INS_REMOVE_KEY = (byte) 0xD3;
  static final byte INS_GENERATE_KEY = (byte) 0xD4;
  static final byte INS_SIGN = (byte) 0xC0;
  static final byte INS_SET_PINLESS_PATH = (byte) 0xC1;
  static final byte INS_EXPORT_KEY = (byte) 0xC2;
  static final byte INS_EXPORT_LEE = (byte) 0xC3;
  static final byte INS_EXPORT_BIP85 = (byte) 0xC4;
  static final byte INS_ECDH = (byte) 0xC5;
  static final byte INS_GET_DATA = (byte) 0xCA;
  static final byte INS_STORE_DATA = (byte) 0xE2;
  static final byte INS_GET_CHALLENGE = (byte) 0x84;

  static final short SW_REFERENCED_DATA_NOT_FOUND = (short) 0x6A88;

  static final byte PIN_MIN_RETRIES = 2;
  static final byte PIN_MAX_RETRIES = 10;
  static final byte PUK_MIN_RETRIES = 3;
  static final byte PUK_MAX_RETRIES = 12;

  static final byte PUK_LENGTH = 12;
  static final byte DEFAULT_PUK_MAX_RETRIES = 5;
  static final byte PIN_LENGTH = 6;
  static final byte DEFAULT_PIN_MAX_RETRIES = 3;
  static final byte KEY_PATH_MAX_DEPTH = 10;
  static final byte UID_LENGTH = 16;
  static final byte MAX_DATA_LENGTH = 127;

  static final short SIGN_HASH_OFF = (OFFSET_CDATA + 5 + Crypto.KEY_PUB_SIZE);
  static final short CHAIN_CODE_SIZE = 32;
  static final short KEY_UID_LENGTH = 32;
  static final short BIP39_SEED_SIZE = CHAIN_CODE_SIZE * 2;
  static final short BIP32_MIN_SEED_SIZE = 16;
  static final short BIP32_MAX_SEED_SIZE = BIP39_SEED_SIZE;

  static final byte GET_STATUS_P1_APPLICATION = 0x00;

  static final byte CHANGE_PIN_P1_USER_PIN = 0x00;
  static final byte CHANGE_PIN_P1_PUK = 0x01;

  static final byte LOAD_KEY_P1_EC = 0x01;
  static final byte LOAD_KEY_P1_EXT_EC = 0x02;
  static final byte LOAD_KEY_P1_SEED = 0x03;
  static final byte LOAD_KEY_P1_LEE = 0x04;

  static final byte DERIVE_P1_SOURCE_MASTER = (byte) 0x00;

  static final byte GENERATE_MNEMONIC_P1_CS_MIN = 4;
  static final byte GENERATE_MNEMONIC_P1_CS_MAX = 8;
  static final byte GENERATE_MNEMONIC_TMP_OFF = (byte) (ISO7816.OFFSET_CDATA + ((((GENERATE_MNEMONIC_P1_CS_MAX * 32) + GENERATE_MNEMONIC_P1_CS_MAX) / 11) * 2));

  static final byte SIGN_P1_DERIVE = 0x01;
  static final byte SIGN_P1_PINLESS = 0x03;

  static final byte EXPORT_KEY_P1_DERIVE = 0x01;

  static final byte EXPORT_KEY_P2_PRIVATE_AND_PUBLIC = 0x00;
  static final byte EXPORT_KEY_P2_PUBLIC_ONLY = 0x01;
  static final byte EXPORT_KEY_P2_EXTENDED_PUBLIC = 0x02;

  static final byte ECDH_P2_RAW_SECRET = 0x00;

  static final byte UNCOMPRESSED_POINT_TAG = 0x04;

  static final byte STORE_DATA_P1_PUBLIC = 0x00;
  static final byte STORE_DATA_P1_NDEF = 0x01;
  static final byte STORE_DATA_P1_CASH = 0x02;

  static final byte FACTORY_RESET_P1_MAGIC = (byte) 0xAA;
  static final byte FACTORY_RESET_P2_MAGIC = 0x55;

  static final byte TLV_SIGNATURE_TEMPLATE = (byte) 0xA0;

  static final byte TLV_KEY_TEMPLATE = (byte) 0xA1;
  static final byte TLV_PUB_KEY = (byte) 0x80;
  static final byte TLV_PRIV_KEY = (byte) 0x81;
  static final byte TLV_CHAIN_CODE = (byte) 0x82;
  static final byte TLV_LEE_NSK = (byte) 0x83;
  static final byte TLV_LEE_ASK = (byte) 0x84;
  static final byte TLV_LEE_VSK_D = (byte) 0x85;
  static final byte TLV_LEE_VSK_Z = (byte) 0x86;

  static final byte TLV_APPLICATION_STATUS_TEMPLATE = (byte) 0xA3;
  static final byte TLV_INT = (byte) 0x02;
  static final byte TLV_BOOL = (byte) 0x01;

  static final byte TLV_APPLICATION_INFO_TEMPLATE = (byte) 0xA4;
  static final byte TLV_UID = (byte) 0x8F;
  static final byte TLV_KEY_UID = (byte) 0x8E;
  static final byte TLV_CAPABILITIES = (byte) 0x8D;
  static final byte TLV_STATUS = (byte) 0x8C;

  static final byte CAPABILITY_SECURE_CHANNEL = (byte) 0x01;
  static final byte CAPABILITY_KEY_MANAGEMENT = (byte) 0x02;
  static final byte CAPABILITY_CREDENTIALS_MANAGEMENT = (byte) 0x04;
  static final byte CAPABILITY_NDEF = (byte) 0x08;
  static final byte CAPABILITY_FACTORY_RESET = (byte) 0x10;

  static final byte APP_STATUS_INITIALIZED = 0x10;
  static final byte APP_STATUS_LEE_MODE = 0x20;

  static final byte APPLICATION_CAPABILITIES = (byte)(CAPABILITY_SECURE_CHANNEL | CAPABILITY_KEY_MANAGEMENT | CAPABILITY_CREDENTIALS_MANAGEMENT | CAPABILITY_NDEF | CAPABILITY_FACTORY_RESET);

  static final byte[] EIP_1581_PREFIX = { (byte) 0x80, 0x00, 0x00, 0x2B, (byte) 0x80, 0x00, 0x00, 0x3C, (byte) 0x80, 0x00, 0x06, 0x2D};
  static final byte[] BIP85_PREFIX = { (byte) 0x84, (byte) 0xFD, (byte) 0x1D, (byte) 0x48 };
  static final byte[] NIP44_PREFIX = { (byte) 0x80, 0x00, 0x00, 0x2C, (byte) 0x80, 0x00, 0x04, (byte) 0xD5 };

  private static final byte SEED_BIP32 = 0x00;
  private static final byte SEED_LEE = 0x01;

  private OwnerPIN pin;
  private OwnerPIN sentinelPIN;
  private OwnerPIN mainPIN;
  private OwnerPIN altPIN;
  private OwnerPIN puk;

  private SecureChannelV2 secureChannel;

  private ECPublicKey masterPublic;
  private ECPrivateKey masterPrivate;
  private byte[] masterChainCode;
  private byte[] altChainCode;
  private byte[] chainCode;
  private boolean isExtended;

  private AESKey masterSsk;
  private byte[] leeMasterChainCode;
  private byte[] leeChainCode;

  private byte[] tmpPath; // byte 0 = path length, bytes 1..N = path data

  private byte[] keyUID;

  private Crypto crypto;
  private SECP256k1 secp256k1;

  private byte[] derivationOutput;
  private boolean[] derivationValid;

  private byte[] data;

  /**
   * Invoked during applet installation. Creates an instance of this class. The installation parameters are passed in
   * the given buffer.
   *
   * @param bArray installation parameters buffer
   * @param bOffset offset where the installation parameters begin
   * @param bLength length of the installation parameters
   */
  public static void install(byte[] bArray, short bOffset, byte bLength) {
    new KeycardApplet(bArray, bOffset, bLength);
  }

  /**
   * Application constructor. All memory allocation is done here and in the init function. The reason for this is
   * two-fold: first the card might not have Garbage Collection so dynamic allocation will eventually eat all memory.
   * The second reason is to be sure that if the application installs successfully, there is no risk of running out
   * of memory because of other applets allocating memory. The constructor also registers the applet with the JCRE so
   * that it becomes selectable.
   *
   * @param bArray installation parameters buffer
   * @param bOffset offset where the installation parameters begin
   * @param bLength length of the installation parameters
   */
  public KeycardApplet(byte[] bArray, short bOffset, byte bLength) {
    crypto = SharedMemory.crypto();
    secp256k1 = SharedMemory.secp256k1();

    masterPublic = (ECPublicKey) KeyBuilder.buildKey(KeyBuilder.TYPE_EC_FP_PUBLIC, SECP256k1.SECP256K1_KEY_SIZE, false);
    masterPrivate = (ECPrivateKey) KeyBuilder.buildKey(KeyBuilder.TYPE_EC_FP_PRIVATE, SECP256k1.SECP256K1_KEY_SIZE, false);
    masterChainCode = new byte[CHAIN_CODE_SIZE];
    altChainCode = new byte[CHAIN_CODE_SIZE];
    chainCode = masterChainCode;

    masterSsk = (AESKey) KeyBuilder.buildKey(KeyBuilder.TYPE_AES, KeyBuilder.LENGTH_AES_256, false);
    leeMasterChainCode = new byte[CHAIN_CODE_SIZE];
    leeChainCode = leeMasterChainCode;

    tmpPath = JCSystem.makeTransientByteArray((short)(KEY_PATH_MAX_DEPTH * 4 + 1), JCSystem.CLEAR_ON_DESELECT);

    keyUID = new byte[KEY_UID_LENGTH];

    resetCurveParameters();

    // BIP32: secret_key (32) + chain_code (32) = 64
    // LEE private keys: ASK (32) + NSK (32) + VSK_D (32) + VSK_Z (32) = 128
    derivationOutput = JCSystem.makeTransientByteArray((short) (4 * Crypto.KEY_SECRET_SIZE), JCSystem.CLEAR_ON_DESELECT);
    derivationValid = JCSystem.makeTransientBooleanArray((short) 1, JCSystem.CLEAR_ON_DESELECT);

    data = new byte[(short)(MAX_DATA_LENGTH + 1)];

    secureChannel = new SecureChannelV2(crypto, secp256k1);

    register(bArray, (short) (bOffset + 1), bArray[bOffset]);
  }

  /**
   * This method is called on every incoming APDU. This method is just a dispatcher which invokes the correct method
   * depending on the INS of the APDU.
   *
   * @param apdu the JCRE-owned APDU object.
   * @throws ISOException any processing error
   */
  public void process(APDU apdu) throws ISOException {
    if (SharedMemory.idCert[0] != IdentApplet.CERT_VALID) {
      ISOException.throwIt(ISO7816.SW_CONDITIONS_NOT_SATISFIED);
    }

    if (selectingApplet()) {
      secp256k1.onSelect();
      secureChannel.onSelect();
      selectApplet(apdu);
      return;
    }

    apdu.setIncomingAndReceive();
    byte[] apduBuffer = apdu.getBuffer();

    try {
      switch (apduBuffer[ISO7816.OFFSET_INS]) {
        case SecureChannelV2.INS_OPEN_SECURE_CHANNEL:
          secureChannel.openSecureChannel(apdu);
          break;
        case SecureChannelV2.INS_SECURED_APDU:
          secureChannel.preprocessAPDU(apduBuffer);
          processSecured(apdu);
          break;
      case INS_FACTORY_RESET:
          factoryReset(apdu);
          return;          
        default:
          ISOException.throwIt(ISO7816.SW_CONDITIONS_NOT_SATISFIED);
          break;
      }
    } catch(ISOException sw) {
      handleException(apdu, sw.getReason());
    } catch (CryptoException ce) {
      handleException(apdu, (short)(ISO7816.SW_UNKNOWN | ce.getReason()));
    } catch (Exception e) {
      handleException(apdu, ISO7816.SW_UNKNOWN);
    }

    if (shouldRespond(apdu)) {
      secureChannel.respond(apdu, (short) 0, ISO7816.SW_NO_ERROR);
    }

    if (JCSystem.getTransactionDepth() > 0) {
      JCSystem.abortTransaction();
    }
  }

  private void processSecured(APDU apdu) throws ISOException {
    byte[] apduBuffer = apdu.getBuffer();
    byte ins = apduBuffer[ISO7816.OFFSET_INS];

    // every other command drops the derived key, so no command can leave a stale one
    if (ins != INS_SIGN && ins != INS_EXPORT_KEY && ins != INS_EXPORT_BIP85 && ins != INS_ECDH) {
      derivationValid[0] = false;
    }

    if (pin == null) {
      if (ins == INS_INIT) {
        processInit(apdu);
      } else if (ins == INS_GET_CHALLENGE) {
        getChallenge(apdu);
      }

      return;
    }

    switch (ins) {
      case INS_GET_STATUS:
        getStatus(apdu);
        break;
      case INS_VERIFY_PIN:
        verifyPIN(apdu);
        break;
      case INS_CHANGE_PIN:
        changePIN(apdu);
        break;
      case INS_UNBLOCK_PIN:
        unblockPIN(apdu);
        break;
      case INS_LOAD_KEY:
        loadKey(apdu);
        break;
      case INS_GENERATE_MNEMONIC:
        generateMnemonic(apdu);
        break;
      case INS_REMOVE_KEY:
        removeKey(apdu);
        break;
      case INS_GENERATE_KEY:
        generateKey(apdu);
        break;
      case INS_SIGN:
        sign(apdu);
        break;
      case INS_EXPORT_KEY:
        exportKey(apdu);
        break;
      case INS_EXPORT_LEE:
        exportLee(apdu);
        break;
      case INS_GET_DATA:
        getData(apdu);
        break;
      case INS_STORE_DATA:
        storeData(apdu);
        break;
      case INS_GET_CHALLENGE:
        getChallenge(apdu);
        return;
      case INS_EXPORT_BIP85:
        exportBIP85(apdu);
        break;
      case INS_ECDH:
        ecdh(apdu);
        break;
      default:
        ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
        break;
    }
  }

  private void handleException(APDU apdu, short sw) {
    if (shouldRespond(apdu) && (sw != ISO7816.SW_SECURITY_STATUS_NOT_SATISFIED)) {
      secureChannel.respond(apdu, (short) 0, sw);
    } else {
      ISOException.throwIt(sw);
    }
  }

  /**
   * Processes the init command within a secure channel session. Requires a valid factory certificate.
   *
   * @param apdu the JCRE-owned APDU object.
   */
  private void processInit(APDU apdu) {
    byte[] apduBuffer = apdu.getBuffer();
    byte len = apduBuffer[ISO7816.OFFSET_LC];

    byte defaultLimitsLen = (byte)(PIN_LENGTH + PUK_LENGTH);
    byte withLimitsLen = (byte) (defaultLimitsLen + 2);
    byte withAltPIN = (byte) (withLimitsLen + 6);

    if (((len != defaultLimitsLen) && (len != withLimitsLen) && (len != withAltPIN)) || !allDigits(apduBuffer, OFFSET_CDATA, (short)(PIN_LENGTH + PUK_LENGTH))) {
      ISOException.throwIt(ISO7816.SW_WRONG_DATA);
    }

    byte pinLimit;
    byte pukLimit;
    short altPinOff = (short)(OFFSET_CDATA + PIN_LENGTH);

    if (len >= withLimitsLen) {
      pinLimit = apduBuffer[(short) (OFFSET_CDATA + defaultLimitsLen)];
      pukLimit = apduBuffer[(short) (OFFSET_CDATA + defaultLimitsLen + 1)];

      if (pinLimit < PIN_MIN_RETRIES || pinLimit > PIN_MAX_RETRIES || pukLimit < PUK_MIN_RETRIES || pukLimit > PUK_MAX_RETRIES) {
        ISOException.throwIt(ISO7816.SW_WRONG_DATA);
      }

      if (len == withAltPIN) {
        altPinOff = (short)(OFFSET_CDATA + withLimitsLen);
      }
    } else {
      pinLimit = DEFAULT_PIN_MAX_RETRIES;
      pukLimit = DEFAULT_PUK_MAX_RETRIES;
    }

    mainPIN = new OwnerPIN(pinLimit, PIN_LENGTH);
    mainPIN.update(apduBuffer, OFFSET_CDATA, PIN_LENGTH);

    altPIN = new OwnerPIN(pinLimit, PIN_LENGTH);
    altPIN.update(apduBuffer, altPinOff, PIN_LENGTH);

    puk = new OwnerPIN(pukLimit, PUK_LENGTH);
    puk.update(apduBuffer, (short)(OFFSET_CDATA + PIN_LENGTH), PUK_LENGTH);

    // This PIN must never verify succesfully, initialize with any alphabetic value (valid PINs are all digits)
    sentinelPIN = new OwnerPIN(pinLimit, PIN_LENGTH);
    sentinelPIN.update(Crypto.KEY_LEE_PRIV_SEED, (short) 0, pinLimit);

    pin = mainPIN;

    secureChannel.respond(apdu, (short) 0, ISO7816.SW_NO_ERROR);
  }

  private boolean shouldRespond(APDU apdu) {
    return secureChannel.isOpen() && (apdu.getCurrentState() != APDU.STATE_FULL_OUTGOING);
  }

  /**
   * Invoked on applet (re-)selection. Resets PIN/PUK verification state and secure channel.
   * Responds with application info including UID, version, key UID, capabilities and certificate.
   *
   * @param apdu the JCRE-owned APDU object.
   */
  private void selectApplet(APDU apdu) {
    byte appStatus = 0;

    if (pin != null) {
      altPIN.reset();
      mainPIN.reset();
      puk.reset();
      appStatus = (byte) (APP_STATUS_INITIALIZED | pin.getTriesRemaining());

      if (masterSsk.isInitialized()) {
        appStatus |= APP_STATUS_LEE_MODE;
      }      
    }

    secureChannel.reset();

    byte[] apduBuffer = apdu.getBuffer();

    short off = 0;

    apduBuffer[off++] = TLV_APPLICATION_INFO_TEMPLATE;
    if (masterPrivate.isInitialized()) {
      apduBuffer[off++] = (byte) 0x81;
    }

    short lenoff = off++;

    apduBuffer[off++] = TLV_INT;
    apduBuffer[off++] = 2;
    Util.setShort(apduBuffer, off, APPLICATION_VERSION);
    off += 2;

    apduBuffer[off++] = TLV_STATUS;
    apduBuffer[off++] = 1;
    apduBuffer[off++] = appStatus;

    apduBuffer[off++] = TLV_KEY_UID;

    if (masterPrivate.isInitialized()) {
      apduBuffer[off++] = KEY_UID_LENGTH;
      Util.arrayCopyNonAtomic(keyUID, (short) 0, apduBuffer, off, KEY_UID_LENGTH);
      off += KEY_UID_LENGTH;
    } else {
      apduBuffer[off++] = 0;
    }

    apduBuffer[off++] = TLV_CAPABILITIES;
    apduBuffer[off++] = 1;
    apduBuffer[off++] = APPLICATION_CAPABILITIES;  

    apduBuffer[off++] = IdentApplet.TLV_CERT;
    apduBuffer[off++] = SharedMemory.CERT_LEN;
    Util.arrayCopyNonAtomic(SharedMemory.idCert, (short) 1, apduBuffer, off, SharedMemory.CERT_LEN);
    off += SharedMemory.CERT_LEN;

    apduBuffer[lenoff] = (byte)(off - lenoff - 1);
    apdu.setOutgoingAndSend((short) 0, off);
  }

  /**
   * Processes the GET STATUS command according to the application's specifications. This command is always a Case-2 APDU.
   * Requires an open secure channel but does not check if the PIN has been verified.
   *
   * @param apdu the JCRE-owned APDU object.
   */
  private void getStatus(APDU apdu) {
    byte[] apduBuffer = apdu.getBuffer();

    if (apduBuffer[OFFSET_P1] != GET_STATUS_P1_APPLICATION) {
      ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
      return;
    }

    secureChannel.respond(apdu, getApplicationStatus(apduBuffer, OFFSET_CDATA), ISO7816.SW_NO_ERROR);
  }

  /**
   * Writes the Application Status Template to the APDU buffer. Invoked internally by the getStatus method. This
   * template is useful to understand if the card is blocked, if it has valid keys and if public key derivation is
   * supported.
   *
   * @param apduBuffer the APDU buffer
   * @param off the offset in the buffer where the application status template must be written at.
   * @return the length in bytes of the data to output
   */
  private short getApplicationStatus(byte[] apduBuffer, short off) {
    apduBuffer[off++] = TLV_APPLICATION_STATUS_TEMPLATE;
    apduBuffer[off++] = 9;
    apduBuffer[off++] = TLV_INT;
    apduBuffer[off++] = 1;
    apduBuffer[off++] = pin.getTriesRemaining();
    apduBuffer[off++] = TLV_INT;
    apduBuffer[off++] = 1;
    apduBuffer[off++] = puk.getTriesRemaining();
    apduBuffer[off++] = TLV_BOOL;
    apduBuffer[off++] = 1;
    apduBuffer[off++] = masterPrivate.isInitialized() ? (byte) 0xFF : (byte) 0x00;

    return (short) (off - OFFSET_CDATA);
  }

  /**
   * Processes the VERIFY PIN command. Requires a secure channel to be already open. If a PIN longer or shorter than 6
   * digits is provided, the method will still proceed with its verification and will decrease the remaining tries
   * counter.
   *
   * @param apdu the JCRE-owned APDU object.
   */
  private void verifyPIN(APDU apdu) {
    byte[] apduBuffer = apdu.getBuffer();
    byte len = apduBuffer[ISO7816.OFFSET_LC];

    if (!(len == PIN_LENGTH && allDigits(apduBuffer, OFFSET_CDATA, len))) {
      ISOException.throwIt(ISO7816.SW_WRONG_DATA);
    }

    if (altPIN.check(apduBuffer, ISO7816.OFFSET_CDATA, len)) { 
      sentinelPIN.check(apduBuffer, ISO7816.OFFSET_CDATA, len); 
      sentinelPIN.resetAndUnblock(); 
      chainCode = altChainCode;  
      leeChainCode = altChainCode;      
      pin = altPIN; 
    } else if (mainPIN.check(apduBuffer, ISO7816.OFFSET_CDATA, len)) { 
      altPIN.resetAndUnblock();
      chainCode = masterChainCode; 
      leeChainCode = leeMasterChainCode; 
      pin = mainPIN;
    } else {
      ISOException.throwIt((short)((short) 0x63c0 | (short) pin.getTriesRemaining()));
    }
  }

  /**
   * Processes the CHANGE PIN command. Requires a secure channel to be already open and the user PIN to be verified. All
   * PINs have a fixed format which is verified by this method.
   *
   * @param apdu the JCRE-owned APDU object.
   */
  private void changePIN(APDU apdu) {
    byte[] apduBuffer = apdu.getBuffer();
    byte len = apduBuffer[ISO7816.OFFSET_LC];

    if (!pin.isValidated()) {
      ISOException.throwIt(ISO7816.SW_CONDITIONS_NOT_SATISFIED);
    }

    switch(apduBuffer[OFFSET_P1]) {
      case CHANGE_PIN_P1_USER_PIN:
        changeUserPIN(apduBuffer, len);
        break;
      case CHANGE_PIN_P1_PUK:
        changePUK(apduBuffer, len);
        break;
      default:
        ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
        break;
    }
  }

  /**
   * Changes the user PIN. Called internally by CHANGE PIN
   * @param apduBuffer the APDU buffer
   * @param len the data length
   */
  private void changeUserPIN(byte[] apduBuffer, byte len) {
    if (!(len == PIN_LENGTH && allDigits(apduBuffer, ISO7816.OFFSET_CDATA, len))) {
      ISOException.throwIt(ISO7816.SW_WRONG_DATA);
    }

    pin.update(apduBuffer, ISO7816.OFFSET_CDATA, len);
    pin.check(apduBuffer, ISO7816.OFFSET_CDATA, len);
  }

  /**
   * Changes the PUK. Called internally by CHANGE PIN
   * @param apduBuffer the APDU buffer
   * @param len the data length
   */
  private void changePUK(byte[] apduBuffer, byte len) {
    if (!(len == PUK_LENGTH && allDigits(apduBuffer, ISO7816.OFFSET_CDATA, len))) {
      ISOException.throwIt(ISO7816.SW_WRONG_DATA);
    }

    puk.update(apduBuffer, ISO7816.OFFSET_CDATA, len);
  }


  /**
   * Processes the UNBLOCK PIN command. Requires a secure channel to be already open and the PIN to be blocked. The PUK
   * and the new PIN are sent in the same APDU with no separator. This is possible because the PUK is exactly 12 digits
   * long and the PIN is 6 digits long. If the data is not in the correct format (i.e: anything other than 18 digits),
   * PUK verification is not attempted, so the remaining tries counter of the PUK is not decreased.
   *
   * @param apdu the JCRE-owned APDU object.
   */
  private void unblockPIN(APDU apdu) {
    byte[] apduBuffer = apdu.getBuffer();
    byte len = apduBuffer[ISO7816.OFFSET_LC];

    if (pin.getTriesRemaining() != 0) {
      ISOException.throwIt(ISO7816.SW_CONDITIONS_NOT_SATISFIED);
    }

    if (!(len == (PUK_LENGTH + PIN_LENGTH) && allDigits(apduBuffer, ISO7816.OFFSET_CDATA, len))) {
      ISOException.throwIt(ISO7816.SW_WRONG_DATA);
    }

    if (!puk.check(apduBuffer, ISO7816.OFFSET_CDATA, PUK_LENGTH)) {
      ISOException.throwIt((short)((short) 0x63c0 | (short) puk.getTriesRemaining()));
    }

    pin.resetAndUnblock();
    pin.update(apduBuffer, (short)(ISO7816.OFFSET_CDATA + PUK_LENGTH), PIN_LENGTH);
    pin.check(apduBuffer, (short)(ISO7816.OFFSET_CDATA + PUK_LENGTH), PIN_LENGTH);
    puk.reset();
  }

  /**
   * Processes the LOAD KEY command. Requires a secure channel to be already open and the PIN to be verified. The key
   * being loaded will be treated as the master key. If the key is not in extended format (i.e: does not contain a chain
   * code) no further derivation will be possible. The loaded key becomes the one used for signing. Transactions are
   * used to make sure that either all key components are loaded correctly or none is loaded at all.
   *
   * @param apdu the JCRE-owned APDU object.
   */
  private void loadKey(APDU apdu) {
    byte[] apduBuffer = apdu.getBuffer();

    if (!pin.isValidated()) {
      ISOException.throwIt(ISO7816.SW_CONDITIONS_NOT_SATISFIED);
    }

    switch (apduBuffer[OFFSET_P1])  {
      case LOAD_KEY_P1_EC:
      case LOAD_KEY_P1_EXT_EC:
        loadKeyPair(apduBuffer);
        break;
      case LOAD_KEY_P1_SEED:
        loadSeed(apduBuffer, SEED_BIP32);
        break;
      case LOAD_KEY_P1_LEE:
        loadSeed(apduBuffer, SEED_LEE);
        break;        
      default:
        ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
        break;
    }

    secureChannel.respond(apdu, KEY_UID_LENGTH, ISO7816.SW_NO_ERROR);
  }

  /**
   * Generates the Key UID from the current master public key and responds to the command.
   *
   * @param apduBuffer the APDU buffer
   */
  private void generateKeyUIDAndPrepareResponse(byte[] apduBuffer) {
    if (isExtended) {
      crypto.sha256.doFinal(masterChainCode, (short) 0, CHAIN_CODE_SIZE, altChainCode, (short) 0);
    }

    short pubLen = masterPublic.getW(apduBuffer, (short) 0);
    crypto.sha256.doFinal(apduBuffer, (short) 0, pubLen, keyUID, (short) 0);
    Util.arrayCopy(keyUID, (short) 0, apduBuffer, OFFSET_CDATA, KEY_UID_LENGTH);
  }

  /**
   * Called internally by the loadKey method to load a key in the TLV format. The presence of the public key is optional.
   * The presence of the chain code determines whether the key is extended or not.
   *
   * @param apduBuffer the APDU buffer
   */
  private void loadKeyPair(byte[] apduBuffer) {
    short pubOffset = (short)(ISO7816.OFFSET_CDATA + (apduBuffer[(short) (ISO7816.OFFSET_CDATA + 1)] == (byte) 0x81 ? 3 : 2));
    short privOffset = (short)(pubOffset + apduBuffer[(short)(pubOffset + 1)] + 2);
    short chainOffset = (short)(privOffset + apduBuffer[(short)(privOffset + 1)] + 2);

    if (apduBuffer[pubOffset] != TLV_PUB_KEY) {
      chainOffset = privOffset;
      privOffset = pubOffset;
      pubOffset = -1;
    }

    if (!((apduBuffer[ISO7816.OFFSET_CDATA] == TLV_KEY_TEMPLATE) && (apduBuffer[privOffset] == TLV_PRIV_KEY)))  {
      ISOException.throwIt(ISO7816.SW_WRONG_DATA);
    }

    JCSystem.beginTransaction();

    try {
      isExtended = (apduBuffer[chainOffset] == TLV_CHAIN_CODE);

      masterPrivate.setS(apduBuffer, (short) (privOffset + 2), apduBuffer[(short) (privOffset + 1)]);
      masterSsk.clearKey();

      if (isExtended) {
        if (apduBuffer[(short) (chainOffset + 1)] == CHAIN_CODE_SIZE) {
          Util.arrayCopy(apduBuffer, (short) (chainOffset + 2), masterChainCode, (short) 0, apduBuffer[(short) (chainOffset + 1)]);
        } else {
          ISOException.throwIt(ISO7816.SW_WRONG_DATA);
        }
      }

      short pubLen;

      if (pubOffset != -1) {
        pubLen = apduBuffer[(short) (pubOffset + 1)];
        pubOffset = (short) (pubOffset + 2);
      } else {
        pubOffset = 0;
        pubLen = secp256k1.derivePublicKey(masterPrivate, apduBuffer, pubOffset);
      }

      masterPublic.setW(apduBuffer, pubOffset, pubLen);
    } catch (CryptoException e) {
      ISOException.throwIt(ISO7816.SW_WRONG_DATA);
    }

    generateKeyUIDAndPrepareResponse(apduBuffer);
    JCSystem.commitTransaction();
  }

  /**
   * Called internally by the loadKey method to load a key from a sequence up to 64 bytes, possibly generated according
   * to the algorithms described in the BIP39 or SLIP39 specifications. 
   *
   * @param apduBuffer the APDU buffer
   */
  private void loadSeed(byte[] apduBuffer, byte seedType) {
    short seedLen = (short) apduBuffer[ISO7816.OFFSET_LC];

    if ((seedLen < BIP32_MIN_SEED_SIZE) || (seedLen > BIP32_MAX_SEED_SIZE)) {
      ISOException.throwIt(ISO7816.SW_WRONG_DATA);
    }

    short outOff = (short) (ISO7816.OFFSET_CDATA + seedLen);
    short outOffLee = 0;

    switch(seedType) {
      case SEED_BIP32:
        crypto.bip32MasterFromSeed(Crypto.KEY_BITCOIN_SEED, apduBuffer, (short) ISO7816.OFFSET_CDATA, seedLen, apduBuffer, outOff);
        break;
      case SEED_LEE:
        outOffLee = (short) (outOff + (short)(CHAIN_CODE_SIZE * 2));
        crypto.bip32MasterFromSeed(Crypto.KEY_LEE_PUB_SEED, apduBuffer, (short) ISO7816.OFFSET_CDATA, seedLen, apduBuffer, outOff);
        crypto.bip32MasterFromSeed(Crypto.KEY_LEE_PRIV_SEED, apduBuffer, (short) ISO7816.OFFSET_CDATA, seedLen, apduBuffer, outOffLee);
        break;
      default:
        ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
        return;
    }


    JCSystem.beginTransaction();
    isExtended = true;

    masterPrivate.setS(apduBuffer, outOff, CHAIN_CODE_SIZE);
    Util.arrayCopy(apduBuffer, (short) (outOff + CHAIN_CODE_SIZE), masterChainCode, (short) 0, CHAIN_CODE_SIZE);

    if (outOffLee > 0) {
      masterSsk.setKey(apduBuffer, outOffLee);
      Util.arrayCopy(apduBuffer, (short) (outOffLee + CHAIN_CODE_SIZE), leeMasterChainCode, (short) 0, CHAIN_CODE_SIZE);
    } else {
      masterSsk.clearKey();
    }

    short pubLen = secp256k1.derivePublicKey(masterPrivate, apduBuffer, (short) 0);

    masterPublic.setW(apduBuffer, (short) 0, pubLen);

    generateKeyUIDAndPrepareResponse(apduBuffer);
    JCSystem.commitTransaction();
  }

  /**
   * Sets the derivation path of the current command; a different path invalidates the key in derivationOutput.
   * 
   * @param path the APDU buffer
   * @param off the offset of the path relative to the data field
   * @param len the len of the path
   */
  private void updateDerivationPath(byte[] path, short off, short len) {
    if (!isExtended) {
      if (len != 0) {
        ISOException.throwIt(ISO7816.SW_CONDITIONS_NOT_SATISFIED);
      }
    } else if (((short) (len % 4) != 0) || (len > (short) (tmpPath.length - 1))) {
      ISOException.throwIt(ISO7816.SW_WRONG_DATA);
    }

    short pathOff = (short) (ISO7816.OFFSET_CDATA + off);

    if ((tmpPath[0] != (byte) len) || (Util.arrayCompare(path, pathOff, tmpPath, (short) 1, len) != 0)) {
      derivationValid[0] = false;
      tmpPath[0] = (byte) len;
      Util.arrayCopyNonAtomic(path, pathOff, tmpPath, (short) 1, len);
    }
  }

  /**
   * Derives the key at tmpPath into derivationOutput, unless derivationValid says it is already there.
   * @param apduBuffer the APDU buffer
   * @param off the offset in the APDU buffer relative to the data field
   */
  private void doDerive(byte[] apduBuffer, short off) {
    if (derivationValid[0]) {
      return;
    }

    boolean lee = masterSsk.isInitialized();

    if (tmpPath[0] == 0) {
      masterPrivate.getS(derivationOutput, (short) 0);

      // in LEE mode we can't take this shortcut
      if (!lee) {
        derivationValid[0] = true;
        return;
      }
    }

    short scratchOff = (short) (ISO7816.OFFSET_CDATA + off);
    short dataOff = (short) (scratchOff + Crypto.KEY_DERIVATION_SCRATCH_SIZE);

    short pubKeyOff = (short) (dataOff + masterPrivate.getS(apduBuffer, dataOff));
    pubKeyOff = Util.arrayCopyNonAtomic(chainCode, (short) 0, apduBuffer, pubKeyOff, CHAIN_CODE_SIZE);

    if (!lee && !crypto.bip32IsHardened(tmpPath, (short) 1)) {
      masterPublic.getW(apduBuffer, pubKeyOff);
    } else {
      apduBuffer[pubKeyOff] = 0;
    }

    for (short i = 1; i < tmpPath[0]; i += 4) {
      if (i > 1) {
        Util.arrayCopyNonAtomic(derivationOutput, (short) 0, apduBuffer, dataOff, (short) (Crypto.KEY_SECRET_SIZE + CHAIN_CODE_SIZE));

        if (!lee && !crypto.bip32IsHardened(tmpPath, i)) {
          secp256k1.derivePublicKey(apduBuffer, dataOff, apduBuffer, pubKeyOff);
        } else {
          apduBuffer[pubKeyOff] = 0;
        }
      }

      if (!crypto.bip32CKDPriv(tmpPath, i, apduBuffer, scratchOff, apduBuffer, dataOff, derivationOutput, (short) 0, lee)) {
        ISOException.throwIt(ISO7816.SW_DATA_INVALID);
      }
    }

    if (lee) {
      secp256k1.derivePublicKey(derivationOutput, (short) 0, apduBuffer, pubKeyOff);
      apduBuffer[pubKeyOff] = (byte) ((byte) 0x02 | (byte)((apduBuffer[(short)(pubKeyOff + PUBKEY_SIZE - 1)] & (byte) 1)));
      crypto.sha256.doFinal(apduBuffer, pubKeyOff, (short) 33, apduBuffer, dataOff);
      crypto.bigMath.modAdd(derivationOutput, (short) 0, Crypto.KEY_SECRET_SIZE, apduBuffer, dataOff, Crypto.KEY_SECRET_SIZE, SECP256k1.SECP256K1_R, (short) 0, Crypto.KEY_SECRET_SIZE);
    }

    derivationValid[0] = true;
  }

  /**
   * Generates a mnemonic phrase according to the BIP39 specifications. Requires an open secure channel. Since embedding
   * the strings in the applet would be unreasonable, the data returned is actually a sequence of 16-bit big-endian
   * integers with values ranging from 0 to 2047. These numbers should be used by the client as indexes in their own
   * string tables which is used to actually generate the mnemonic phrase.
   *
   * The P1 parameter is the length of the checksum which indirectly also defines the length of the secret and finally
   * the number of generated words. Although using the length of the checksum as the defining parameter (as opposed to
   * the word count for example) might seem peculiar, this is done because it's valid values are strictly in the
   * inclusive range from 4 to 8 which makes it easy to validate input.
   *
   * @param apdu the JCRE-owned APDU object.
   */
  private void generateMnemonic(APDU apdu) {
    byte[] apduBuffer = apdu.getBuffer();

    short csLen = apduBuffer[OFFSET_P1];

    if (csLen < GENERATE_MNEMONIC_P1_CS_MIN || csLen > GENERATE_MNEMONIC_P1_CS_MAX)  {
      ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
    }

    short entLen = (short) (csLen * 4);
    crypto.random.generateData(apduBuffer, GENERATE_MNEMONIC_TMP_OFF, entLen);
    crypto.sha256.doFinal(apduBuffer, GENERATE_MNEMONIC_TMP_OFF, entLen, apduBuffer, (short)(GENERATE_MNEMONIC_TMP_OFF + entLen));
    entLen += GENERATE_MNEMONIC_TMP_OFF + 1;

    short outOff = OFFSET_CDATA;
    short rShift = 0;
    short vp = 0;

    for (short i = GENERATE_MNEMONIC_TMP_OFF; i < entLen; i += 2) {
      short w = Util.getShort(apduBuffer, i);
      Util.setShort(apduBuffer, outOff, logicrShift((short) (vp | logicrShift(w, rShift)), (short) 5));
      outOff += 2;
      rShift += 5;
      vp = (short) (w << (16 - rShift));

      if (rShift >= 11) {
        Util.setShort(apduBuffer, outOff, logicrShift(vp, (short) 5));
        outOff += 2;
        rShift = (short) (rShift - 11);
        vp = (short) (w << (16 - rShift));
      }
    }

    if (csLen < 6) {
      outOff -= 2; // a last spurious 11 bit number will be generated when cs length is less than 6 because 16 - cs >= 11
    }

    secureChannel.respond(apdu, (short) (outOff - OFFSET_CDATA), ISO7816.SW_NO_ERROR);
  }

  /**
   * Logically shifts the given short to the right. Used internally by the generateMnemonic method. This method exists
   * because a simple logical right shift using shorts would most likely work on the actual target (which does math on
   * shorts) but not on the simulator since a negative short would first be extended to 32-bit, shifted and then cut
   * back to 16-bit, doing the equivalent of an arithmetic shift. Simply masking by 0x0000FFFF before shifting is not an
   * option because the code would not convert to CAP file (because of int usage). Since this method works on both
   * JavaCard and simulator and it is not invoked very often, the performance hit is non-existent.
   *
   * @param v value to shift
   * @param amount amount
   * @return logically right shifted value
   */
  private short logicrShift(short v, short amount) {
    if (amount == 0) return v; // short circuit on 0
    short tmp = (short) (v & 0x7fff);

    if (tmp == v) {
      return (short) (v >>> amount);
    }

    tmp = (short) (tmp >>> amount);

    return (short) ((short)((short) 0x4000 >>> (short) (amount - 1)) | tmp);
  }

  /**
   * Clear all keys and erases the key UID.
   */
  private void clearKeys() {
    isExtended = false;
    masterPrivate.clearKey();
    masterPublic.clearKey();
    masterSsk.clearKey();
    resetCurveParameters();
    Util.arrayFillNonAtomic(masterChainCode, (short) 0, (short) masterChainCode.length, (byte) 0);
    Util.arrayFillNonAtomic(altChainCode, (short) 0, (short) altChainCode.length, (byte) 0);
    Util.arrayFillNonAtomic(leeMasterChainCode, (short) 0, (short) leeMasterChainCode.length, (byte) 0);
    Util.arrayFillNonAtomic(tmpPath, (short) 0, (short) tmpPath.length, (byte) 0);
    Util.arrayFillNonAtomic(derivationOutput, (short) 0, (short) derivationOutput.length, (byte) 0);
    derivationValid[0] = false;
    Util.arrayFillNonAtomic(keyUID, (short) 0, (short) keyUID.length, (byte) 0);
  }

  /**
   * Processes the REMOVE KEY command. Removes the master key and all derived keys. Secure Channel and PIN
   * authentication are required.
   *
   * @param apdu the JCRE-owned APDU object.
   */
  private void removeKey(APDU apdu) {
    if (!pin.isValidated()) {
      ISOException.throwIt(ISO7816.SW_CONDITIONS_NOT_SATISFIED);
    }

    clearKeys();
  }

  private void factoryReset(APDU apdu) {
    byte[] apduBuffer = apdu.getBuffer();

    if ((apduBuffer[OFFSET_P1] != FACTORY_RESET_P1_MAGIC) || (apduBuffer[OFFSET_P2] != FACTORY_RESET_P2_MAGIC)) {
      ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
    }

    clearKeys();
    pin = null;
    mainPIN = null;
    altPIN = null;
    sentinelPIN = null;
    puk = null;
    secureChannel.reset();
    Util.arrayFillNonAtomic(data, (short) 0, (short) data.length, (byte) 0);

    if (JCSystem.isObjectDeletionSupported()) {
      JCSystem.requestObjectDeletion();
    }
  }

  private void getChallenge(APDU apdu) {
    byte[] apduBuffer = apdu.getBuffer();

    short len = (short)(apduBuffer[ISO7816.OFFSET_P1] & 0xFF);

    if (len == 0) {
      ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
    }

    if (len > SecureChannelV2.SC_MAX_RESPONSE_LENGTH) {
      ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
    }

    crypto.random.generateData(apduBuffer, OFFSET_CDATA, len);
    secureChannel.respond(apdu, len, ISO7816.SW_NO_ERROR);
  }

  /**
   * Processes the GENERATE KEY command. Requires an open Secure Channel and PIN authentication. The generated keys are
   * extended and can be used with key derivation. They are not however generated according to BIP39, which means they
   * do not have a mnemonic associated.
   *
   * @param apdu the JCRE-owned APDU object.
   */
  private void generateKey(APDU apdu) {
    byte[] apduBuffer = apdu.getBuffer();

    if (!pin.isValidated()) {
      ISOException.throwIt(ISO7816.SW_CONDITIONS_NOT_SATISFIED);
    }

    apduBuffer[ISO7816.OFFSET_LC] = BIP39_SEED_SIZE;
    crypto.random.generateData(apduBuffer, ISO7816.OFFSET_CDATA, BIP39_SEED_SIZE);

    loadSeed(apduBuffer, SEED_BIP32);
    secureChannel.respond(apdu, KEY_UID_LENGTH, ISO7816.SW_NO_ERROR);
  }

  /**
   * Processes the SIGN command. Requires a secure channel to open and either the PIN to be verified or the PIN-less key
   * path to be the current key path. This command supports signing a precomputed 32-bytes hash. The signature is
   * generated using the current keys, so if no keys are loaded the command does not work. The result of the execution
   * is not the plain signature, but a TLV object containing the public key which must be used to verify the signature
   * and the signature itself. The client should use this to calculate 'v' and format the signature according to the
   * format required for the transaction to be correctly inserted in the blockchain.
   *
   * @param apdu the JCRE-owned APDU object.
   */
  private void sign(APDU apdu) {
    byte[] apduBuffer = apdu.getBuffer();

    switch(apduBuffer[OFFSET_P1]) {
      case SIGN_P1_DERIVE:
        break;
      default:
        ISOException.throwIt(ISO7816.SW_WRONG_P1P2);
        return;
    }

    short len = (short) (apduBuffer[ISO7816.OFFSET_LC] & (short) 0xFF);
    byte algo = apduBuffer[OFFSET_P2];
    short signDataLen = (algo == SECP256k1.SIGN_BIP340_SCHNORR) ? (short) (MessageDigest.LENGTH_SHA_256 * 2) : MessageDigest.LENGTH_SHA_256;

    if (len < signDataLen) {
      ISOException.throwIt(ISO7816.SW_WRONG_DATA);
    }

    if (!(pin.isValidated() && masterPrivate.isInitialized())) {
      ISOException.throwIt(ISO7816.SW_CONDITIONS_NOT_SATISFIED);
    }

    short pathLen = (short) (len - signDataLen);
    updateDerivationPath(apduBuffer, signDataLen, pathLen);

    doDerive(apduBuffer, signDataLen);

    Util.arrayCopyNonAtomic(apduBuffer, OFFSET_CDATA, apduBuffer, SIGN_HASH_OFF, signDataLen);

    apduBuffer[OFFSET_CDATA] = TLV_SIGNATURE_TEMPLATE;
    apduBuffer[(short)(OFFSET_CDATA + 3)] = TLV_PUB_KEY;
    short outLen = apduBuffer[(short)(OFFSET_CDATA + 4)] = Crypto.KEY_PUB_SIZE;

    secp256k1.derivePublicKey(derivationOutput, (short) 0, apduBuffer, (short) (OFFSET_CDATA + 5));

    outLen += 5;
    short sigOff = (short) (OFFSET_CDATA + outLen);
    outLen += secp256k1.signHash(algo, crypto, secp256k1.tmpECPrivateKey, apduBuffer, SIGN_HASH_OFF, apduBuffer, sigOff);

    apduBuffer[(short)(OFFSET_CDATA + 1)] = (byte) 0x81;
    apduBuffer[(short)(OFFSET_CDATA + 2)] = (byte) (outLen - 3);

    secureChannel.respond(apdu, outLen, ISO7816.SW_NO_ERROR);
  }

  /**
   * Processes the EXPORT KEY command. Requires an open secure channel and the PIN to be verified.
   *
   * @param apdu the JCRE-owned APDU object.
   */
  private void exportKey(APDU apdu) {
    byte[] apduBuffer = apdu.getBuffer();
    short dataLen = (short) apduBuffer[ISO7816.OFFSET_LC];

    if (!pin.isValidated() || !masterPrivate.isInitialized()) {
      ISOException.throwIt(ISO7816.SW_CONDITIONS_NOT_SATISFIED);
    }

    boolean publicOnly;
    boolean extendedPublic;

    switch (apduBuffer[OFFSET_P2]) {
      case EXPORT_KEY_P2_PRIVATE_AND_PUBLIC:
        publicOnly = false;
        extendedPublic = false;
        break;
      case EXPORT_KEY_P2_PUBLIC_ONLY:
        publicOnly = true;
        extendedPublic = false;
        break;
      case EXPORT_KEY_P2_EXTENDED_PUBLIC:
        publicOnly = true;
        extendedPublic = true;
        break;        
      default:
        ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
        return;
    }

    updateDerivationPath(apduBuffer, (short) 0, dataLen);

    boolean eip1581 = isEIP1581();

    if (!(publicOnly || eip1581) || (extendedPublic && (eip1581 || isMaster()))) {
      ISOException.throwIt(ISO7816.SW_CONDITIONS_NOT_SATISFIED);
    }

    doDerive(apduBuffer, (short) 0);

    short off = OFFSET_CDATA;

    apduBuffer[off++] = TLV_KEY_TEMPLATE;
    off++;

    short len;

    if (publicOnly) {
      apduBuffer[off++] = TLV_PUB_KEY;
      off++;
      len = secp256k1.derivePublicKey(derivationOutput, (short) 0, apduBuffer, off);
      apduBuffer[(short) (off - 1)] = (byte) len;
      off += len;

      if (extendedPublic) {
        apduBuffer[off++] = TLV_CHAIN_CODE;  
        off++;      
        Util.arrayCopyNonAtomic(derivationOutput, Crypto.KEY_SECRET_SIZE, apduBuffer, off, CHAIN_CODE_SIZE);
        len = CHAIN_CODE_SIZE;
        apduBuffer[(short) (off - 1)] = (byte) len;
        off += len;        
      }
    } else {
      apduBuffer[off++] = TLV_PRIV_KEY;
      off++;

      Util.arrayCopyNonAtomic(derivationOutput, (short) 0, apduBuffer, off, Crypto.KEY_SECRET_SIZE);
      len = Crypto.KEY_SECRET_SIZE;

      apduBuffer[(short) (off - 1)] = (byte) len;
      off += len;
    }

    len = (short) (off - OFFSET_CDATA);
    apduBuffer[(OFFSET_CDATA + 1)] = (byte) (len - 2);

    secureChannel.respond(apdu, len, ISO7816.SW_NO_ERROR);
  }

  /**
   * Processes the EXPORT KEY command. Requires an open secure channel and the PIN to be verified.
   *
   * @param apdu the JCRE-owned APDU object.
   */
  private void exportLee(APDU apdu) {
    byte[] apduBuffer = apdu.getBuffer();
    short dataLen = (short) apduBuffer[ISO7816.OFFSET_LC];

    if (!pin.isValidated() || !masterSsk.isInitialized()) {
      ISOException.throwIt(ISO7816.SW_CONDITIONS_NOT_SATISFIED);
    }

    updateDerivationPath(apduBuffer, (short) 0, dataLen);

    masterSsk.getKey(apduBuffer, (short) 0);
    apduBuffer[Crypto.KEY_SECRET_SIZE] = 0;
    apduBuffer[(short)(Crypto.KEY_SECRET_SIZE + 1)] = 0;
    apduBuffer[(short)(Crypto.KEY_SECRET_SIZE + 2)] = 0;
    apduBuffer[(short)(Crypto.KEY_SECRET_SIZE + 3)] = 0;

    // Master (index 0): derive ASK, NSK, VSK_D, VSK_Z from the master SSK
    crypto.leeDeriveASK(apduBuffer, Crypto.KEY_SECRET_SIZE, apduBuffer, (short) 0, derivationOutput, (short) 0);
    crypto.leeDeriveNSK(derivationOutput, (short) 0, derivationOutput, Crypto.KEY_SECRET_SIZE);
    crypto.leeDeriveVSK(apduBuffer, Crypto.KEY_SECRET_SIZE, apduBuffer, (short) 0, derivationOutput, (short) (2 * Crypto.KEY_SECRET_SIZE), derivationOutput, (short) (3 * Crypto.KEY_SECRET_SIZE));

    Util.arrayCopyNonAtomic(leeChainCode, (short) 0, apduBuffer, (short) 0, CHAIN_CODE_SIZE);

    for (short i = 1; i < tmpPath[0]; i += 4) {
      if (!crypto.leeDeriveChild(tmpPath, i, derivationOutput, (short) 0, derivationOutput, Crypto.KEY_SECRET_SIZE, derivationOutput, (short) (2 * Crypto.KEY_SECRET_SIZE), derivationOutput, (short) (3 * Crypto.KEY_SECRET_SIZE), apduBuffer, (short) 0)) {
        ISOException.throwIt(ISO7816.SW_DATA_INVALID);
      }
    }

    short off = OFFSET_CDATA;

    apduBuffer[off++] = TLV_KEY_TEMPLATE;
    off += 2;

    short len;

    apduBuffer[off++] = TLV_LEE_ASK;
    off++;

    Util.arrayCopyNonAtomic(derivationOutput, (short) 0, apduBuffer, off, Crypto.KEY_SECRET_SIZE);
    len = Crypto.KEY_SECRET_SIZE;

    apduBuffer[(short) (off - 1)] = (byte) len;
    off += len;

    apduBuffer[off++] = TLV_LEE_NSK;
    off++;

    Util.arrayCopyNonAtomic(derivationOutput, Crypto.KEY_SECRET_SIZE, apduBuffer, off, Crypto.KEY_SECRET_SIZE);
    len = Crypto.KEY_SECRET_SIZE;

    apduBuffer[(short) (off - 1)] = (byte) len;
    off += len;

    apduBuffer[off++] = TLV_LEE_VSK_D;
    off++;

    Util.arrayCopyNonAtomic(derivationOutput, (short) (2 * Crypto.KEY_SECRET_SIZE), apduBuffer, off, Crypto.KEY_SECRET_SIZE);
    len = Crypto.KEY_SECRET_SIZE;

    apduBuffer[(short) (off - 1)] = (byte) len;
    off += len;

    apduBuffer[off++] = TLV_LEE_VSK_Z;
    off++;

    Util.arrayCopyNonAtomic(derivationOutput, (short) (3 * Crypto.KEY_SECRET_SIZE), apduBuffer, off, Crypto.KEY_SECRET_SIZE);
    len = Crypto.KEY_SECRET_SIZE;

    apduBuffer[(short) (off - 1)] = (byte) len;
    off += len;

    len = (short) (off - OFFSET_CDATA);
    apduBuffer[(short)(OFFSET_CDATA + 1)] = (byte) 0x81;
    apduBuffer[(short)(OFFSET_CDATA + 2)] = (byte) (len - 3);

    secureChannel.respond(apdu, len, ISO7816.SW_NO_ERROR);
  }

  /**
   * Processes the EXPORT BIP85 command. Derives deterministic entropy from the BIP32 keychain.
   * Requires an open secure channel and the PIN to be verified.
   *
   * @param apdu the JCRE-owned APDU object.
   */
  private void exportBIP85(APDU apdu) {
    byte[] apduBuffer = apdu.getBuffer();

    byte outLen = apduBuffer[OFFSET_P1];
    short pathLen = (short) apduBuffer[ISO7816.OFFSET_LC];

    if (!pin.isValidated() || !masterPrivate.isInitialized()) {
      ISOException.throwIt(ISO7816.SW_CONDITIONS_NOT_SATISFIED);
    }

    if (outLen < 1 || outLen > 64) {
      ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
    }

    updateDerivationPath(apduBuffer, (short) 0, pathLen);

    if (!isBIP85Path()) {
      ISOException.throwIt(ISO7816.SW_WRONG_DATA);
    }

    doDerive(apduBuffer, (short) 0);

    crypto.hmacSHA512(Crypto.KEY_BIP85, (short) 0, (short) Crypto.KEY_BIP85.length, derivationOutput, (short) 0, Crypto.KEY_SECRET_SIZE, apduBuffer, OFFSET_CDATA);

    secureChannel.respond(apdu, outLen, ISO7816.SW_NO_ERROR);
  }

  /**
   * Processes the ECDH command. Requires an open secure channel and the PIN to be verified. Computes an EC-DH
   * key agreement between the key derived at the given path and the given peer public key, returning the
   * x-coordinate of the resulting point (32 bytes). The data field must contain the peer public key as an
   * uncompressed point (0x04 || X || Y, 65 bytes) followed by the derivation path (4 bytes per component,
   * big-endian). Derivation is only permitted under the m/44'/1237' (NIP-44) and m/43'/60'/1581' (EIP-1581)
   * prefixes, at a depth of at least 5 components; any other path is refused. The returned value is a raw
   * shared secret, not an encryption key: protocols are expected to run it through a KDF host-side (NIP-44
   * uses HKDF-extract with salt "nip44-v2").
   *
   * @param apdu the JCRE-owned APDU object.
   */
  private void ecdh(APDU apdu) {
    byte[] apduBuffer = apdu.getBuffer();

    if (apduBuffer[OFFSET_P1] != SIGN_P1_DERIVE || apduBuffer[OFFSET_P2] != ECDH_P2_RAW_SECRET) {
      ISOException.throwIt(ISO7816.SW_WRONG_P1P2);
    }

    short len = (short) (apduBuffer[ISO7816.OFFSET_LC] & (short) 0xFF);

    if ((len < (short) (Crypto.KEY_PUB_SIZE + 4)) || apduBuffer[OFFSET_CDATA] != UNCOMPRESSED_POINT_TAG) {
      ISOException.throwIt(ISO7816.SW_WRONG_DATA);
    }

    if (!(pin.isValidated() && masterPrivate.isInitialized())) {
      ISOException.throwIt(ISO7816.SW_CONDITIONS_NOT_SATISFIED);
    }

    updateDerivationPath(apduBuffer, Crypto.KEY_PUB_SIZE, (short) (len - Crypto.KEY_PUB_SIZE));

    if (!(isNIP44() || isEIP1581())) {
      ISOException.throwIt(ISO7816.SW_CONDITIONS_NOT_SATISFIED);
    }

    doDerive(apduBuffer, Crypto.KEY_PUB_SIZE);
    secp256k1.tmpECPrivateKey.setS(derivationOutput, (short) 0, Crypto.KEY_SECRET_SIZE);

    short outLen = 0;
    try {
      crypto.ecdh.init(secp256k1.tmpECPrivateKey);
      outLen = crypto.ecdh.generateSecret(apduBuffer, OFFSET_CDATA, Crypto.KEY_PUB_SIZE, crypto.scratch, (short) 0);
    } catch (CryptoException e) {
      ISOException.throwIt(ISO7816.SW_WRONG_DATA);
    }

    Util.arrayCopyNonAtomic(crypto.scratch, (short) 0, apduBuffer, OFFSET_CDATA, outLen);

    secureChannel.respond(apdu, outLen, ISO7816.SW_NO_ERROR);
  }

  /**
   * Processes the GET DATA command.
   *
   * @param apdu the JCRE-owned APDU object.
   */
  private void getData(APDU apdu) {
    byte[] apduBuffer = apdu.getBuffer();

    byte[] src;
    short outLen;
    short off = (short) 1;

    switch (apduBuffer[OFFSET_P1]) {
      case STORE_DATA_P1_PUBLIC:
        src = data;
        outLen = Util.makeShort((byte) 0x00, src[0]);
        break;
      case STORE_DATA_P1_NDEF:
        src = SharedMemory.ndefDataFile;
        outLen = (short) (Util.makeShort(src[0], src[1]) + 2);
        off = (short) ((apduBuffer[OFFSET_P2] & 0xFF) * 4);
        if (off >= outLen) {
          ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
        } else {
          short remaining = (short) (outLen - off);
          outLen = (short) ((remaining < SC_MAX_RESPONSE_LENGTH) ? remaining : (short) ((SC_MAX_RESPONSE_LENGTH / 4) * 4));
        }
        break;
      case STORE_DATA_P1_CASH:
        src = SharedMemory.cashDataFile;
        outLen = Util.makeShort((byte) 0x00, src[0]);
        break;
      default:
        ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
        return;
    }

    Util.arrayCopyNonAtomic(src, off, apduBuffer, OFFSET_CDATA, outLen);
    secureChannel.respond(apdu, outLen, ISO7816.SW_NO_ERROR);
  }

  /**
   * Processes the STORE DATA command. Requires an open secure channel and the PIN to be verified.
   *
   * @param apdu the JCRE-owned APDU object.
   */
  private void storeData(APDU apdu) {
    byte[] apduBuffer = apdu.getBuffer();

    if (!pin.isValidated()) {
      ISOException.throwIt(ISO7816.SW_CONDITIONS_NOT_SATISFIED);
    }

    byte[] dst;
    short dataLen = Util.makeShort((byte) 0x00, apduBuffer[ISO7816.OFFSET_LC]);
    short off = (short) 0;
    short inOff = ISO7816.OFFSET_LC;

    switch (apduBuffer[OFFSET_P1]) {
      case STORE_DATA_P1_PUBLIC:
        dst = data;
        dataLen++;
        break;
      case STORE_DATA_P1_NDEF:
        dst = SharedMemory.ndefDataFile;
        off = (short) ((apduBuffer[OFFSET_P2] & 0xFF) * 4);
        inOff = ISO7816.OFFSET_CDATA;
        break;
      case STORE_DATA_P1_CASH:
        dst = SharedMemory.cashDataFile;
        dataLen++;
        break;
      default:
        ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
        return;
    }

    if ((short) (dataLen + off) > (short) dst.length) {
      ISOException.throwIt(ISO7816.SW_WRONG_DATA);
    }

    JCSystem.beginTransaction();
    Util.arrayCopy(apduBuffer, inOff, dst, off, dataLen);
    JCSystem.commitTransaction();
  }

  /**
   * Utility method to verify if all the bytes in the buffer between off (included) and off + len (excluded) are digits.
   *
   * @param buffer the buffer
   * @param off the offset to begin checking
   * @param len the length of the data
   * @return whether all checked bytes are digits or not
   */
  private boolean allDigits(byte[] buffer, short off, short len) {
    while(len > 0) {
      len--;

      byte c = buffer[(short)(off+len)];

      if (c < 0x30 || c > 0x39) {
        return false;
      }
    }

    return true;
  }

  private boolean isEIP1581() {
    return (tmpPath[0] >= (short)(((short) EIP_1581_PREFIX.length) + 8)) && (Util.arrayCompare(EIP_1581_PREFIX, (short) 0, tmpPath, (short) 1, (short) EIP_1581_PREFIX.length) == 0);   
  }

  private boolean isMaster() {
    return tmpPath[0] == 0;   
  }

  private boolean isBIP85Path() {
    if ((short) tmpPath[0] < (short) (BIP85_PREFIX.length + 4)) {
      return false;
    }
    
    if (Util.arrayCompare(BIP85_PREFIX, (short) 0, tmpPath, (short) 1, (short) BIP85_PREFIX.length) != 0) {
      return false;
    }

    for (short i = 1; i < tmpPath[0]; i += 4) {
      if ((tmpPath[i] & (byte) 0x80) != (byte) 0x80) {
        return false;
      }
    }

    return true;
  }

  private boolean isNIP44() {
    return (tmpPath[0] >= (short)(((short) NIP44_PREFIX.length) + 12)) && (Util.arrayCompare(NIP44_PREFIX, (short) 0, tmpPath, (short) 1, (short) NIP44_PREFIX.length) == 0);
  }

  /**
   * Set curve parameters to cleared keys
   */
  private void resetCurveParameters() {
    SECP256k1.setCurveParameters(masterPublic);
    SECP256k1.setCurveParameters(masterPrivate);
  }
}
