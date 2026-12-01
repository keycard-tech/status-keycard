package im.status.keycard.bjjpoc;

/**
 * What every generated width offers, so that a command can be answered with whichever table P2 asked
 * for instead of duplicating its body per width. The generated classes implement it; see
 * gen_poseidon_java.py.
 */
interface PoseidonHash {
  void reset();

  void loadConstants(byte[] src, short srcOff, short len);

  boolean ready();

  void hash(byte[] inputs, short inputsOff, byte[] out, short outOff, byte wtxEvery);
}
