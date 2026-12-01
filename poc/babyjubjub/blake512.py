#!/usr/bin/env python3
"""BLAKE-512 -- the original 2008 BLAKE, not BLAKE2 -- as Semaphore and RAILGUN use it.

hashlib has blake2b and blake2s and neither of these, which is why this file exists: the card has to
compute blake512(private key) for the secret scalar and blake512(h1[32:64] || le(message)) for the nonce,
and both have to agree with the node library the wallet uses. This is the specification the card code is
written against, so it is deliberately the plain 64-bit-word version rather than the four-16-bit-limb
version the card runs; the two are compared on the card itself.

Three things distinguish BLAKE-1 from its BLAKE2 descendants, and each is invisible in the digest until
it is wrong:

  * each message word is mixed with a constant before use -- m[sigma[2i]] ^ u[sigma[2i+1]] in the first
    half of a round and the pair crossed over in the second -- where u are the digits of pi;
  * the rotations are 32, 25, 16 and 11. Not 32, 24, 16, 63 (that is BLAKE2b) nor 16, 12, 8, 7 (BLAKE2s);
  * the padding ends with a second '1' bit immediately before the length, so a final block carries
    0x80 where the message stops, 0x01 at byte 111 and the 64-bit message bit length at bytes 120..127.

There is no separate final-block flag: a block is the last one because of its padding and, apart from an
all-padding block, which carries no counter at all -- including the case where the message length is an
exact multiple of the block size and the padding therefore forms a block of its own.

    blake512(b'')           -> 64 bytes
    python3 blake512.py     -> self-test against node's blake-hash
"""
import json
import struct
import subprocess
import sys

MASK = (1 << 64) - 1
BLOCK = 128

# The chaining value starts as the SHA-512 IV; the compression function's v8..v15 are the first eight
# digits of pi, which are also the constants mixed into the message words.
IV = [0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
      0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179]

U = [0x243f6a8885a308d3, 0x13198a2e03707344, 0xa4093822299f31d0, 0x082efa98ec4e6c89,
     0x452821e638d01377, 0xbe5466cf34e90c6c, 0xc0ac29b7c97c50dd, 0x3f84d5b5b5470917,
     0x9216d5d98979fb1b, 0xd1310ba698dfb5ac, 0x2ffd72dbd01adfb7, 0xb8e1afed6a267e96,
     0xba7c9045f12c7f99, 0x24a19947b3916cf7, 0x0801f2e2858efc16, 0x636920d871574e69]

SIGMA = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
]

# a b c d and the two message-word indices of each of the eight round halves, columns then diagonals.
PERMUTATION = [(0, 4, 8, 12, 0, 1), (1, 5, 9, 13, 2, 3), (2, 6, 10, 14, 4, 5), (3, 7, 11, 15, 6, 7),
               (0, 5, 10, 15, 8, 9), (1, 6, 11, 12, 10, 11), (2, 7, 8, 13, 12, 13), (3, 4, 9, 14, 14, 15)]


def _rotr(x, n):
    return ((x >> n) | (x << (64 - n))) & MASK


def _g(v, a, b, c, d, x, y):
    v[a] = (v[a] + v[b] + x) & MASK
    v[d] = _rotr(v[d] ^ v[a], 32)
    v[c] = (v[c] + v[d]) & MASK
    v[b] = _rotr(v[b] ^ v[c], 25)
    v[a] = (v[a] + v[b] + y) & MASK
    v[d] = _rotr(v[d] ^ v[a], 16)
    v[c] = (v[c] + v[d]) & MASK
    v[b] = _rotr(v[b] ^ v[c], 11)


def compress(h, block, counter):
    """One compression. `counter` is the message bit length so far, or None for the all-padding block,
    which is the only block that carries none."""
    m = struct.unpack('>16Q', block)
    v = h + U[:8]
    if counter is not None:
        v[12] ^= counter
        v[13] ^= counter
    for r in range(16):
        s = SIGMA[r % 10]
        for a, b, c, d, i, j in PERMUTATION:
            _g(v, a, b, c, d, m[s[i]] ^ U[s[j]], m[s[j]] ^ U[s[i]])
    for i in range(8):
        h[i] ^= v[i] ^ v[i + 8]


def blake512(data):
    h = IV[:8]
    n = len(data)
    bits = n * 8

    # The final 1..128 bytes are handled as the padded end of the message; everything before them is
    # whole blocks with nothing special about them.
    tail_start = ((n - 1) // BLOCK) * BLOCK if n else 0
    tail = data[tail_start:]

    done = 0
    while done < tail_start:
        compress(h, data[done:done + BLOCK], (done + BLOCK) * 8)
        done += BLOCK

    if len(tail) <= 111:
        block = bytearray(BLOCK)
        block[:len(tail)] = tail
        block[len(tail)] = 0x80
        block[111] |= 0x01
        block[120:] = bits.to_bytes(8, 'big')
        compress(h, bytes(block), bits)
    else:
        # No room for the length: the '1' bit ends the message's block -- which is the whole of it when
        # the message is an exact multiple of the block size -- and a block of pure padding follows it
        # without a counter of its own.
        block = bytearray(BLOCK)
        block[:len(tail)] = tail
        if len(tail) < BLOCK:
            block[len(tail)] = 0x80
        compress(h, bytes(block), bits)
        final = bytearray(BLOCK)
        if len(tail) == BLOCK:
            final[0] = 0x80  # the '1' bit had nowhere to go in the message's own block
        final[111] = 0x01
        final[120:] = bits.to_bytes(8, 'big')
        compress(h, bytes(final), None)

    return struct.pack('>8Q', *h)


def self_test():
    node = """
        const create = require(process.argv[1]);
        const lengths = JSON.parse(process.argv[2]);
        const out = [];
        for (const n of lengths) {
          const data = Buffer.alloc(n);
          for (let i = 0; i < n; i++) data[i] = (i * 137 + 41) & 0xff;
          out.push(create('blake512').update(data).digest('hex'));
        }
        console.log(JSON.stringify(out));
    """
    library = './ref/node/node_modules/blake-hash'
    lengths = list(range(0, 301)) + [895, 896, 897, 1023, 1024, 1151, 1152, 1153, 2048, 2176]
    proc = subprocess.run(['node', '-e', node, library, json.dumps(lengths)],
                          capture_output=True, text=True)
    if proc.returncode:
        sys.exit('node failed: %s' % proc.stderr.strip())
    expected = json.loads(proc.stdout)

    bad = 0
    for n, want in zip(lengths, expected):
        data = bytes((i * 137 + 41) & 0xff for i in range(n))
        got = blake512(data).hex()
        if got != want:
            bad += 1
            if bad < 8:
                print('length %d: got %s want %s' % (n, got[:24], want[:24]))

    print('%d lengths checked against blake-hash, %s'
          % (len(lengths), 'all match' if bad == 0 else '%d wrong' % bad))
    return 1 if bad else 0


if __name__ == '__main__':
    sys.exit(self_test())
