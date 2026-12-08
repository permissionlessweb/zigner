# Bonsai transparent signing

ZPQ-SHA2-160 0.2.0 is research code. It has no security proof and no outside review. Do not protect anything of value with it.

The `bonsai-pq` feature is off unless an experimental debug build asks for it. Signing fails closed without that feature. This note covers a transparent spend. It does not add another protocol.

## Address and receive

The outputs draft assigns provisional ZIP 316 typecode `0x04` to a format-0 post-quantum receiver. The typecode stays provisional until that ZIP is Proposed. Receiver data is 33 bytes: the scheme byte `0x01`, then the 32-byte SHA-256 of the 42-byte single-key body (`0x28 || public key || OP_CHECKPQSIG`). There is no prefix and no personalization on that hash.

A Revision 2 unified address that contains this receiver uses the `tu` human-readable part: `tu` on mainnet, `tutest` on testnet. ZIP 316 defines no regtest part. `turegtest` is the same prefix for regtest. A `zu` address must not contain the receiver. A consumer rejects any other receiver length, a second typecode `0x04`, and a P2PKH, P2SH, or Sapling receiver beside it. An unknown scheme is still a valid receiver. An unknown MUST-understand metadata item (typecodes `0xE2` through `0xFC`) rejects the address. Expiry metadata `0xE0` and `0xE1` is accepted when its length is 4 or 8.

A format-0 output pays this key when its scheme and commitment equal that receiver. The worked-example commitment is `28e3c0184c4c19c99ba71f135629cc9be25f4ecd0dc8429265e1c6e6cb70012e`.

The signer returns the 33 raw bytes. The hot wallet encodes the unified address.

## Counter

Bonsai does not count. The signer does. The next count is written and synced before a signature is returned, so a crash burns that count instead of reusing it. The file is 16 bytes: the count, then its bitwise complement. A stat error, a path that is not a directory, or a file that fails that check is not zero. `reserve` and `restore_count` share one process lock. Two processes can still race. The parent directory is synced after the counter directory, so the first create is not only in the page cache.

No counter directory means this key has not signed in this location, and the count is zero. A directory whose count file is missing is a lost counter. Signing stops. `restore_count` is the way to continue. It stores the attested floor when the file is gone, and it never lowers a count that is already there. Deleting the directory is indistinguishable from a key that has never signed. After a seed restore, call `restore_count` with the last reserved count before the next signature. If that number is uncertain, a higher floor only burns indexes. A lower floor reuses them, which this function will not do on its own.

## Comparison with Vizor

Compared with the public `bonsai` branch of `chainapsis/vizor-wallet` at `ce960822a2166d867febde555c75e5d3da6761c6`, and with that branch's `docs/bonsai-regtest.md`.

Vizor does better:

- It receives, spends, restarts, and restores on a regtest node whose NU8 activation includes Bonsai outputs. Change goes to the lowest-index input key. Funds wait six confirmations. Cross-pool payments and unsigned-review cancellation are implemented.
- A software account provisions a recoverable ten-key window, stores the issued key before showing the address, and re-scans that window after a seed restore. The address on screen does not rotate after a payment. Hardware accounts cannot issue Bonsai addresses.
- Indexed discovery and a fixed displayed address are clearer for someone holding many receivers.
- A SHA-2 `asm` build was faster on an Apple M5 Pro (2026-12-05), medians of key generation 25.39 ms to 7.06 ms, signing 22.12 ms to 7.13 ms, and verification 0.0857 ms to 0.0339 ms, with identical checksums. Those figures are for an older `zpq-sha2-160` revision (`b8e24e25`), not for the branch's current dependency.

We do better:

- This signer stays on `zpq-sha2-160` 0.2.0, the scheme named by the current drafts. Vizor's current build uses `zpq-blake2-160` 0.4.0-rc.1, which is a different scheme.
- The signing context (`ZCASH/PQ/OUT/{main,test,regtest}\x00\x01`) and the 42-byte body match the outputs draft.
- The count is durable before the signature exists. A missing count file does not restart at zero.
- The experimental code is off in a normal build and fails closed.

Adopted here:

- The 33-byte `tu` receiver, the ZIP commitment test, and `turegtest` for regtest.
- Refuse to sign when the count file is missing, and restore without decreasing.

Left for later, in this order:

1. Broadcast one transparent spend on a node that implements the draft. Vizor's tested Zakura revision is `cdec8bf6d721bdcaaba4d2c69acee42f5bfb2efa`. The regtest binary available here is zakurad 1.8.9 and has no PQ opcode.
2. A multi-key receive window, only if one account must publish many receivers. The outputs draft does not require HD scanning. This address is a pure function of one 40-byte key, so a cache of issued addresses cannot drift from the key.
3. The SHA-2 `asm` feature, after a run that shows identical public keys and signatures. Not enabled here.
4. Vizor's blake2 scheme, its database of issued receivers, and its vault screens. Those belong to a different scheme and a full wallet, not to this signer.

## Review

A pass over domain separation, the counter, and the encoding changed four things. A failed stat of the counter directory is an error, not a new key at zero. The count file carries its bitwise complement, and a flipped bit refuses to sign until restore. `reserve` and `restore_count` take one process lock, and the parent directory is synced after the first create. The hot wallet enforces the `1..=2^20` ceiling itself and runs sign and restore on one queue.

Left as they are: derivation labels, the three signing contexts, and the rule that deleting the whole directory looks like a new key. Feeding the wallet counter into the scheme's own one-time index would not match how `SigningKey::sign` chooses a leaf. A lock file was not added, because a crash would leave it behind. Two processes sharing one directory remain a race. The signature scheme is still research code.
