# shrincs

A C99 implementation of [SHRINCS](https://github.com/SHRINCS/shrincs-bip) v0.2.0, the hash-based post-quantum signature scheme: key generation, signing on the stateful and the stateless path, verification.

It is a port of the Rust crate [bdk_shrincs 0.1.0](https://crates.io/crates/bdk_shrincs/0.1.0) (`cryptoquick/bdk-dev@90b0c78`, `crates/shrincs`), itself a transcription of the SHRINCS reference at `SHRINCS/shrincs-bip@4a01ad5`. Its output is byte for byte that of the crate.

The library does not allocate, holds no state but the compression `shrincs_set_compress` sets, and depends on nothing but the C library's `string.h`. SHA-256 is its own: the scheme hashes from a midstate, which libwally does not expose. Every block goes through one compression function, portable C unless `shrincs_set_compress` gives another, such as a hardware SHA-256.

## Scope

Signing supports one stateful tree, the one Kern uses: unbalanced (UXMSS) of depth 255, which the deterministic SHRINCS keys BIP (`bip-shrincs-keys.md` at `d262abd` on the `hashcover` branch of pythcoiner's bips) fixes for every key. It holds 256 stateful signatures, counters 0 to 255; signatures grow from 548 bytes at counter 0 to 4619 bytes at counters 254 and 255. Past counter 255 the stateful path refuses with `SHRINCS_ERR_COUNTER_EXHAUSTED`, where bdk_shrincs falls back to a stateless signature: the caller picks the path. Balanced trees (BXMSS) and other depths are not ported. Verification accepts a stateful signature from any tree.

## API

`include/shrincs.h` is the whole interface.

- `shrincs_keygen` computes the 48-byte public key, `pk_seed || sl_root || sf_root`, of a 48-byte seed.
- `shrincs_sign_stateful` signs a 32-byte message with the leaf a counter selects. The caller owns the counter and must never use one twice.
- `shrincs_sign_stateless` signs on the stateless path, deterministically unless given 16 bytes of `opt_rand`.
- `shrincs_verify` verifies either kind of signature.
- `shrincs_sig_len` gives the length of a signature from its first byte.
- `shrincs_set_compress` hashes every block with another SHA-256 compression, `NULL` going back to the portable one.

Both signing calls take the public key along with the seed, as bdk_shrincs's secret key carries the roots, and measure the signature when given no buffer. Every call takes the signing context: Kern signs with `"bitcoin/tapscript"`, the context of a signature in a P2MR leaf in that BIP.

```c
uint8_t pubkey[SHRINCS_PUBKEY_LEN];
uint8_t sig[SHRINCS_SIG_LEN_MAX];
size_t sig_len;
shrincs_keygen(seed, pubkey);
/* record that `counter` is used before signing with it */
if (shrincs_sign_stateful(seed, pubkey, counter, sighash, ctx, ctx_len, sig,
                          sizeof(sig), &sig_len) != SHRINCS_OK)
  return;
```

## Cost

The trees are computed leaf by leaf with a stack of one 16-byte node per height, never held whole: no operation needs more than about 2.3 KB of stack on x86-64. The signature buffer is the caller's.

Every operation is dominated by SHA-256 compressions. On the first vector key, `make bench` prints:

| Operation | Compressions |
|:--|--:|
| `shrincs_keygen` | 425983 |
| `shrincs_sign_stateful`, counter 0 | 133403 |
| `shrincs_sign_stateful`, counter 254 | 133178 |
| `shrincs_sign_stateless` | 1709023 |
| `shrincs_verify`, stateful, counter 0 | 257 |
| `shrincs_verify`, stateful, counter 254 | 511 |
| `shrincs_verify`, stateless | 1563 |

A stateful signature recomputes the 255 other leaves of the tree; the counts vary a little with the message.

On the ESP32-P4 at 360 MHz (wave_35, Kern's `CONFIG_KERN_SHRINCS_SELFTEST`), a compression takes about 16 us in portable C and about 4.5 us on the SHA accelerator, and about 0.9 s of a key generation is outside SHA-256:

| Operation | Portable | Accelerator |
|:--|--:|--:|
| `shrincs_keygen` | 7.06 s | 2.83 s |
| `shrincs_sign_stateful` | 2.21 s | 0.89 s |
| `shrincs_sign_stateless` | 28.6 s | 11.5 s |

## Tests

`make run` runs two programs; `make run DEBUG=1` runs them under ASan and UBSan.

- `test/test_vectors` checks `test/vectors/shrincs.json`: for three seeds, the public key, stateful signatures at counters 0, 1, 7, 63, 64, 200, 254 and 255, and stateless signatures, one with `opt_rand`, all under the context `"bitcoin/tapscript"`. Each is reproduced byte for byte, verifies, and fails to verify with a byte flipped, another message, another key, another context or another length.
- `test/test_api` covers measuring, every refusal, signature lengths, verification of malformed signatures, and the compression `shrincs_set_compress` sets.

The vectors were produced with bdk_shrincs 0.1.0, and skimp 0.3.1 verifies every one of them and derives the same public keys.
