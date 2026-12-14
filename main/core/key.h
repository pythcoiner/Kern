#ifndef KEY_H
#define KEY_H

#include "../utils/attributes.h"
#include "shrincs.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <wally_bip32.h>

#define KEY_MAX_DERIVATION_DEPTH 10
/* A SHRINCS derivation node: its key k, then its chain code c */
#define KEY_SHRINCS_NODE_LEN 64
/* The SHRINCS state identities of a mnemonic and of a seed */
#define KEY_SHRINCS_ID_LEN 7
/* The ECDH secret and the key of a SHRINCS state migration */
#define KEY_SHRINCS_ECDH_SECRET_LEN 32
#define KEY_SHRINCS_MIGRATION_KEY_LEN 32

KERN_WARN_UNUSED_RESULT bool key_is_loaded(void);
/* Owned mnemonic/private-key allocations require internal RAM on firmware.
 * False includes internal-memory exhaustion; no PSRAM fallback is attempted. */
KERN_WARN_UNUSED_RESULT bool key_load_from_mnemonic(const char *mnemonic,
                                                    const char *passphrase,
                                                    bool is_testnet);
void key_unload(void);
/* Switch the loaded key between mainnet and testnet. */
KERN_WARN_UNUSED_RESULT bool key_set_network(bool is_testnet);

/* Caller-provided buffer of BIP32_KEY_FINGERPRINT_LEN (4) bytes. */
KERN_WARN_UNUSED_RESULT bool
key_get_fingerprint(unsigned char *fingerprint_out);
/* Caller-provided buffer of BIP32_KEY_FINGERPRINT_LEN*2 + 1 (9) bytes. */
KERN_WARN_UNUSED_RESULT bool key_get_fingerprint_hex(char *hex_out);
KERN_WARN_UNUSED_RESULT bool key_mnemonic_fingerprint_hex(const char *mnemonic,
                                                          char *hex_out);
/* Pass NULL for no passphrase. */
KERN_WARN_UNUSED_RESULT bool
key_mnemonic_passphrase_fingerprint_hex(const char *mnemonic,
                                        const char *passphrase, char *hex_out);

/* On success, *xpub_out is heap-allocated and must be freed by the caller
 * with wally_free_string(). Public-only -- safe to log. */
KERN_WARN_UNUSED_RESULT bool key_get_xpub(const char *path, char **xpub_out);
KERN_WARN_UNUSED_RESULT bool key_get_xpub_components(const uint32_t *path,
                                                     size_t path_depth,
                                                     char **xpub_out);
KERN_WARN_UNUSED_RESULT bool key_get_master_xpub(char **xpub_out);

/* On success, *mnemonic_out is a heap-allocated copy of the active mnemonic.
 * SENSITIVE: caller must wipe and free with SECURE_FREE_STRING(). */
KERN_WARN_UNUSED_RESULT bool key_get_mnemonic(char **mnemonic_out);

/* On success, *words_out is a heap-allocated array of *word_count_out
 * strdup'd words. SENSITIVE: caller must SECURE_FREE_STRING() each word, then
 * free() the array. */
KERN_WARN_UNUSED_RESULT bool key_get_mnemonic_words(char ***words_out,
                                                    size_t *word_count_out);

/* On success, *key_out is a wally-allocated ext_key holding the derived
 * PRIVATE key material. Caller must free with bip32_key_free(), which
 * zeroizes the private bytes before releasing the allocation. */
KERN_WARN_UNUSED_RESULT bool key_get_derived_key(const char *path,
                                                 struct ext_key **key_out);
KERN_WARN_UNUSED_RESULT bool
key_get_derived_key_components(const uint32_t *path, size_t path_depth,
                               struct ext_key **key_out);
/* key_get_derived_key_components() for a key to sign with. Under m/352' only
 * the BIP352 spend key, m/352'/coin'/0'/0'/x on the loaded network, signs:
 * the scan key leaves the device, so a coordinator holding it could pass it
 * off as one of ours in a wallet it spends alone. Free with bip32_key_free().
 */
KERN_WARN_UNUSED_RESULT bool key_get_signing_key(const uint32_t *path,
                                                 size_t path_depth,
                                                 struct ext_key **key_out);
/* The key at `path` with its private part removed, for deriving unhardened
 * children publicly. Free with bip32_key_free(). */
KERN_WARN_UNUSED_RESULT bool
key_get_public_key_components(const uint32_t *path, size_t path_depth,
                              struct ext_key **key_out);

/* BIP-85 BIP39 child mnemonic of `master` (12, 18 or 24 words, English).
 * SENSITIVE: free *mnemonic_out with wally_free_string(). */
KERN_WARN_UNUSED_RESULT bool key_bip85_mnemonic(const struct ext_key *master,
                                                uint32_t num_words,
                                                uint32_t index,
                                                char **mnemonic_out);
/* Same, for the loaded key. */
KERN_WARN_UNUSED_RESULT bool
key_get_bip85_mnemonic(uint32_t num_words, uint32_t index, char **mnemonic_out);

/* SHRINCS keys of the deterministic SHRINCS keys BIP (bip-shrincs-keys.md at
 * d262abd, hashcover branch of pythcoiner's bips), derived from the BIP-39
 * seed by HMAC-SHA512 only. */
/* The root node of `bip39_seed`. SENSITIVE: wipe root_out. */
KERN_WARN_UNUSED_RESULT bool
key_shrincs_root(const unsigned char *bip39_seed, size_t bip39_seed_len,
                 unsigned char root_out[KEY_SHRINCS_NODE_LEN]);
/* The node at `path` under `root`. Every index derives the same way, hardened
 * ones only differ in value. SENSITIVE: wipe node_out. */
KERN_WARN_UNUSED_RESULT bool
key_shrincs_node(const unsigned char root[KEY_SHRINCS_NODE_LEN],
                 const uint32_t *path, size_t path_depth,
                 unsigned char node_out[KEY_SHRINCS_NODE_LEN]);
/* The SHRINCS key generation seed of `node`. SENSITIVE: wipe seed_out. */
KERN_WARN_UNUSED_RESULT bool
key_shrincs_keygen_seed(const unsigned char node[KEY_SHRINCS_NODE_LEN],
                        unsigned char seed_out[SHRINCS_SEED_LEN]);
/* The SHRINCS key generation seed at `path` of the loaded mnemonic.
 * SENSITIVE: wipe seed_out. False when no mnemonic is loaded. */
KERN_WARN_UNUSED_RESULT bool
key_get_shrincs_seed(const uint32_t *path, size_t path_depth,
                     unsigned char seed_out[SHRINCS_SEED_LEN]);
/* The SHRINCS public key at `path` of the loaded mnemonic, on the unbalanced
 * tree of depth 255. Runs the whole SHRINCS key generation, once per path
 * while the mnemonic stays loaded for the last 16 paths. False when no
 * mnemonic is loaded. */
KERN_WARN_UNUSED_RESULT bool
key_get_shrincs_public_key(const uint32_t *path, size_t path_depth,
                           unsigned char pubkey_out[SHRINCS_PUBKEY_LEN]);
/* Whether key_get_shrincs_public_key() gives the key at `path` without a
 * key generation */
KERN_WARN_UNUSED_RESULT bool key_shrincs_public_key_cached(const uint32_t *path,
                                                           size_t path_depth);
/* The first 7 bytes of SHA-256("kern/shrincs/mnemonic" || BIP-39 entropy) of
 * the loaded mnemonic: one identity for every passphrase. False when no
 * mnemonic is loaded. */
KERN_WARN_UNUSED_RESULT bool
key_get_shrincs_mnemonic_id(unsigned char id_out[KEY_SHRINCS_ID_LEN]);
/* The first 7 bytes of SHA-256("kern/shrincs/seed" || SHRINCS root) of the
 * loaded seed: one identity per passphrase. False when no mnemonic is
 * loaded. */
KERN_WARN_UNUSED_RESULT bool
key_get_shrincs_seed_id(unsigned char id_out[KEY_SHRINCS_ID_LEN]);
/* The AES-256 key of a SHRINCS state migration: HMAC-SHA256 keyed with
 * SHA-256("kern/shrincs/migrate" || BIP-39 entropy) of the loaded mnemonic, of
 * `ecdh_secret`. False when no mnemonic is loaded. */
KERN_WARN_UNUSED_RESULT bool key_shrincs_migration_key(
    const unsigned char ecdh_secret[KEY_SHRINCS_ECDH_SECRET_LEN],
    unsigned char key_out[KEY_SHRINCS_MIGRATION_KEY_LEN]);

#endif // KEY_H
