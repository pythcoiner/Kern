/* SHRINCS v0.2.0 hash-based signatures: key generation, signing on the
 * stateful and the stateless path, verification.
 *
 * A port of bdk_shrincs 0.1.0 restricted to the one stateful tree Kern uses,
 * an unbalanced tree (UXMSS) of depth 255: 256 stateful signatures, counters 0
 * to 255. Verification accepts a stateful signature from a tree of any shape.
 *
 * The library never allocates and holds no state but the compression
 * shrincs_set_compress() sets. The caller owns the state counter: signing
 * twice with the same counter lets anyone forge signatures.
 *
 * Every pointer argument must be valid, except where a comment says NULL is
 * accepted.
 */

#ifndef SHRINCS_H
#define SHRINCS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define SHRINCS_SEED_LEN 48
/* pk_seed, sl_root, sf_root */
#define SHRINCS_PUBKEY_LEN 48
#define SHRINCS_MSG_LEN 32
#define SHRINCS_OPT_RAND_LEN 16
#define SHRINCS_MAX_CONTEXT_LEN 255
/* counters 0 to SHRINCS_STATEFUL_COUNT - 1 select a stateful leaf */
#define SHRINCS_STATEFUL_COUNT 256
#define SHRINCS_STATEFUL_SIG_LEN_MIN 548
#define SHRINCS_STATEFUL_SIG_LEN_MAX 4619
#define SHRINCS_STATELESS_SIG_LEN 5777
#define SHRINCS_SIG_LEN_MAX SHRINCS_STATELESS_SIG_LEN
/* the first byte of every stateless signature */
#define SHRINCS_STATELESS_INDICATOR 255

typedef enum {
  SHRINCS_OK = 0,
  SHRINCS_ERR_CONTEXT_TOO_LONG,
  SHRINCS_ERR_COUNTER_EXHAUSTED, /* no stateful leaf left for the counter */
  SHRINCS_ERR_GRIND_EXHAUSTED,   /* no WOTS+C counter gives the constant sum */
  SHRINCS_ERR_BUFFER_TOO_SMALL
} shrincs_status;

/* Writes the public key of the key `seed` generates. The seed must come from
 * a secure random source, or be derived from one. */
void shrincs_keygen(const uint8_t seed[SHRINCS_SEED_LEN],
                    uint8_t pubkey[SHRINCS_PUBKEY_LEN]);

/* Signs `msg` on the stateful path with the leaf `counter` selects. `pubkey`
 * must be the one shrincs_keygen gives for `seed`; it is not recomputed.
 * Called with `sig` NULL, sets `*sig_len` to the signature length only. */
shrincs_status shrincs_sign_stateful(const uint8_t seed[SHRINCS_SEED_LEN],
                                     const uint8_t pubkey[SHRINCS_PUBKEY_LEN],
                                     uint64_t counter,
                                     const uint8_t msg[SHRINCS_MSG_LEN],
                                     const uint8_t *ctx, size_t ctx_len,
                                     uint8_t *sig, size_t sig_size,
                                     size_t *sig_len);

/* Signs `msg` on the stateless path. `opt_rand` (NULL accepted) hedges the
 * signature with fresh randomness; without it the signature is
 * deterministic. Called with `sig` NULL, sets `*sig_len` only. */
shrincs_status
shrincs_sign_stateless(const uint8_t seed[SHRINCS_SEED_LEN],
                       const uint8_t pubkey[SHRINCS_PUBKEY_LEN],
                       const uint8_t opt_rand[SHRINCS_OPT_RAND_LEN],
                       const uint8_t msg[SHRINCS_MSG_LEN], const uint8_t *ctx,
                       size_t ctx_len, uint8_t *sig, size_t sig_size,
                       size_t *sig_len);

/* Whether `sig` is a valid stateful or stateless signature on `msg` under
 * `pubkey` and the context used for signing. */
bool shrincs_verify(const uint8_t pubkey[SHRINCS_PUBKEY_LEN],
                    const uint8_t msg[SHRINCS_MSG_LEN], const uint8_t *ctx,
                    size_t ctx_len, const uint8_t *sig, size_t sig_len);

/* The length of a signature whose first byte is `indicator`. */
size_t shrincs_sig_len(uint8_t indicator);

/* A SHA-256 compression: `state`, eight words in host order, updated with the
 * 64-byte `block` */
typedef void (*shrincs_compress_fn)(uint32_t state[8], const uint8_t block[64]);

/* Hashes every block with `fn` from now on, such as a hardware accelerator,
 * NULL going back to the portable compression. `fn` must compute exactly what
 * SHA-256 does. Not thread-safe: set it around calls from one task. */
void shrincs_set_compress(shrincs_compress_fn fn);

#ifdef __cplusplus
}
#endif

#endif
