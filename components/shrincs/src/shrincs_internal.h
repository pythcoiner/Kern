#ifndef SHRINCS_INTERNAL_H
#define SHRINCS_INTERNAL_H

#include "shrincs.h"

#define NODE_LEN 16
#define ADRS_LEN 22

/* The maximum leaf depth of a stateful tree, also the height of its root */
#define FXMSS_HEIGHT 255
#define FXMSS_INDEX_BITS 64
/* Kern's stateful tree: unbalanced, depth 255 */
#define UXMSS_DEPTH 255

#define CHAIN_BITS 4
#define CHAIN_MAX 15
#define WOTS_TW_CHAIN_COUNT1 32
#define WOTS_TW_CHAIN_COUNT2 3
#define WOTS_TW_CHAIN_COUNT (WOTS_TW_CHAIN_COUNT1 + WOTS_TW_CHAIN_COUNT2)
#define WOTS_TW_SIG_LEN (WOTS_TW_CHAIN_COUNT * NODE_LEN)
#define WOTS_C_CHAIN_COUNT 32
#define WOTS_C_CONSTANT_SUM 240
/* a 2-byte grinding counter, then the chain nodes */
#define WOTS_C_SIG_LEN (2 + WOTS_C_CHAIN_COUNT * NODE_LEN)

#define SPHX_LAYER_COUNT 5
#define SPHX_XMSS_HEIGHT 9
#define SPHX_FORS_HEIGHT 13
#define SPHX_FORS_COUNT 10
#define SPHX_XMSS_SIG_LEN (WOTS_TW_SIG_LEN + NODE_LEN * SPHX_XMSS_HEIGHT)
#define FORS_DIGEST_LEN 17
#define FORS_SIG_LEN (NODE_LEN * SPHX_FORS_COUNT * (SPHX_FORS_HEIGHT + 1))
#define SPHX_TREE_INDEX_BITS (SPHX_XMSS_HEIGHT * (SPHX_LAYER_COUNT - 1))
#define SPHX_DIGEST_TREE_INDEX_LEN 5
#define SPHX_SIG_LEN                                                           \
  (NODE_LEN + FORS_SIG_LEN + SPHX_LAYER_COUNT * SPHX_XMSS_SIG_LEN)

/* ADRS type flags */
enum {
  SL_WOTS_TW_HASH = 0,
  SL_WOTS_TW_PK = 1,
  SL_XMSS_TREE = 2,
  SL_FORS_TREE = 3,
  SL_FORS_ROOTS = 4,
  SL_WOTS_TW_PRF = 5,
  SL_FORS_PRF = 6,
  SF_WOTS_C_HASH = 16,
  SF_WOTS_C_PK = 17,
  SF_FXMSS_TREE = 18,
  SF_WOTS_C_PRF = 21,
  SF_WOTS_C_GRIND = 22
};

typedef struct {
  uint32_t state[8];
  uint8_t buf[64];
  size_t buf_len;
  uint64_t total;
} shrincs_sha256;

#ifdef SHRINCS_COUNT_COMPRESSIONS
extern unsigned long shrincs_compressions;
#endif

/* The SHA-256 compression function, the only place blocks are hashed */
void shrincs_sha256_compress(uint32_t state[8], const uint8_t block[64]);
void shrincs_sha256_init(shrincs_sha256 *s);
void shrincs_sha256_update(shrincs_sha256 *s, const uint8_t *data, size_t len);
void shrincs_sha256_final(shrincs_sha256 *s, uint8_t out[32]);
void shrincs_wipe(void *ptr, size_t len);

/* Hashing context for one public seed: the midstate after `pk_seed` padded to
 * one block, so a tweakable hash on a short input costs one compression. */
typedef struct {
  const uint8_t *pk_seed;
  uint32_t midstate[8];
} shrincs_hasher;

/* The message a signature binds: {0, ctx_len}, ctx, the other root, msg */
typedef struct {
  const uint8_t *ctx;
  size_t ctx_len;
  const uint8_t *root;
  const uint8_t *msg;
} shrincs_bound;

void shrincs_adrs(uint8_t adrs[ADRS_LEN], uint8_t height, uint64_t index,
                  uint8_t type, uint32_t w1, uint32_t w2, uint32_t w3);
void shrincs_adrs_set_word3(uint8_t adrs[ADRS_LEN], uint32_t w3);

void shrincs_hasher_init(shrincs_hasher *h, const uint8_t pk_seed[NODE_LEN]);
/* A tweakable hash whose input is streamed between begin and end */
void shrincs_th_begin(const shrincs_hasher *h, shrincs_sha256 *s,
                      const uint8_t adrs[ADRS_LEN]);
void shrincs_th_end(shrincs_sha256 *s, uint8_t out[NODE_LEN]);
void shrincs_th(const shrincs_hasher *h, const uint8_t adrs[ADRS_LEN],
                const uint8_t *m, size_t len, uint8_t out[NODE_LEN]);
void shrincs_h2(const shrincs_hasher *h, const uint8_t adrs[ADRS_LEN],
                const uint8_t left[NODE_LEN], const uint8_t right[NODE_LEN],
                uint8_t out[NODE_LEN]);
void shrincs_h_grind(const shrincs_hasher *h, const uint8_t adrs[ADRS_LEN],
                     const uint8_t digest[32], uint16_t counter,
                     uint8_t out[NODE_LEN]);

void shrincs_h_msg_sl(const uint8_t r[NODE_LEN],
                      const uint8_t pk_seed[NODE_LEN],
                      const uint8_t sl_root[NODE_LEN], const shrincs_bound *m,
                      uint8_t out[32]);
void shrincs_h_msg_sf(const uint8_t r[NODE_LEN],
                      const uint8_t pk_seed[NODE_LEN],
                      const uint8_t sf_root[NODE_LEN], uint8_t leaf_height,
                      uint64_t leaf_index, const shrincs_bound *m,
                      uint8_t out[32]);
void shrincs_prf_msg_sl(const uint8_t sk_prf[NODE_LEN],
                        const uint8_t opt_rand[NODE_LEN],
                        const shrincs_bound *m, uint8_t out[NODE_LEN]);
void shrincs_prf_msg_sf(const uint8_t sk_prf[NODE_LEN],
                        const uint8_t pk_seed[NODE_LEN], uint8_t leaf_height,
                        uint64_t leaf_index, const shrincs_bound *m,
                        uint8_t out[NODE_LEN]);

/* Splits `x` into `out_len` groups of `b` bits, big-endian, missing trailing
 * bits read as zero. `b` is at most 24. */
void shrincs_base_2b(const uint8_t *x, size_t x_len, unsigned b, uint32_t *out,
                     size_t out_len);

void shrincs_wots_tw_pubkey_gen(const shrincs_hasher *h,
                                const uint8_t sk_seed[NODE_LEN], uint8_t layer,
                                uint64_t tree, uint32_t keypair,
                                uint8_t out[NODE_LEN]);
void shrincs_wots_tw_sign(const shrincs_hasher *h,
                          const uint8_t message[NODE_LEN],
                          const uint8_t sk_seed[NODE_LEN], uint8_t layer,
                          uint64_t tree, uint32_t keypair,
                          uint8_t sig[WOTS_TW_SIG_LEN]);
void shrincs_wots_tw_pubkey_from_sig(const shrincs_hasher *h,
                                     const uint8_t sig[WOTS_TW_SIG_LEN],
                                     const uint8_t message[NODE_LEN],
                                     uint8_t layer, uint64_t tree,
                                     uint32_t keypair, uint8_t out[NODE_LEN]);
void shrincs_wots_c_pubkey_gen(const shrincs_hasher *h,
                               const uint8_t sk_seed[NODE_LEN], uint8_t height,
                               uint64_t index, uint8_t out[NODE_LEN]);
bool shrincs_wots_c_sign(const shrincs_hasher *h, const uint8_t digest[32],
                         const uint8_t sk_seed[NODE_LEN], uint8_t height,
                         uint64_t index, uint8_t sig[WOTS_C_SIG_LEN]);
bool shrincs_wots_c_pubkey_from_sig(const shrincs_hasher *h,
                                    const uint8_t sig[WOTS_C_SIG_LEN],
                                    const uint8_t digest[32], uint8_t height,
                                    uint64_t index, uint8_t out[NODE_LEN]);

void shrincs_uxmss_node(const shrincs_hasher *h,
                        const uint8_t sk_seed[NODE_LEN], uint64_t index,
                        uint8_t height, uint8_t out[NODE_LEN]);
bool shrincs_uxmss_sign(const shrincs_hasher *h, const uint8_t digest[32],
                        const uint8_t sk_seed[NODE_LEN], uint64_t leaf_index,
                        uint8_t leaf_height, uint8_t *sig);
/* `sig` holds a WOTS+C signature then FXMSS_HEIGHT - leaf_height nodes */
bool shrincs_fxmss_pubkey_from_sig(const shrincs_hasher *h, uint64_t leaf_index,
                                   uint8_t leaf_height, const uint8_t *sig,
                                   const uint8_t digest[32],
                                   uint8_t out[NODE_LEN]);

void shrincs_xmss_root(const shrincs_hasher *h, const uint8_t sk_seed[NODE_LEN],
                       uint8_t layer, uint64_t tree, uint8_t out[NODE_LEN]);
void shrincs_slh_dsa_sign(const shrincs_hasher *h, const shrincs_bound *m,
                          const uint8_t sk_seed[NODE_LEN],
                          const uint8_t sk_prf[NODE_LEN],
                          const uint8_t sl_root[NODE_LEN],
                          const uint8_t opt_rand[NODE_LEN],
                          uint8_t sig[SPHX_SIG_LEN]);
bool shrincs_slh_dsa_verify(const shrincs_hasher *h, const shrincs_bound *m,
                            const uint8_t sig[SPHX_SIG_LEN],
                            const uint8_t sl_root[NODE_LEN]);

#endif
