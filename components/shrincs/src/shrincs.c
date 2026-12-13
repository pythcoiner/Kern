#include "shrincs_internal.h"

#include <string.h>

/* seed: sk_seed, sk_prf, pk_seed; public key: pk_seed, sl_root, sf_root */
#define SK_SEED(seed) (seed)
#define SK_PRF(seed) ((seed) + NODE_LEN)
#define SEED_PK_SEED(seed) ((seed) + 2 * NODE_LEN)
#define PK_SEED(pubkey) (pubkey)
#define SL_ROOT(pubkey) ((pubkey) + NODE_LEN)
#define SF_ROOT(pubkey) ((pubkey) + 2 * NODE_LEN)

/* The byte width of the leaf index of a stateful signature at `leaf_depth` */
static size_t leaf_index_len(unsigned leaf_depth) {
  unsigned bits = leaf_depth < FXMSS_INDEX_BITS ? leaf_depth : FXMSS_INDEX_BITS;
  return (bits + 7) / 8;
}

size_t shrincs_sig_len(uint8_t indicator) {
  if (indicator == SHRINCS_STATELESS_INDICATOR)
    return SHRINCS_STATELESS_SIG_LEN;
  unsigned leaf_depth = FXMSS_HEIGHT - indicator;
  return 1 + NODE_LEN + leaf_index_len(leaf_depth) + WOTS_C_SIG_LEN +
         leaf_depth * NODE_LEN;
}

void shrincs_keygen(const uint8_t seed[SHRINCS_SEED_LEN],
                    uint8_t pubkey[SHRINCS_PUBKEY_LEN]) {
  shrincs_hasher h;
  shrincs_hasher_init(&h, SEED_PK_SEED(seed));
  memcpy(pubkey, SEED_PK_SEED(seed), NODE_LEN);
  shrincs_xmss_root(&h, SK_SEED(seed), SPHX_LAYER_COUNT - 1, 0,
                    SL_ROOT(pubkey));
  shrincs_uxmss_node(&h, SK_SEED(seed), 0, FXMSS_HEIGHT, SF_ROOT(pubkey));
}

/* The leaf `counter` selects in the unbalanced tree: the right children of the
 * spine from the top, then the bottom of the spine */
static bool leaf_position(uint64_t counter, uint64_t *index, uint8_t *height) {
  if (counter < UXMSS_DEPTH) {
    *index = 1;
    *height = (uint8_t)(FXMSS_HEIGHT - 1 - counter);
    return true;
  }
  if (counter == UXMSS_DEPTH) {
    *index = 0;
    *height = FXMSS_HEIGHT - UXMSS_DEPTH;
    return true;
  }
  return false;
}

static shrincs_status check_output(size_t needed, const uint8_t *sig,
                                   size_t sig_size, size_t *sig_len) {
  *sig_len = needed;
  if (sig && sig_size < needed)
    return SHRINCS_ERR_BUFFER_TOO_SMALL;
  return SHRINCS_OK;
}

shrincs_status shrincs_sign_stateful(const uint8_t seed[SHRINCS_SEED_LEN],
                                     const uint8_t pubkey[SHRINCS_PUBKEY_LEN],
                                     uint64_t counter,
                                     const uint8_t msg[SHRINCS_MSG_LEN],
                                     const uint8_t *ctx, size_t ctx_len,
                                     uint8_t *sig, size_t sig_size,
                                     size_t *sig_len) {
  uint64_t leaf_index;
  uint8_t leaf_height;
  if (ctx_len > SHRINCS_MAX_CONTEXT_LEN)
    return SHRINCS_ERR_CONTEXT_TOO_LONG;
  if (!leaf_position(counter, &leaf_index, &leaf_height))
    return SHRINCS_ERR_COUNTER_EXHAUSTED;
  shrincs_status status =
      check_output(shrincs_sig_len(leaf_height), sig, sig_size, sig_len);
  if (status != SHRINCS_OK || !sig)
    return status;

  const shrincs_bound m = {ctx, ctx_len, SL_ROOT(pubkey), msg};
  uint8_t digest[32];
  size_t index_len = leaf_index_len(FXMSS_HEIGHT - leaf_height);
  shrincs_hasher h;
  shrincs_hasher_init(&h, PK_SEED(pubkey));
  sig[0] = leaf_height;
  shrincs_prf_msg_sf(SK_PRF(seed), PK_SEED(pubkey), leaf_height, leaf_index, &m,
                     sig + 1);
  shrincs_h_msg_sf(sig + 1, PK_SEED(pubkey), SF_ROOT(pubkey), leaf_height,
                   leaf_index, &m, digest);
  for (size_t i = 0; i < index_len; i++)
    sig[1 + NODE_LEN + i] = (uint8_t)(leaf_index >> (8 * (index_len - 1 - i)));
  if (!shrincs_uxmss_sign(&h, digest, SK_SEED(seed), leaf_index, leaf_height,
                          sig + 1 + NODE_LEN + index_len))
    return SHRINCS_ERR_GRIND_EXHAUSTED;
  return SHRINCS_OK;
}

shrincs_status
shrincs_sign_stateless(const uint8_t seed[SHRINCS_SEED_LEN],
                       const uint8_t pubkey[SHRINCS_PUBKEY_LEN],
                       const uint8_t opt_rand[SHRINCS_OPT_RAND_LEN],
                       const uint8_t msg[SHRINCS_MSG_LEN], const uint8_t *ctx,
                       size_t ctx_len, uint8_t *sig, size_t sig_size,
                       size_t *sig_len) {
  if (ctx_len > SHRINCS_MAX_CONTEXT_LEN)
    return SHRINCS_ERR_CONTEXT_TOO_LONG;
  shrincs_status status =
      check_output(SHRINCS_STATELESS_SIG_LEN, sig, sig_size, sig_len);
  if (status != SHRINCS_OK || !sig)
    return status;

  /* stateless signatures are bound to the stateful root */
  const shrincs_bound m = {ctx, ctx_len, SF_ROOT(pubkey), msg};
  shrincs_hasher h;
  shrincs_hasher_init(&h, PK_SEED(pubkey));
  sig[0] = SHRINCS_STATELESS_INDICATOR;
  shrincs_slh_dsa_sign(&h, &m, SK_SEED(seed), SK_PRF(seed), SL_ROOT(pubkey),
                       opt_rand ? opt_rand : PK_SEED(pubkey), sig + 1);
  return SHRINCS_OK;
}

static bool verify_stateful(const shrincs_hasher *h, const uint8_t *pubkey,
                            const shrincs_bound *m, const uint8_t *sig,
                            size_t sig_len) {
  if (sig_len < SHRINCS_STATEFUL_SIG_LEN_MIN ||
      sig_len > SHRINCS_STATEFUL_SIG_LEN_MAX)
    return false;
  uint8_t leaf_height = sig[0];
  unsigned leaf_depth = FXMSS_HEIGHT - leaf_height;
  size_t index_len = leaf_index_len(leaf_depth);
  uint64_t leaf_index = 0;
  for (size_t i = 0; i < index_len; i++)
    leaf_index = leaf_index << 8 | sig[1 + NODE_LEN + i];
  if (leaf_depth < FXMSS_INDEX_BITS && leaf_index >= (uint64_t)1 << leaf_depth)
    return false;
  if (sig_len !=
      1 + NODE_LEN + index_len + WOTS_C_SIG_LEN + leaf_depth * NODE_LEN)
    return false;

  uint8_t digest[32];
  uint8_t root[NODE_LEN];
  shrincs_h_msg_sf(sig + 1, PK_SEED(pubkey), SF_ROOT(pubkey), leaf_height,
                   leaf_index, m, digest);
  return shrincs_fxmss_pubkey_from_sig(h, leaf_index, leaf_height,
                                       sig + 1 + NODE_LEN + index_len, digest,
                                       root) &&
         memcmp(root, SF_ROOT(pubkey), NODE_LEN) == 0;
}

bool shrincs_verify(const uint8_t pubkey[SHRINCS_PUBKEY_LEN],
                    const uint8_t msg[SHRINCS_MSG_LEN], const uint8_t *ctx,
                    size_t ctx_len, const uint8_t *sig, size_t sig_len) {
  if (ctx_len > SHRINCS_MAX_CONTEXT_LEN || sig_len == 0)
    return false;
  shrincs_hasher h;
  shrincs_hasher_init(&h, PK_SEED(pubkey));
  if (sig[0] == SHRINCS_STATELESS_INDICATOR) {
    const shrincs_bound m = {ctx, ctx_len, SF_ROOT(pubkey), msg};
    return sig_len == SHRINCS_STATELESS_SIG_LEN &&
           shrincs_slh_dsa_verify(&h, &m, sig + 1, SL_ROOT(pubkey));
  }
  const shrincs_bound m = {ctx, ctx_len, SL_ROOT(pubkey), msg};
  return verify_stateful(&h, pubkey, &m, sig, sig_len);
}
