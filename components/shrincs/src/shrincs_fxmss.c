#include "shrincs_internal.h"

#include <string.h>

/* x >> s, zero once s reaches the integer width */
static uint64_t shr(uint64_t x, unsigned s) {
  return s < FXMSS_INDEX_BITS ? x >> s : 0;
}

/* In the unbalanced tree the nodes are the spine, index 0, and the leaves
 * hanging right of it, index 1. The spine ends with a leaf at height 0. */
void shrincs_uxmss_node(const shrincs_hasher *h,
                        const uint8_t sk_seed[NODE_LEN], uint64_t index,
                        uint8_t height, uint8_t out[NODE_LEN]) {
  if (index == 1 || height == FXMSS_HEIGHT - UXMSS_DEPTH) {
    shrincs_wots_c_pubkey_gen(h, sk_seed, height, index, out);
    return;
  }
  uint8_t adrs[ADRS_LEN];
  uint8_t right[NODE_LEN];
  shrincs_wots_c_pubkey_gen(h, sk_seed, FXMSS_HEIGHT - UXMSS_DEPTH, 0, out);
  for (unsigned hgt = FXMSS_HEIGHT - UXMSS_DEPTH + 1; hgt <= height; hgt++) {
    shrincs_wots_c_pubkey_gen(h, sk_seed, (uint8_t)(hgt - 1), 1, right);
    shrincs_adrs(adrs, (uint8_t)hgt, 0, SF_FXMSS_TREE, 0, 0, 0);
    shrincs_h2(h, adrs, out, right, out);
  }
}

bool shrincs_uxmss_sign(const shrincs_hasher *h, const uint8_t digest[32],
                        const uint8_t sk_seed[NODE_LEN], uint64_t leaf_index,
                        uint8_t leaf_height, uint8_t *sig) {
  unsigned leaf_depth = FXMSS_HEIGHT - leaf_height;
  if (!shrincs_wots_c_sign(h, digest, sk_seed, leaf_height, leaf_index, sig))
    return false;
  uint8_t *auth = sig + WOTS_C_SIG_LEN;
  for (unsigned level = 0; level < leaf_depth; level++)
    shrincs_uxmss_node(h, sk_seed, shr(leaf_index, level) ^ 1,
                       (uint8_t)(leaf_height + level), auth + level * NODE_LEN);
  return true;
}

bool shrincs_fxmss_pubkey_from_sig(const shrincs_hasher *h, uint64_t leaf_index,
                                   uint8_t leaf_height, const uint8_t *sig,
                                   const uint8_t digest[32],
                                   uint8_t out[NODE_LEN]) {
  unsigned leaf_depth = FXMSS_HEIGHT - leaf_height;
  if (!shrincs_wots_c_pubkey_from_sig(h, sig, digest, leaf_height, leaf_index,
                                      out))
    return false;
  const uint8_t *auth = sig + WOTS_C_SIG_LEN;
  for (unsigned level = 0; level < leaf_depth; level++) {
    uint64_t ancestor = shr(leaf_index, level);
    uint8_t adrs[ADRS_LEN];
    shrincs_adrs(adrs, (uint8_t)(leaf_height + level + 1), ancestor >> 1,
                 SF_FXMSS_TREE, 0, 0, 0);
    const uint8_t *sibling = auth + level * NODE_LEN;
    if (ancestor % 2 == 0)
      shrincs_h2(h, adrs, out, sibling, out);
    else
      shrincs_h2(h, adrs, sibling, out, out);
  }
  return true;
}
