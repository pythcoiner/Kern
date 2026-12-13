#include "shrincs_internal.h"

#include <string.h>

/* PRF address word 1 of the WOTS+C chains: the tree shape bit (0, unbalanced)
 * at bit 24, the tree depth at bit 16 */
#define WOTS_C_PRF_W1 ((uint32_t)UXMSS_DEPTH << 16)

/* Iterates a hash chain from `start` to `stop`; `adrs` is the chain's hash
 * address, whose hash index word is overwritten at every step. */
static void chain_iter(const shrincs_hasher *h, uint8_t node[NODE_LEN],
                       uint32_t start, uint32_t stop, uint8_t adrs[ADRS_LEN]) {
  for (uint32_t j = start; j < stop; j++) {
    shrincs_adrs_set_word3(adrs, j);
    shrincs_th(h, adrs, node, NODE_LEN, node);
  }
}

static void wots_tw_message_to_indexes(const uint8_t message[NODE_LEN],
                                       uint32_t indexes[WOTS_TW_CHAIN_COUNT]) {
  shrincs_base_2b(message, NODE_LEN, CHAIN_BITS, indexes, WOTS_TW_CHAIN_COUNT1);
  uint32_t checksum = WOTS_TW_CHAIN_COUNT1 * CHAIN_MAX;
  for (int i = 0; i < WOTS_TW_CHAIN_COUNT1; i++)
    checksum -= indexes[i];
  for (int i = 0; i < WOTS_TW_CHAIN_COUNT2; i++)
    indexes[WOTS_TW_CHAIN_COUNT - 1 - i] =
        (checksum >> (CHAIN_BITS * i)) & CHAIN_MAX;
}

/* The node at position `index` of chain `chain`, started from its secret */
static void wots_tw_chain(const shrincs_hasher *h,
                          const uint8_t sk_seed[NODE_LEN], uint8_t layer,
                          uint64_t tree, uint32_t keypair, uint32_t chain,
                          uint32_t index, uint8_t out[NODE_LEN]) {
  uint8_t adrs[ADRS_LEN];
  shrincs_adrs(adrs, layer, tree, SL_WOTS_TW_PRF, keypair, chain, 0);
  shrincs_th(h, adrs, sk_seed, NODE_LEN, out);
  shrincs_adrs(adrs, layer, tree, SL_WOTS_TW_HASH, keypair, chain, 0);
  chain_iter(h, out, 0, index, adrs);
}

void shrincs_wots_tw_pubkey_gen(const shrincs_hasher *h,
                                const uint8_t sk_seed[NODE_LEN], uint8_t layer,
                                uint64_t tree, uint32_t keypair,
                                uint8_t out[NODE_LEN]) {
  uint8_t adrs[ADRS_LEN];
  shrincs_sha256 pk;
  shrincs_adrs(adrs, layer, tree, SL_WOTS_TW_PK, keypair, 0, 0);
  shrincs_th_begin(h, &pk, adrs);
  for (uint32_t i = 0; i < WOTS_TW_CHAIN_COUNT; i++) {
    uint8_t tip[NODE_LEN];
    wots_tw_chain(h, sk_seed, layer, tree, keypair, i, CHAIN_MAX, tip);
    shrincs_sha256_update(&pk, tip, NODE_LEN);
  }
  shrincs_th_end(&pk, out);
}

void shrincs_wots_tw_sign(const shrincs_hasher *h,
                          const uint8_t message[NODE_LEN],
                          const uint8_t sk_seed[NODE_LEN], uint8_t layer,
                          uint64_t tree, uint32_t keypair,
                          uint8_t sig[WOTS_TW_SIG_LEN]) {
  uint32_t indexes[WOTS_TW_CHAIN_COUNT];
  wots_tw_message_to_indexes(message, indexes);
  for (uint32_t i = 0; i < WOTS_TW_CHAIN_COUNT; i++)
    wots_tw_chain(h, sk_seed, layer, tree, keypair, i, indexes[i],
                  sig + i * NODE_LEN);
}

void shrincs_wots_tw_pubkey_from_sig(const shrincs_hasher *h,
                                     const uint8_t sig[WOTS_TW_SIG_LEN],
                                     const uint8_t message[NODE_LEN],
                                     uint8_t layer, uint64_t tree,
                                     uint32_t keypair, uint8_t out[NODE_LEN]) {
  uint32_t indexes[WOTS_TW_CHAIN_COUNT];
  uint8_t adrs[ADRS_LEN];
  shrincs_sha256 pk;
  wots_tw_message_to_indexes(message, indexes);
  shrincs_adrs(adrs, layer, tree, SL_WOTS_TW_PK, keypair, 0, 0);
  shrincs_th_begin(h, &pk, adrs);
  for (uint32_t i = 0; i < WOTS_TW_CHAIN_COUNT; i++) {
    uint8_t tip[NODE_LEN];
    memcpy(tip, sig + i * NODE_LEN, NODE_LEN);
    shrincs_adrs(adrs, layer, tree, SL_WOTS_TW_HASH, keypair, i, 0);
    chain_iter(h, tip, indexes[i], CHAIN_MAX, adrs);
    shrincs_sha256_update(&pk, tip, NODE_LEN);
  }
  shrincs_th_end(&pk, out);
}

/* The index set `counter` gives, or false if it is not constant-sum */
static bool wots_c_map_digest(const shrincs_hasher *h, const uint8_t digest[32],
                              uint8_t height, uint64_t index, uint16_t counter,
                              uint32_t indexes[WOTS_C_CHAIN_COUNT]) {
  uint8_t adrs[ADRS_LEN];
  uint8_t hashed[NODE_LEN];
  shrincs_adrs(adrs, height, index, SF_WOTS_C_GRIND, 0, 0, 0);
  shrincs_h_grind(h, adrs, digest, counter, hashed);
  shrincs_base_2b(hashed, NODE_LEN, CHAIN_BITS, indexes, WOTS_C_CHAIN_COUNT);
  uint32_t sum = 0;
  for (int i = 0; i < WOTS_C_CHAIN_COUNT; i++)
    sum += indexes[i];
  return sum == WOTS_C_CONSTANT_SUM;
}

static void wots_c_chain(const shrincs_hasher *h,
                         const uint8_t sk_seed[NODE_LEN], uint8_t height,
                         uint64_t index, uint32_t chain, uint32_t stop,
                         uint8_t out[NODE_LEN]) {
  uint8_t adrs[ADRS_LEN];
  shrincs_adrs(adrs, height, index, SF_WOTS_C_PRF, WOTS_C_PRF_W1, chain, 0);
  shrincs_th(h, adrs, sk_seed, NODE_LEN, out);
  shrincs_adrs(adrs, height, index, SF_WOTS_C_HASH, 0, chain, 0);
  chain_iter(h, out, 0, stop, adrs);
}

void shrincs_wots_c_pubkey_gen(const shrincs_hasher *h,
                               const uint8_t sk_seed[NODE_LEN], uint8_t height,
                               uint64_t index, uint8_t out[NODE_LEN]) {
  uint8_t adrs[ADRS_LEN];
  shrincs_sha256 pk;
  shrincs_adrs(adrs, height, index, SF_WOTS_C_PK, 0, 0, 0);
  shrincs_th_begin(h, &pk, adrs);
  for (uint32_t i = 0; i < WOTS_C_CHAIN_COUNT; i++) {
    uint8_t tip[NODE_LEN];
    wots_c_chain(h, sk_seed, height, index, i, CHAIN_MAX, tip);
    shrincs_sha256_update(&pk, tip, NODE_LEN);
  }
  shrincs_th_end(&pk, out);
}

bool shrincs_wots_c_sign(const shrincs_hasher *h, const uint8_t digest[32],
                         const uint8_t sk_seed[NODE_LEN], uint8_t height,
                         uint64_t index, uint8_t sig[WOTS_C_SIG_LEN]) {
  uint32_t indexes[WOTS_C_CHAIN_COUNT];
  uint32_t counter = 0;
  while (
      !wots_c_map_digest(h, digest, height, index, (uint16_t)counter, indexes))
    if (++counter > UINT16_MAX)
      return false;
  sig[0] = (uint8_t)(counter >> 8);
  sig[1] = (uint8_t)counter;
  for (uint32_t i = 0; i < WOTS_C_CHAIN_COUNT; i++)
    wots_c_chain(h, sk_seed, height, index, i, indexes[i],
                 sig + 2 + i * NODE_LEN);
  return true;
}

bool shrincs_wots_c_pubkey_from_sig(const shrincs_hasher *h,
                                    const uint8_t sig[WOTS_C_SIG_LEN],
                                    const uint8_t digest[32], uint8_t height,
                                    uint64_t index, uint8_t out[NODE_LEN]) {
  uint32_t indexes[WOTS_C_CHAIN_COUNT];
  uint16_t counter = (uint16_t)(sig[0] << 8 | sig[1]);
  if (!wots_c_map_digest(h, digest, height, index, counter, indexes))
    return false;
  uint8_t adrs[ADRS_LEN];
  shrincs_sha256 pk;
  shrincs_adrs(adrs, height, index, SF_WOTS_C_PK, 0, 0, 0);
  shrincs_th_begin(h, &pk, adrs);
  for (uint32_t i = 0; i < WOTS_C_CHAIN_COUNT; i++) {
    uint8_t tip[NODE_LEN];
    memcpy(tip, sig + 2 + i * NODE_LEN, NODE_LEN);
    shrincs_adrs(adrs, height, index, SF_WOTS_C_HASH, 0, i, 0);
    chain_iter(h, tip, indexes[i], CHAIN_MAX, adrs);
    shrincs_sha256_update(&pk, tip, NODE_LEN);
  }
  shrincs_th_end(&pk, out);
  return true;
}
