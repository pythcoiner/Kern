#include "shrincs_internal.h"

#include <string.h>

#define XMSS_LEAVES (1u << SPHX_XMSS_HEIGHT)
#define FORS_LEAVES (1u << SPHX_FORS_HEIGHT)
#define FORS_TREE_SIG_LEN (NODE_LEN * (SPHX_FORS_HEIGHT + 1))

/* One XMSS tree, or one FORS tree whose leaves start at `base` */
typedef struct {
  const shrincs_hasher *h;
  const uint8_t *sk_seed;
  uint8_t layer;
  uint64_t tree;
  bool fors;
  uint32_t keypair; /* FORS only */
  uint32_t base;    /* FORS only */
} merkle_tree;

static void tree_leaf(const merkle_tree *t, uint32_t index,
                      uint8_t out[NODE_LEN]) {
  if (!t->fors) {
    shrincs_wots_tw_pubkey_gen(t->h, t->sk_seed, t->layer, t->tree, index, out);
    return;
  }
  uint8_t adrs[ADRS_LEN];
  uint8_t sk[NODE_LEN];
  shrincs_adrs(adrs, t->layer, t->tree, SL_FORS_PRF, t->keypair, 0,
               t->base + index);
  shrincs_th(t->h, adrs, t->sk_seed, NODE_LEN, sk);
  shrincs_adrs(adrs, t->layer, t->tree, SL_FORS_TREE, t->keypair, 0,
               t->base + index);
  shrincs_th(t->h, adrs, sk, NODE_LEN, out);
}

/* FORS node indexes are global across the FORS trees: the nodes of the tree
 * at `base` and height `height` start at `base >> height`. */
static void tree_node_adrs(const merkle_tree *t, uint32_t height,
                           uint32_t index, uint8_t adrs[ADRS_LEN]) {
  if (t->fors)
    shrincs_adrs(adrs, t->layer, t->tree, SL_FORS_TREE, t->keypair, height,
                 (t->base >> height) + index);
  else
    shrincs_adrs(adrs, t->layer, t->tree, SL_XMSS_TREE, 0, height, index);
}

/* Computes the root of a tree of `height` leaf by leaf, keeping one node per
 * height on a stack, and the authentication path of `leaf_index` into `auth`
 * unless it is NULL. */
static void treehash(const merkle_tree *t, unsigned height, uint32_t leaf_index,
                     uint8_t *auth, uint8_t root[NODE_LEN]) {
  uint8_t stack[SPHX_FORS_HEIGHT + 1][NODE_LEN];
  unsigned heights[SPHX_FORS_HEIGHT + 1];
  unsigned top = 0;
  for (uint32_t leaf = 0; leaf < (1u << height); leaf++) {
    uint8_t node[NODE_LEN];
    unsigned node_height = 0;
    uint32_t node_index = leaf;
    tree_leaf(t, leaf, node);
    while (true) {
      if (auth && node_height < height &&
          node_index == ((leaf_index >> node_height) ^ 1))
        memcpy(auth + node_height * NODE_LEN, node, NODE_LEN);
      if (top == 0 || heights[top - 1] != node_height)
        break;
      uint8_t adrs[ADRS_LEN];
      node_height++;
      node_index >>= 1;
      tree_node_adrs(t, node_height, node_index, adrs);
      top--;
      shrincs_h2(t->h, adrs, stack[top], node, node);
    }
    memcpy(stack[top], node, NODE_LEN);
    heights[top++] = node_height;
  }
  memcpy(root, stack[0], NODE_LEN);
}

void shrincs_xmss_root(const shrincs_hasher *h, const uint8_t sk_seed[NODE_LEN],
                       uint8_t layer, uint64_t tree, uint8_t out[NODE_LEN]) {
  merkle_tree t = {.h = h, .sk_seed = sk_seed, .layer = layer, .tree = tree};
  treehash(&t, SPHX_XMSS_HEIGHT, 0, NULL, out);
}

static void xmss_pubkey_from_sig(const shrincs_hasher *h, uint32_t keypair,
                                 const uint8_t sig[SPHX_XMSS_SIG_LEN],
                                 const uint8_t message[NODE_LEN], uint8_t layer,
                                 uint64_t tree, uint8_t out[NODE_LEN]) {
  shrincs_wots_tw_pubkey_from_sig(h, sig, message, layer, tree, keypair, out);
  const uint8_t *auth = sig + WOTS_TW_SIG_LEN;
  for (uint32_t k = 0; k < SPHX_XMSS_HEIGHT; k++) {
    uint8_t adrs[ADRS_LEN];
    shrincs_adrs(adrs, layer, tree, SL_XMSS_TREE, 0, k + 1, keypair >> (k + 1));
    if ((keypair >> k) % 2 == 1)
      shrincs_h2(h, adrs, auth + k * NODE_LEN, out, out);
    else
      shrincs_h2(h, adrs, out, auth + k * NODE_LEN, out);
  }
}

static void hypertree_sign(const shrincs_hasher *h,
                           const uint8_t message[NODE_LEN],
                           const uint8_t sk_seed[NODE_LEN], uint64_t tree,
                           uint32_t leaf, uint8_t *sig) {
  uint8_t node[NODE_LEN];
  memcpy(node, message, NODE_LEN);
  for (uint8_t layer = 0; layer < SPHX_LAYER_COUNT; layer++) {
    merkle_tree t = {.h = h, .sk_seed = sk_seed, .layer = layer, .tree = tree};
    shrincs_wots_tw_sign(h, node, sk_seed, layer, tree, leaf, sig);
    treehash(&t, SPHX_XMSS_HEIGHT, leaf, sig + WOTS_TW_SIG_LEN, node);
    sig += SPHX_XMSS_SIG_LEN;
    leaf = (uint32_t)(tree % XMSS_LEAVES);
    tree >>= SPHX_XMSS_HEIGHT;
  }
}

static bool hypertree_verify(const shrincs_hasher *h,
                             const uint8_t message[NODE_LEN],
                             const uint8_t *sig, uint64_t tree, uint32_t leaf,
                             const uint8_t sl_root[NODE_LEN]) {
  uint8_t node[NODE_LEN];
  memcpy(node, message, NODE_LEN);
  for (uint8_t layer = 0; layer < SPHX_LAYER_COUNT; layer++) {
    xmss_pubkey_from_sig(h, leaf, sig, node, layer, tree, node);
    sig += SPHX_XMSS_SIG_LEN;
    leaf = (uint32_t)(tree % XMSS_LEAVES);
    tree >>= SPHX_XMSS_HEIGHT;
  }
  return memcmp(node, sl_root, NODE_LEN) == 0;
}

/* Writes a FORS signature on the hypertree leaf (`tree`, `keypair`) and its
 * public key */
static void fors_sign(const shrincs_hasher *h,
                      const uint8_t digest[FORS_DIGEST_LEN],
                      const uint8_t sk_seed[NODE_LEN], uint64_t tree,
                      uint32_t keypair, uint8_t *sig, uint8_t pk[NODE_LEN]) {
  uint32_t indexes[SPHX_FORS_COUNT];
  uint8_t adrs[ADRS_LEN];
  shrincs_sha256 roots;
  shrincs_base_2b(digest, FORS_DIGEST_LEN, SPHX_FORS_HEIGHT, indexes,
                  SPHX_FORS_COUNT);
  shrincs_adrs(adrs, 0, tree, SL_FORS_ROOTS, keypair, 0, 0);
  shrincs_th_begin(h, &roots, adrs);
  for (uint32_t i = 0; i < SPHX_FORS_COUNT; i++) {
    merkle_tree t = {.h = h,
                     .sk_seed = sk_seed,
                     .layer = 0,
                     .tree = tree,
                     .fors = true,
                     .keypair = keypair,
                     .base = i * FORS_LEAVES};
    uint8_t root[NODE_LEN];
    shrincs_adrs(adrs, 0, tree, SL_FORS_PRF, keypair, 0, t.base + indexes[i]);
    shrincs_th(h, adrs, sk_seed, NODE_LEN, sig);
    treehash(&t, SPHX_FORS_HEIGHT, indexes[i], sig + NODE_LEN, root);
    shrincs_sha256_update(&roots, root, NODE_LEN);
    sig += FORS_TREE_SIG_LEN;
  }
  shrincs_th_end(&roots, pk);
}

static void fors_pubkey_from_sig(const shrincs_hasher *h, const uint8_t *sig,
                                 const uint8_t digest[FORS_DIGEST_LEN],
                                 uint64_t tree, uint32_t keypair,
                                 uint8_t pk[NODE_LEN]) {
  uint32_t indexes[SPHX_FORS_COUNT];
  uint8_t adrs[ADRS_LEN];
  shrincs_sha256 roots;
  shrincs_base_2b(digest, FORS_DIGEST_LEN, SPHX_FORS_HEIGHT, indexes,
                  SPHX_FORS_COUNT);
  shrincs_adrs(adrs, 0, tree, SL_FORS_ROOTS, keypair, 0, 0);
  shrincs_th_begin(h, &roots, adrs);
  for (uint32_t i = 0; i < SPHX_FORS_COUNT; i++) {
    uint32_t tree_index = i * FORS_LEAVES + indexes[i];
    uint8_t node[NODE_LEN];
    shrincs_adrs(adrs, 0, tree, SL_FORS_TREE, keypair, 0, tree_index);
    shrincs_th(h, adrs, sig, NODE_LEN, node);
    for (uint32_t j = 0; j < SPHX_FORS_HEIGHT; j++) {
      const uint8_t *sibling = sig + NODE_LEN * (j + 1);
      shrincs_adrs(adrs, 0, tree, SL_FORS_TREE, keypair, j + 1,
                   tree_index >> (j + 1));
      if ((tree_index >> j) % 2 == 1)
        shrincs_h2(h, adrs, sibling, node, node);
      else
        shrincs_h2(h, adrs, node, sibling, node);
    }
    shrincs_sha256_update(&roots, node, NODE_LEN);
    sig += FORS_TREE_SIG_LEN;
  }
  shrincs_th_end(&roots, pk);
}

typedef struct {
  uint8_t fors[FORS_DIGEST_LEN];
  uint64_t tree;
  uint32_t leaf;
} message_digest;

static void digest_message(const uint8_t r[NODE_LEN],
                           const uint8_t pk_seed[NODE_LEN],
                           const uint8_t sl_root[NODE_LEN],
                           const shrincs_bound *m, message_digest *out) {
  uint8_t digest[32];
  shrincs_h_msg_sl(r, pk_seed, sl_root, m, digest);
  memcpy(out->fors, digest, FORS_DIGEST_LEN);
  const uint8_t *p = digest + FORS_DIGEST_LEN;
  uint64_t tree = 0;
  for (int i = 0; i < SPHX_DIGEST_TREE_INDEX_LEN; i++)
    tree = tree << 8 | p[i];
  out->tree = tree % ((uint64_t)1 << SPHX_TREE_INDEX_BITS);
  p += SPHX_DIGEST_TREE_INDEX_LEN;
  out->leaf = (uint32_t)(p[0] << 8 | p[1]) % XMSS_LEAVES;
}

void shrincs_slh_dsa_sign(const shrincs_hasher *h, const shrincs_bound *m,
                          const uint8_t sk_seed[NODE_LEN],
                          const uint8_t sk_prf[NODE_LEN],
                          const uint8_t sl_root[NODE_LEN],
                          const uint8_t opt_rand[NODE_LEN],
                          uint8_t sig[SPHX_SIG_LEN]) {
  message_digest d;
  uint8_t fors_pk[NODE_LEN];
  shrincs_prf_msg_sl(sk_prf, opt_rand, m, sig);
  digest_message(sig, h->pk_seed, sl_root, m, &d);
  fors_sign(h, d.fors, sk_seed, d.tree, d.leaf, sig + NODE_LEN, fors_pk);
  hypertree_sign(h, fors_pk, sk_seed, d.tree, d.leaf,
                 sig + NODE_LEN + FORS_SIG_LEN);
}

bool shrincs_slh_dsa_verify(const shrincs_hasher *h, const shrincs_bound *m,
                            const uint8_t sig[SPHX_SIG_LEN],
                            const uint8_t sl_root[NODE_LEN]) {
  message_digest d;
  uint8_t fors_pk[NODE_LEN];
  digest_message(sig, h->pk_seed, sl_root, m, &d);
  fors_pubkey_from_sig(h, sig + NODE_LEN, d.fors, d.tree, d.leaf, fors_pk);
  return hypertree_verify(h, fors_pk, sig + NODE_LEN + FORS_SIG_LEN, d.tree,
                          d.leaf, sl_root);
}
