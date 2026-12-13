#include "p2mr_fields.h"

#include <shrincs.h>
#include <stdlib.h>
#include <string.h>
#include <wally_core.h>
#include <wally_crypto.h>
#include <wally_psbt_members.h>
#include <wally_script.h>
#include <wally_transaction.h>

/* The taproot fields a P2MR input or output never carries (BIP-371) */
#define PSBT_IN_TAP_KEY_SIG 0x13
#define PSBT_IN_TAP_INTERNAL_KEY 0x17
#define PSBT_IN_TAP_MERKLE_ROOT 0x18
#define PSBT_OUT_TAP_INTERNAL_KEY 0x05
#define COMPACT_SIZE_MAX_LEN 9
#define FINGERPRINT_LEN 4

bool p2mr_spk_is_p2mr(const unsigned char *spk, size_t spk_len) {
  return spk && spk_len == WALLY_SCRIPTPUBKEY_P2MR_LEN && spk[0] == OP_2 &&
         spk[1] == P2MR_HASH_LEN;
}

bool p2mr_leaf_hash(uint8_t leaf_version, const unsigned char *script,
                    size_t script_len, unsigned char *hash_out) {
  size_t prefix_len = 0;
  unsigned char *data = malloc(1 + COMPACT_SIZE_MAX_LEN + script_len);
  if (!data)
    return false;
  data[0] = leaf_version;
  bool ok = wally_varint_to_bytes(script_len, data + 1, COMPACT_SIZE_MAX_LEN,
                                  &prefix_len) == WALLY_OK;
  if (ok && script_len)
    memcpy(data + 1 + prefix_len, script, script_len);
  ok = ok &&
       wally_bip340_tagged_hash(data, 1 + prefix_len + script_len, "TapLeaf",
                                hash_out, P2MR_HASH_LEN) == WALLY_OK;
  free(data);
  return ok;
}

/* A minimally encoded compactsize at the start of `bytes` */
static bool read_compact_size(const unsigned char *bytes, size_t len,
                              uint64_t *value, size_t *prefix_len) {
  if (!len)
    return false;
  size_t width = bytes[0] < 0xfd ? 0 : (size_t)1 << (bytes[0] - 0xfc);
  if (len < 1 + width)
    return false;
  uint64_t v = width ? 0 : bytes[0];
  for (size_t i = width; i > 0; i--)
    v = (v << 8) | bytes[i];
  *value = v;
  *prefix_len = 1 + width;
  return width == 0 || v >= (width == 2 ? 0xfdu : (uint64_t)1 << (4 * width));
}

static bool tap_branch(const unsigned char *a, const unsigned char *b,
                       unsigned char *out) {
  unsigned char pair[2 * P2MR_HASH_LEN];
  bool a_first = memcmp(a, b, P2MR_HASH_LEN) < 0;
  memcpy(pair, a_first ? a : b, P2MR_HASH_LEN);
  memcpy(pair + P2MR_HASH_LEN, a_first ? b : a, P2MR_HASH_LEN);
  return wally_bip340_tagged_hash(pair, sizeof(pair), "TapBranch", out,
                                  P2MR_HASH_LEN) == WALLY_OK;
}

bool p2mr_leaf_parse(const struct wally_map_item *item, p2mr_leaf_t *leaf_out) {
  if (!item || item->key_len < 2 || item->key[0] != PSBT_IN_P2MR_LEAF_SCRIPT ||
      !item->value_len)
    return false;
  const unsigned char *control = item->key + 1;
  size_t control_len = item->key_len - 1;
  if ((control_len - 1) % P2MR_HASH_LEN != 0 ||
      (control_len - 1) / P2MR_HASH_LEN > P2MR_MAX_DEPTH ||
      control[0] != P2MR_CONTROL_BYTE ||
      item->value[item->value_len - 1] != (control[0] & 0xfe))
    return false;
  leaf_out->control = control;
  leaf_out->control_len = control_len;
  leaf_out->script = item->value;
  leaf_out->script_len = item->value_len - 1;
  return p2mr_leaf_hash(P2MR_LEAF_VERSION, leaf_out->script,
                        leaf_out->script_len, leaf_out->leaf_hash);
}

bool p2mr_leaf_root(const p2mr_leaf_t *leaf, unsigned char *root_out) {
  unsigned char node[P2MR_HASH_LEN];
  memcpy(node, leaf->leaf_hash, P2MR_HASH_LEN);
  for (size_t off = 1; off < leaf->control_len; off += P2MR_HASH_LEN)
    if (!tap_branch(node, leaf->control + off, node))
      return false;
  memcpy(root_out, node, P2MR_HASH_LEN);
  return true;
}

bool p2mr_shrincs_derivation_parse(const unsigned char *value, size_t value_len,
                                   p2mr_shrincs_derivation_t *out) {
  uint64_t n = 0;
  size_t n_len = 0;
  if (!value || !read_compact_size(value, value_len, &n, &n_len) || !n ||
      n > (value_len - n_len) / P2MR_HASH_LEN)
    return false;
  size_t rest = value_len - n_len - (size_t)n * P2MR_HASH_LEN;
  if (rest < FINGERPRINT_LEN || (rest - FINGERPRINT_LEN) % 4 != 0)
    return false;
  out->leaf_hashes = value + n_len;
  out->num_leaf_hashes = (size_t)n;
  out->fingerprint = out->leaf_hashes + out->num_leaf_hashes * P2MR_HASH_LEN;
  out->path = out->fingerprint + FINGERPRINT_LEN;
  out->path_len = (rest - FINGERPRINT_LEN) / 4;
  return true;
}

static bool is_bip341_hash_type(unsigned char type) {
  unsigned char base = type & ~WALLY_SIGHASH_ANYONECANPAY;
  return (type & 0x7c) == 0 && base >= WALLY_SIGHASH_ALL &&
         base <= WALLY_SIGHASH_SINGLE;
}

bool p2mr_shrincs_sig_valid(const unsigned char *value, size_t value_len) {
  if (!value || !value_len)
    return false;
  size_t sig_len = shrincs_sig_len(value[0]);
  return value_len == sig_len ||
         (value_len == sig_len + 1 && is_bip341_hash_type(value[sig_len]));
}

bool p2mr_tree_root(const unsigned char *value, size_t value_len,
                    unsigned char *root_out) {
  /* a stack of nodes and their depths, as BIP-371 rebuilds a tap tree */
  unsigned char nodes[P2MR_MAX_DEPTH + 1][P2MR_HASH_LEN];
  uint8_t depths[P2MR_MAX_DEPTH + 1];
  size_t top = 0, off = 0;
  if (!value || !value_len)
    return false;
  while (off < value_len) {
    uint64_t script_len = 0;
    size_t prefix_len = 0;
    if (value_len - off < 3 || value[off] > P2MR_MAX_DEPTH ||
        (value[off + 1] & 1) ||
        !read_compact_size(value + off + 2, value_len - off - 2, &script_len,
                           &prefix_len) ||
        script_len > value_len - off - 2 - prefix_len || top > P2MR_MAX_DEPTH)
      return false;
    depths[top] = value[off];
    if (!p2mr_leaf_hash(value[off + 1], value + off + 2 + prefix_len,
                        (size_t)script_len, nodes[top]))
      return false;
    top++;
    off += 2 + prefix_len + (size_t)script_len;
    while (top >= 2 && depths[top - 1] == depths[top - 2]) {
      if (!depths[top - 1] ||
          !tap_branch(nodes[top - 2], nodes[top - 1], nodes[top - 2]))
        return false;
      depths[top - 2]--;
      top--;
    }
  }
  if (top != 1 || depths[0] != 0)
    return false;
  memcpy(root_out, nodes[0], P2MR_HASH_LEN);
  return true;
}

bool p2mr_input_is_p2mr(const struct wally_psbt *psbt, size_t i) {
  const struct wally_tx_output *utxo = NULL;
  return wally_psbt_get_input_best_utxo(psbt, i, &utxo) == WALLY_OK && utxo &&
         p2mr_spk_is_p2mr(utxo->script, utxo->script_len);
}

static bool input_field_valid(const struct wally_map_item *item,
                              const unsigned char *root) {
  p2mr_shrincs_derivation_t derivation;
  p2mr_leaf_t leaf;
  unsigned char leaf_root[P2MR_HASH_LEN];
  switch (item->key[0]) {
  case PSBT_IN_P2MR_LEAF_SCRIPT:
    return p2mr_leaf_parse(item, &leaf) &&
           (!root || (p2mr_leaf_root(&leaf, leaf_root) &&
                      memcmp(leaf_root, root, P2MR_HASH_LEN) == 0));
  case PSBT_IN_SHRINCS_DERIVATION:
    return item->key_len == 1 + P2MR_SHRINCS_KEY_LEN &&
           p2mr_shrincs_derivation_parse(item->value, item->value_len,
                                         &derivation);
  case PSBT_IN_SHRINCS_SIG:
    return item->key_len == 1 + P2MR_SHRINCS_KEY_LEN + P2MR_HASH_LEN &&
           p2mr_shrincs_sig_valid(item->value, item->value_len);
  default:
    return true;
  }
}

static bool input_valid(const struct wally_psbt *psbt, size_t i) {
  const struct wally_psbt_input *in = &psbt->inputs[i];
  const struct wally_tx_output *utxo = NULL;
  const unsigned char *root = NULL;
  if (p2mr_input_is_p2mr(psbt, i) &&
      wally_psbt_get_input_best_utxo(psbt, i, &utxo) == WALLY_OK) {
    if (in->taproot_leaf_scripts.num_items ||
        wally_map_get_integer(&in->psbt_fields, PSBT_IN_TAP_KEY_SIG) ||
        wally_map_get_integer(&in->psbt_fields, PSBT_IN_TAP_INTERNAL_KEY) ||
        wally_map_get_integer(&in->psbt_fields, PSBT_IN_TAP_MERKLE_ROOT))
      return false;
    root = utxo->script + 2;
  }
  for (size_t j = 0; j < in->unknowns.num_items; j++)
    if (in->unknowns.items[j].key_len &&
        !input_field_valid(&in->unknowns.items[j], root))
      return false;
  return true;
}

static bool output_valid(const struct wally_psbt *psbt, size_t i) {
  const struct wally_psbt_output *out = &psbt->outputs[i];
  const unsigned char *script =
      psbt->tx ? psbt->tx->outputs[i].script : out->script;
  size_t script_len =
      psbt->tx ? psbt->tx->outputs[i].script_len : out->script_len;
  if (p2mr_spk_is_p2mr(script, script_len) &&
      (wally_map_get_integer(&out->psbt_fields, PSBT_OUT_TAP_INTERNAL_KEY) ||
       out->taproot_tree.num_items))
    return false;
  for (size_t j = 0; j < out->unknowns.num_items; j++) {
    const struct wally_map_item *item = &out->unknowns.items[j];
    unsigned char root[P2MR_HASH_LEN];
    p2mr_shrincs_derivation_t derivation;
    if (item->key_len && item->key[0] == PSBT_OUT_P2MR_TREE &&
        (item->key_len != 1 ||
         !p2mr_tree_root(item->value, item->value_len, root)))
      return false;
    if (item->key_len && item->key[0] == PSBT_OUT_SHRINCS_DERIVATION &&
        (item->key_len != 1 + P2MR_SHRINCS_KEY_LEN ||
         !p2mr_shrincs_derivation_parse(item->value, item->value_len,
                                        &derivation)))
      return false;
  }
  return true;
}

bool p2mr_fields_valid(const struct wally_psbt *psbt) {
  if (!psbt)
    return false;
  for (size_t i = 0; i < psbt->num_inputs; i++)
    if (!input_valid(psbt, i))
      return false;
  for (size_t i = 0; i < psbt->num_outputs; i++)
    if (!output_valid(psbt, i))
      return false;
  return true;
}
