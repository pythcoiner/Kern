#include "p2mr_psbt.h"

#include "../utils/secure_mem.h"
#include "bip32_path.h"
#include "crypto_utils.h"
#include "descriptor_keys.h"
#include "registry.h"
#include "script_templates.h"
#include "shrincs_accel.h"
#include "shrincs_descriptor.h"
#include "shrincs_state.h"
#include <shrincs.h>
#include <stdlib.h>
#include <string.h>
#include <wally_bip32.h>
#include <wally_core.h>
#include <wally_crypto.h>
#include <wally_descriptor.h>
#include <wally_psbt_members.h>
#include <wally_transaction.h>

/* Distinct indexes tried per input or output, so that a PSBT padded with
 * derivations cannot multiply the scripts generated */
#define MAX_CANDIDATES 8
/* BIP-342 key versions */
#define KEY_VERSION_BIP340 0
#define KEY_VERSION_SHRINCS 3
#define SHRINCS_CONTEXT "bitcoin/tapscript"
#define SHRINCS_SIG_KEY_LEN (1 + P2MR_SHRINCS_KEY_LEN + P2MR_HASH_LEN)

/* The SHRINCS derivations of an input or output, as shrincs_descriptor keys */
typedef struct {
  shrincs_descriptor_key_t *keys;
  uint32_t (*paths)[KEY_MAX_DERIVATION_DEPTH];
  size_t num_keys;
} key_table_t;

static void key_table_free(key_table_t *table) {
  free(table->keys);
  free(table->paths);
  memset(table, 0, sizeof(*table));
}

/* A derivation's path, when Kern derives that deep */
static bool derivation_path(const p2mr_shrincs_derivation_t *derivation,
                            uint32_t *path) {
  if (derivation->path_len > KEY_MAX_DERIVATION_DEPTH)
    return false;
  for (size_t s = 0; s < derivation->path_len; s++)
    path[s] = bip32_path_u32_le(derivation->path + 4 * s);
  return true;
}

static bool key_table_alloc(const struct wally_map *unknowns,
                            unsigned char type, key_table_t *table) {
  memset(table, 0, sizeof(*table));
  table->keys = calloc(unknowns->num_items + 1, sizeof(*table->keys));
  table->paths = calloc(unknowns->num_items + 1, sizeof(*table->paths));
  if (!table->keys || !table->paths) {
    key_table_free(table);
    return false;
  }
  for (size_t j = 0; j < unknowns->num_items; j++) {
    const struct wally_map_item *item = &unknowns->items[j];
    p2mr_shrincs_derivation_t derivation;
    shrincs_descriptor_key_t *key = &table->keys[table->num_keys];
    if (item->key_len != 1 + P2MR_SHRINCS_KEY_LEN || item->key[0] != type ||
        !p2mr_shrincs_derivation_parse(item->value, item->value_len,
                                       &derivation) ||
        !derivation_path(&derivation, table->paths[table->num_keys]))
      continue;
    memcpy(key->fingerprint, derivation.fingerprint, BIP32_KEY_FINGERPRINT_LEN);
    key->path = table->paths[table->num_keys];
    key->path_len = derivation.path_len;
    key->key = item->key + 1;
    table->num_keys++;
  }
  return true;
}

static void add_candidate(uint32_t *candidates, size_t *count,
                          const uint32_t *path, size_t path_len) {
  if (!path_len || bip32_path_is_hardened(path[path_len - 1]) ||
      *count == MAX_CANDIDATES)
    return;
  for (size_t c = 0; c < *count; c++)
    if (candidates[c] == path[path_len - 1])
      return;
  candidates[(*count)++] = path[path_len - 1];
}

/* The indexes the derivations of an input or output end with */
static size_t candidate_indexes(const struct wally_map *tap_paths,
                                const key_table_t *table,
                                uint32_t *candidates) {
  size_t count = 0;
  for (size_t j = 0; j < tap_paths->num_items; j++) {
    uint32_t path[MAX_KEYPATH_TOTAL_DEPTH];
    size_t path_len = 0;
    if (bip32_path_from_keypath(tap_paths->items[j].value,
                                tap_paths->items[j].value_len, path, &path_len,
                                MAX_KEYPATH_TOTAL_DEPTH))
      add_candidate(candidates, &count, path, path_len);
  }
  for (size_t k = 0; k < table->num_keys; k++)
    add_candidate(candidates, &count, table->keys[k].path,
                  table->keys[k].path_len);
  return count;
}

static bool entry_is_own_p2mr(const registry_entry_t *entry,
                              const unsigned char *our_fp) {
  uint32_t features = 0, num_keys = 0;
  if (!entry || !entry->desc ||
      wally_descriptor_get_features(entry->desc, &features) != WALLY_OK ||
      !(features & WALLY_MS_IS_P2MR) ||
      wally_descriptor_get_num_keys(entry->desc, &num_keys) != WALLY_OK)
    return false;
  for (uint32_t k = 0; k < num_keys; k++)
    if (descriptor_key_holds_fingerprint(entry->desc, k, our_fp))
      return true;
  return false;
}

/* Whether an own key of `entry` signs outside MuSig2: an own xpub or SHRINCS
 * key */
static bool entry_signs_alone(const registry_entry_t *entry,
                              const unsigned char *our_fp) {
  uint32_t num_keys = 0;
  if (entry->num_own_keys)
    return true;
  if (wally_descriptor_get_num_keys(entry->desc, &num_keys) != WALLY_OK)
    return false;
  for (uint32_t k = 0; k < num_keys; k++)
    if (descriptor_key_is_shrincs(entry->desc, k) &&
        descriptor_key_holds_fingerprint(entry->desc, k, our_fp))
      return true;
  return false;
}

static p2mr_psbt_result_t claim_script(const struct wally_map *tap_paths,
                                       const struct wally_map *unknowns,
                                       unsigned char shrincs_type,
                                       const unsigned char *spk,
                                       claim_t *claim_out) {
  unsigned char our_fp[BIP32_KEY_FINGERPRINT_LEN];
  uint32_t candidates[MAX_CANDIDATES];
  key_table_t table;
  if (!key_get_fingerprint(our_fp))
    return P2MR_PSBT_NONE;
  if (!key_table_alloc(unknowns, shrincs_type, &table))
    return P2MR_PSBT_ERR_INTERNAL;
  size_t num_candidates = candidate_indexes(tap_paths, &table, candidates);
  p2mr_psbt_result_t result = P2MR_PSBT_NONE;
  for (size_t pos = 0; result == P2MR_PSBT_NONE; pos++) {
    const registry_entry_t *entry = registry_match_order_get(pos);
    if (!entry)
      break;
    if (!entry_is_own_p2mr(entry, our_fp))
      continue;
    for (uint32_t k = 0; result == P2MR_PSBT_NONE && k < entry->num_paths;
         k++) {
      for (size_t c = 0; result == P2MR_PSBT_NONE && c < num_candidates; c++) {
        shrincs_descriptor_output_t output = {0};
        shrincs_resolve_result_t resolved = shrincs_descriptor_resolve(
            entry->desc, k, candidates[c], table.keys, table.num_keys, &output);
        if (resolved == SHRINCS_RESOLVE_ERR_NOT_OURS)
          result = P2MR_PSBT_ERR_NOT_OURS;
        else if (resolved == SHRINCS_RESOLVE_OK &&
                 output.script_len == WALLY_SCRIPTPUBKEY_P2MR_LEN &&
                 memcmp(output.script, spk, output.script_len) == 0) {
          memset(claim_out, 0, sizeof(*claim_out));
          claim_out->kind =
              entry_signs_alone(entry, our_fp) ? CLAIM_REGISTRY : CLAIM_MUSIG;
          claim_out->registry.entry = entry;
          claim_out->registry.multi_index = k;
          claim_out->registry.child_num = candidates[c];
          result = P2MR_PSBT_OK;
        }
        wally_free_string(output.address);
      }
    }
  }
  key_table_free(&table);
  return result;
}

p2mr_psbt_result_t p2mr_psbt_claim_input(const struct wally_psbt *psbt,
                                         size_t i, claim_t *claim_out) {
  const struct wally_tx_output *utxo = NULL;
  if (!psbt || i >= psbt->num_inputs || !claim_out ||
      wally_psbt_get_input_best_utxo(psbt, i, &utxo) != WALLY_OK || !utxo ||
      !p2mr_spk_is_p2mr(utxo->script, utxo->script_len))
    return P2MR_PSBT_NONE;
  const struct wally_psbt_input *in = &psbt->inputs[i];
  return claim_script(&in->taproot_leaf_paths, &in->unknowns,
                      PSBT_IN_SHRINCS_DERIVATION, utxo->script, claim_out);
}

/* Output i's scriptPubKey: v0 keeps it in the global transaction */
static const unsigned char *output_spk(const struct wally_psbt *psbt, size_t i,
                                       size_t *len) {
  if (psbt->tx) {
    *len = psbt->tx->outputs[i].script_len;
    return psbt->tx->outputs[i].script;
  }
  *len = psbt->outputs[i].script_len;
  return psbt->outputs[i].script;
}

/* Whether the output's PSBT_OUT_P2MR_TREE rebuilds the root it pays */
static bool output_tree_matches(const struct wally_psbt_output *out,
                                const unsigned char *spk) {
  for (size_t j = 0; j < out->unknowns.num_items; j++) {
    const struct wally_map_item *item = &out->unknowns.items[j];
    unsigned char root[P2MR_HASH_LEN];
    if (item->key_len == 1 && item->key[0] == PSBT_OUT_P2MR_TREE)
      return p2mr_tree_root(item->value, item->value_len, root) &&
             memcmp(root, spk + 2, P2MR_HASH_LEN) == 0;
  }
  return false;
}

p2mr_psbt_result_t p2mr_psbt_claim_output(const struct wally_psbt *psbt,
                                          size_t i, claim_t *claim_out) {
  size_t spk_len = 0;
  if (!psbt || i >= psbt->num_outputs || !claim_out)
    return P2MR_PSBT_NONE;
  const unsigned char *spk = output_spk(psbt, i, &spk_len);
  const struct wally_psbt_output *out = &psbt->outputs[i];
  if (!p2mr_spk_is_p2mr(spk, spk_len) || !output_tree_matches(out, spk))
    return P2MR_PSBT_NONE;
  return claim_script(&out->taproot_leaf_paths, &out->unknowns,
                      PSBT_OUT_SHRINCS_DERIVATION, spk, claim_out);
}

static bool find_keypath(const struct wally_map *tap_paths,
                         const struct wally_map *unknowns,
                         unsigned char shrincs_type, const unsigned char *fp,
                         unsigned char *keypath_out, size_t keypath_cap,
                         size_t *keypath_len) {
  for (size_t j = 0; j < tap_paths->num_items; j++) {
    const struct wally_map_item *item = &tap_paths->items[j];
    if (item->value_len >= BIP32_KEY_FINGERPRINT_LEN &&
        item->value_len <= keypath_cap &&
        memcmp(item->value, fp, BIP32_KEY_FINGERPRINT_LEN) == 0) {
      memcpy(keypath_out, item->value, item->value_len);
      *keypath_len = item->value_len;
      return true;
    }
  }
  for (size_t j = 0; j < unknowns->num_items; j++) {
    const struct wally_map_item *item = &unknowns->items[j];
    p2mr_shrincs_derivation_t derivation;
    size_t len = 0;
    if (item->key_len != 1 + P2MR_SHRINCS_KEY_LEN ||
        item->key[0] != shrincs_type ||
        !p2mr_shrincs_derivation_parse(item->value, item->value_len,
                                       &derivation) ||
        memcmp(derivation.fingerprint, fp, BIP32_KEY_FINGERPRINT_LEN) != 0)
      continue;
    /* the fingerprint, then the path, as in a keypath */
    len = BIP32_KEY_FINGERPRINT_LEN + 4 * derivation.path_len;
    if (len > keypath_cap)
      continue;
    memcpy(keypath_out, derivation.fingerprint, len);
    *keypath_len = len;
    return true;
  }
  return false;
}

bool p2mr_psbt_input_keypath(const struct wally_psbt *psbt, size_t i,
                             const unsigned char *fp,
                             unsigned char *keypath_out, size_t keypath_cap,
                             size_t *keypath_len) {
  return psbt && i < psbt->num_inputs &&
         find_keypath(&psbt->inputs[i].taproot_leaf_paths,
                      &psbt->inputs[i].unknowns, PSBT_IN_SHRINCS_DERIVATION, fp,
                      keypath_out, keypath_cap, keypath_len);
}

bool p2mr_psbt_output_keypath(const struct wally_psbt *psbt, size_t i,
                              const unsigned char *fp,
                              unsigned char *keypath_out, size_t keypath_cap,
                              size_t *keypath_len) {
  return psbt && i < psbt->num_outputs &&
         find_keypath(&psbt->outputs[i].taproot_leaf_paths,
                      &psbt->outputs[i].unknowns, PSBT_OUT_SHRINCS_DERIVATION,
                      fp, keypath_out, keypath_cap, keypath_len);
}

bool p2mr_psbt_find_leaf(const struct wally_psbt *psbt, size_t i,
                         const unsigned char *leaf_hash,
                         p2mr_leaf_t *leaf_out) {
  const struct wally_map *unknowns = &psbt->inputs[i].unknowns;
  for (size_t j = 0; j < unknowns->num_items; j++) {
    const struct wally_map_item *item = &unknowns->items[j];
    if (item->key_len && item->key[0] == PSBT_IN_P2MR_LEAF_SCRIPT &&
        p2mr_leaf_parse(item, leaf_out) &&
        memcmp(leaf_out->leaf_hash, leaf_hash, P2MR_HASH_LEN) == 0)
      return true;
  }
  return false;
}

bool p2mr_psbt_sighash(const struct wally_psbt *psbt, const struct wally_tx *tx,
                       size_t i, const p2mr_leaf_t *leaf, uint32_t key_version,
                       uint32_t sighash_type, unsigned char *sighash_out) {
  uint64_t *values = calloc(psbt->num_inputs, sizeof(*values));
  struct wally_map scripts = {0};
  bool ok = tx && values &&
            wally_map_init(psbt->num_inputs, NULL, &scripts) == WALLY_OK;
  for (size_t j = 0; ok && j < psbt->num_inputs; j++) {
    const struct wally_tx_output *utxo = NULL;
    ok = wally_psbt_get_input_best_utxo(psbt, j, &utxo) == WALLY_OK && utxo &&
         wally_map_add_integer(&scripts, (uint32_t)j, utxo->script,
                               utxo->script_len) == WALLY_OK;
    values[j] = psbt_get_input_amount(psbt, j).value;
  }
  ok = ok && wally_tx_get_btc_taproot_signature_hash(
                 tx, i, &scripts, values, psbt->num_inputs, leaf->script,
                 leaf->script_len, key_version, WALLY_NO_CODESEPARATOR, NULL, 0,
                 sighash_type, 0, sighash_out, P2MR_HASH_LEN) == WALLY_OK;
  wally_map_clear(&scripts);
  free(values);
  return ok;
}

/* PSBT_IN_SIGHASH_TYPE, DEFAULT when absent */
static uint32_t input_sighash(const struct wally_psbt *psbt, size_t i) {
  return psbt->inputs[i].sighash ? psbt->inputs[i].sighash
                                 : WALLY_SIGHASH_DEFAULT;
}

/* Signs `leaf` with `key`, unless it already holds a signature by it */
static bool sign_leaf(struct wally_psbt *psbt, const struct wally_tx *tx,
                      size_t i, const struct ext_key *key,
                      const p2mr_leaf_t *leaf, size_t *added) {
  struct wally_psbt_input *in = &psbt->inputs[i];
  unsigned char map_key[EC_XONLY_PUBLIC_KEY_LEN + P2MR_HASH_LEN];
  unsigned char sighash[P2MR_HASH_LEN];
  unsigned char sig[EC_SIGNATURE_LEN + 1];
  size_t sig_len = EC_SIGNATURE_LEN, found = 0;
  uint32_t sighash_type = input_sighash(psbt, i);
  memcpy(map_key, key->pub_key + 1, EC_XONLY_PUBLIC_KEY_LEN);
  memcpy(map_key + EC_XONLY_PUBLIC_KEY_LEN, leaf->leaf_hash, P2MR_HASH_LEN);
  if (wally_map_find(&in->taproot_leaf_signatures, map_key, sizeof(map_key),
                     &found) == WALLY_OK &&
      found)
    return true;
  if (!p2mr_psbt_sighash(psbt, tx, i, leaf, KEY_VERSION_BIP340, sighash_type,
                         sighash) ||
      wally_ec_sig_from_bytes(key->priv_key + 1, EC_PRIVATE_KEY_LEN, sighash,
                              sizeof(sighash), EC_FLAG_SCHNORR, sig,
                              EC_SIGNATURE_LEN) != WALLY_OK)
    return false;
  if (sighash_type != WALLY_SIGHASH_DEFAULT)
    sig[sig_len++] = (unsigned char)sighash_type;
  if (wally_psbt_input_add_taproot_leaf_signature(in, map_key, sizeof(map_key),
                                                  sig, sig_len) != WALLY_OK)
    return false;
  (*added)++;
  return true;
}

/* The leaves PSBT_IN_TAP_BIP32_DERIVATION lists for `key` that push it */
static bool sign_key_leaves(struct wally_psbt *psbt, const struct wally_tx *tx,
                            size_t i, const struct ext_key *key,
                            size_t *added) {
  const struct wally_map *hashes = &psbt->inputs[i].taproot_leaf_hashes;
  size_t found = 0;
  if (wally_map_find(hashes, key->pub_key + 1, EC_XONLY_PUBLIC_KEY_LEN,
                     &found) != WALLY_OK ||
      !found)
    return true;
  const struct wally_map_item *item = &hashes->items[found - 1];
  for (size_t off = 0; off + P2MR_HASH_LEN <= item->value_len;
       off += P2MR_HASH_LEN) {
    p2mr_leaf_t leaf;
    if (p2mr_psbt_find_leaf(psbt, i, item->value + off, &leaf) &&
        script_template_pushes_key(leaf.script, leaf.script_len,
                                   key->pub_key + 1, EC_XONLY_PUBLIC_KEY_LEN) &&
        !sign_leaf(psbt, tx, i, key, &leaf, added))
      return false;
  }
  return true;
}

bool p2mr_psbt_sign_keys(struct wally_psbt *psbt, const struct wally_tx *tx,
                         size_t i, const claim_t *claim, size_t *added_out) {
  const registry_entry_t *entry = claim->registry.entry;
  bool ok = true;
  *added_out = 0;
  for (size_t k = 0; ok && k < entry->num_own_keys; k++) {
    uint32_t path[MAX_KEYPATH_TOTAL_DEPTH];
    size_t path_len = 0;
    struct ext_key *key = NULL;
    if (!registry_own_key_path(&entry->own_keys[k], claim->registry.multi_index,
                               claim->registry.child_num, path, &path_len))
      continue;
    ok = key_get_signing_key(path, path_len, &key) &&
         sign_key_leaves(psbt, tx, i, key, added_out);
    bip32_key_free(key);
  }
  return ok;
}

static bool has_shrincs_sig(const struct wally_psbt_input *in,
                            const unsigned char *key,
                            const unsigned char *leaf_hash) {
  unsigned char map_key[SHRINCS_SIG_KEY_LEN];
  size_t found = 0;
  map_key[0] = PSBT_IN_SHRINCS_SIG;
  memcpy(map_key + 1, key, P2MR_SHRINCS_KEY_LEN);
  memcpy(map_key + 1 + P2MR_SHRINCS_KEY_LEN, leaf_hash, P2MR_HASH_LEN);
  return wally_map_find(&in->unknowns, map_key, sizeof(map_key), &found) ==
             WALLY_OK &&
         found;
}

static bool append_job(p2mr_shrincs_job_t **jobs, size_t *num_jobs,
                       const p2mr_shrincs_job_t *job) {
  p2mr_shrincs_job_t *grown = realloc(*jobs, (*num_jobs + 1) * sizeof(*grown));
  if (!grown)
    return false;
  grown[(*num_jobs)++] = *job;
  *jobs = grown;
  return true;
}

/* The jobs of one PSBT_IN_SHRINCS_DERIVATION entry of ours */
static p2mr_psbt_result_t plan_key(const struct wally_psbt *psbt, size_t i,
                                   const struct wally_map_item *item,
                                   const p2mr_shrincs_derivation_t *derivation,
                                   p2mr_shrincs_job_t **jobs,
                                   size_t *num_jobs) {
  p2mr_shrincs_job_t job = {.input_index = i};
  unsigned char ours[P2MR_SHRINCS_KEY_LEN];
  memcpy(job.key, item->key + 1, P2MR_SHRINCS_KEY_LEN);
  if (!derivation_path(derivation, job.path))
    return P2MR_PSBT_NONE;
  job.path_len = derivation->path_len;
  if (!key_get_shrincs_public_key(job.path, job.path_len, ours))
    return P2MR_PSBT_ERR_INTERNAL;
  if (memcmp(ours, job.key, sizeof(ours)) != 0)
    return P2MR_PSBT_ERR_NOT_OURS;

  /* Every leaf of the key in this input, signed or not, decides the path */
  size_t leaves = 0;
  for (size_t h = 0; h < derivation->num_leaf_hashes; h++) {
    p2mr_leaf_t leaf;
    leaves +=
        p2mr_psbt_find_leaf(psbt, i, derivation->leaf_hashes + 32 * h, &leaf) &&
        script_template_pushes_key(leaf.script, leaf.script_len, job.key,
                                   P2MR_SHRINCS_KEY_LEN);
  }
  job.stateful =
      leaves == 1 && shrincs_state_can_reserve(job.path, job.path_len);
  for (size_t h = 0; h < derivation->num_leaf_hashes; h++) {
    p2mr_leaf_t leaf;
    const unsigned char *hash = derivation->leaf_hashes + 32 * h;
    if (!p2mr_psbt_find_leaf(psbt, i, hash, &leaf) ||
        !script_template_pushes_key(leaf.script, leaf.script_len, job.key,
                                    P2MR_SHRINCS_KEY_LEN) ||
        has_shrincs_sig(&psbt->inputs[i], job.key, hash))
      continue;
    memcpy(job.leaf_hash, hash, P2MR_HASH_LEN);
    if (!append_job(jobs, num_jobs, &job))
      return P2MR_PSBT_ERR_INTERNAL;
  }
  return P2MR_PSBT_OK;
}

size_t
p2mr_psbt_shrincs_keys_to_generate(const struct wally_psbt *psbt, size_t i,
                                   uint32_t path[KEY_MAX_DERIVATION_DEPTH],
                                   size_t *path_len) {
  unsigned char our_fp[BIP32_KEY_FINGERPRINT_LEN];
  if (!psbt || i >= psbt->num_inputs || !key_get_fingerprint(our_fp))
    return 0;
  size_t count = 0;
  const struct wally_map *unknowns = &psbt->inputs[i].unknowns;
  for (size_t j = 0; j < unknowns->num_items; j++) {
    const struct wally_map_item *item = &unknowns->items[j];
    p2mr_shrincs_derivation_t derivation;
    uint32_t full[KEY_MAX_DERIVATION_DEPTH];
    if (item->key_len != 1 + P2MR_SHRINCS_KEY_LEN ||
        item->key[0] != PSBT_IN_SHRINCS_DERIVATION ||
        !p2mr_shrincs_derivation_parse(item->value, item->value_len,
                                       &derivation) ||
        memcmp(derivation.fingerprint, our_fp, sizeof(our_fp)) != 0 ||
        !derivation_path(&derivation, full) ||
        key_shrincs_public_key_cached(full, derivation.path_len))
      continue;
    if (!count && path && path_len) {
      memcpy(path, full, derivation.path_len * sizeof(*full));
      *path_len = derivation.path_len;
    }
    count++;
  }
  return count;
}

p2mr_psbt_result_t p2mr_psbt_plan_shrincs(const struct wally_psbt *psbt,
                                          size_t i, p2mr_shrincs_job_t **jobs,
                                          size_t *num_jobs) {
  unsigned char our_fp[BIP32_KEY_FINGERPRINT_LEN];
  if (!psbt || i >= psbt->num_inputs || !jobs || !num_jobs ||
      !key_get_fingerprint(our_fp))
    return P2MR_PSBT_ERR_INTERNAL;
  const struct wally_map *unknowns = &psbt->inputs[i].unknowns;
  for (size_t j = 0; j < unknowns->num_items; j++) {
    const struct wally_map_item *item = &unknowns->items[j];
    p2mr_shrincs_derivation_t derivation;
    if (item->key_len != 1 + P2MR_SHRINCS_KEY_LEN ||
        item->key[0] != PSBT_IN_SHRINCS_DERIVATION ||
        !p2mr_shrincs_derivation_parse(item->value, item->value_len,
                                       &derivation) ||
        memcmp(derivation.fingerprint, our_fp, sizeof(our_fp)) != 0)
      continue;
    p2mr_psbt_result_t result =
        plan_key(psbt, i, item, &derivation, jobs, num_jobs);
    if (result != P2MR_PSBT_OK && result != P2MR_PSBT_NONE)
      return result;
  }
  return P2MR_PSBT_OK;
}

/* Signs `msg` with the key of `job`: stateful when the job may and the state
 * reserves a counter, stateless otherwise or when that fails. Verified. */
static bool shrincs_sign(const p2mr_shrincs_job_t *job,
                         const unsigned char *msg, unsigned char *sig,
                         size_t *sig_len) {
  static const uint8_t ctx[] = SHRINCS_CONTEXT;
  const size_t ctx_len = sizeof(ctx) - 1;
  unsigned char seed[SHRINCS_SEED_LEN];
  unsigned char opt_rand[SHRINCS_OPT_RAND_LEN];
  uint16_t counter = 0;
  bool ok = false;
  if (!key_get_shrincs_seed(job->path, job->path_len, seed))
    return false;
  /* The state and the randomness may use the crypto lock the accelerator
   * holds: each is done before the accelerator is taken */
  if (job->stateful &&
      shrincs_state_reserve(job->path, job->path_len, &counter)) {
    shrincs_accel_begin();
    ok = shrincs_sign_stateful(seed, job->key, counter, msg, ctx, ctx_len, sig,
                               SHRINCS_SIG_LEN_MAX, sig_len) == SHRINCS_OK &&
         shrincs_verify(job->key, msg, ctx, ctx_len, sig, *sig_len);
    shrincs_accel_end();
  }
  if (!ok) {
    bool hedged = crypto_random_bytes(opt_rand, sizeof(opt_rand)) == CRYPTO_OK;
    shrincs_accel_begin();
    ok = shrincs_sign_stateless(seed, job->key, hedged ? opt_rand : NULL, msg,
                                ctx, ctx_len, sig, SHRINCS_SIG_LEN_MAX,
                                sig_len) == SHRINCS_OK &&
         shrincs_verify(job->key, msg, ctx, ctx_len, sig, *sig_len);
    shrincs_accel_end();
  }
  secure_memzero(seed, sizeof(seed));
  secure_memzero(opt_rand, sizeof(opt_rand));
  return ok;
}

bool p2mr_psbt_sign_shrincs(struct wally_psbt *psbt, const struct wally_tx *tx,
                            const p2mr_shrincs_job_t *job) {
  p2mr_leaf_t leaf;
  unsigned char msg[P2MR_HASH_LEN];
  unsigned char map_key[SHRINCS_SIG_KEY_LEN];
  size_t sig_len = 0;
  uint32_t sighash_type = input_sighash(psbt, job->input_index);
  if (!p2mr_psbt_find_leaf(psbt, job->input_index, job->leaf_hash, &leaf) ||
      !p2mr_psbt_sighash(psbt, tx, job->input_index, &leaf, KEY_VERSION_SHRINCS,
                         sighash_type, msg))
    return false;
  unsigned char *sig = malloc(SHRINCS_SIG_LEN_MAX + 1);
  bool ok = sig && shrincs_sign(job, msg, sig, &sig_len);
  if (ok && sighash_type != WALLY_SIGHASH_DEFAULT)
    sig[sig_len++] = (unsigned char)sighash_type;
  map_key[0] = PSBT_IN_SHRINCS_SIG;
  memcpy(map_key + 1, job->key, P2MR_SHRINCS_KEY_LEN);
  memcpy(map_key + 1 + P2MR_SHRINCS_KEY_LEN, job->leaf_hash, P2MR_HASH_LEN);
  ok = ok && wally_map_add(&psbt->inputs[job->input_index].unknowns, map_key,
                           sizeof(map_key), sig, sig_len) == WALLY_OK;
  free(sig);
  return ok;
}

size_t p2mr_psbt_shrincs_sig_count(const struct wally_psbt *psbt, size_t i) {
  size_t count = 0;
  const struct wally_map *unknowns = &psbt->inputs[i].unknowns;
  for (size_t j = 0; j < unknowns->num_items; j++)
    count += unknowns->items[j].key_len == SHRINCS_SIG_KEY_LEN &&
             unknowns->items[j].key[0] == PSBT_IN_SHRINCS_SIG;
  return count;
}
