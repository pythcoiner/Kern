/*
 * P2MR and SHRINCS PSBT tests (core/p2mr_fields.c, core/p2mr_psbt.c and the
 * P2MR paths of psbt_classify.c, psbt_sign.c and psbt_review.c).
 *
 * The sighash and field vectors are those of bip-hashcover-psbt.md at d262abd.
 * The PSBTs of p2mr_fixture.h come from bwk's updater for the descriptors
 * below, over the "abandon ... about" mnemonic (fingerprint 73c5da0a). Its
 * SHRINCS keys are the bdk_shrincs 0.1.0 vectors of test_key.c.
 */

#include "core/key.h"
#include "core/p2mr_psbt.h"
#include "core/psbt.h"
#include "core/psbt_review.h"
#include "core/registry.h"
#include "core/shrincs_state.h"
#include "core/storage.h"
#include "core/wallet.h"
#include "esp_err.h"
#include "p2mr_fixture.h"
#include "sim_nvs.h"
#include <shrincs.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wally_core.h>
#include <wally_crypto.h>
#include <wally_map.h>
#include <wally_psbt.h>
#include <wally_psbt_members.h>
#include <wally_transaction.h>

static int tests_run = 0;
static int tests_failed = 0;

static void check(const char *name, bool ok) {
  tests_run++;
  if (!ok)
    tests_failed++;
  printf("Testing: %s... %s\n", name, ok ? "PASS" : "FAIL");
}

/* ---------- storage stubs (registry persistence is never reached) ----------
 */

esp_err_t storage_save_descriptor(storage_location_t loc, const char *id,
                                  const uint8_t *data, size_t len,
                                  storage_descriptor_format_t format) {
  (void)loc;
  (void)id;
  (void)data;
  (void)len;
  (void)format;
  return ESP_OK;
}

esp_err_t storage_delete_descriptor(storage_location_t loc,
                                    const char *filename) {
  (void)loc;
  (void)filename;
  return ESP_OK;
}

esp_err_t storage_list_descriptors(storage_location_t loc,
                                   char ***filenames_out, int *count_out) {
  (void)loc;
  *filenames_out = NULL;
  *count_out = 0;
  return ESP_OK;
}

esp_err_t storage_load_descriptor(storage_location_t loc, const char *filename,
                                  uint8_t **data_out, size_t *len_out,
                                  storage_descriptor_format_t *format_out) {
  (void)loc;
  (void)filename;
  *data_out = NULL;
  *len_out = 0;
  *format_out = STORAGE_DESCRIPTOR_TXT;
  return -1;
}

void storage_free_file_list(char **files, int count) {
  (void)files;
  (void)count;
}

#define TEST_MNEMONIC                                                          \
  "abandon abandon abandon abandon abandon abandon abandon abandon abandon "   \
  "abandon abandon about"

#define H(n) ((n) | 0x80000000u)

#define OUR_XPUB                                                               \
  "xpub6FGioSb9PJJKoDqxLrGFu8RJdFEBU7RdpYQD3frUPZyiGbztkzZwbcaQDERXYHtEcbxzNv" \
  "T4wBR9A2xSBXccbdzokk5pfsH4Ej6b3MWWjK9"
#define COSIGNER_XPUB                                                          \
  "xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5J" \
  "aHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL"

/* mr(and_v(v:shrincs(QA),pk(A/<0;1>/ *))), QA our SHRINCS key */
#define D1                                                                     \
  "mr(and_v(v:shrincs([73c5da0a/87'/0'/0'/0]<0;1>/*),pk([73c5da0a/87'/0'/0'/"  \
  "0]" OUR_XPUB "/<0;1>/*)))"
/* QA in two leaves, beside A, then a cosigner's B */
#define D2                                                                     \
  "mr({and_v(v:shrincs([73c5da0a/87'/0'/0'/0]<0;1>/*),pk([73c5da0a/87'/0'/0'"  \
  "/0]" OUR_XPUB "/<0;1>/*)),and_v(v:shrincs([73c5da0a/87'/0'/0'/0]<0;1>/*),"  \
  "pk([deadbeef/87'/0'/1'/0]" COSIGNER_XPUB "/<0;1>/*))})"

/* QA at m/87'/0'/0'/0/0/0 and m/87'/0'/0'/0/0/1 */
static const char QA_00[] =
    "f851c38e72ea0ef4132d048ef5e4289a3a79543291281ea3e9513126847dae39c3e7b64f6"
    "c142d5fcb6af28a889e50a1";
static const char QA_01[] =
    "12e186e6990fd1fa66930082159ad7314fc9088e8f4c854b80c43221e5a7e6ac744dafb24"
    "2d9bc3921b53b6e34140c51";
/* The leaf of PSBT1, and the leaves of A and B in PSBT2 */
static const char LEAF_1[] =
    "ece7ede84ee50040ba59724b535f13913d410d3b0930bdc290cb19fa029c5bfe";
static const char LEAF_A[] =
    "7927a60f0e0298bf8d4446f69666708c3b36648bbb5518b6f8a074453a4eee3e";
static const char LEAF_B[] =
    "824ab3ba15ab98e6223318e72668662e5b0c8b71dd195f724c12f81728e05807";

static const uint32_t PATH_00[] = {H(87), H(0), H(0), 0, 0, 0};
static const uint32_t PATH_01[] = {H(87), H(0), H(0), 0, 0, 1};

static const psbt_sign_policy_t POLICY = {0};

static void hex_to(const char *hex, unsigned char *out, size_t len) {
  size_t written = 0;
  if (wally_hex_to_bytes(hex, out, len, &written) != WALLY_OK ||
      written != len) {
    printf("ABORT: bad hex %s\n", hex);
    exit(1);
  }
}

static unsigned char *hex_alloc(const char *hex, size_t *len) {
  *len = strlen(hex) / 2;
  unsigned char *bytes = malloc(*len ? *len : 1);
  hex_to(hex, bytes, *len);
  return bytes;
}

/* Parsed as Kern parses a request */
static psbt_parse_result_t parse_bytes(const unsigned char *bytes, size_t len,
                                       struct wally_psbt **psbt) {
  return psbt_parse_payload_result(bytes, len, psbt);
}

static struct wally_psbt *load(const char *hex) {
  size_t len = 0;
  unsigned char *bytes = hex_alloc(hex, &len);
  struct wally_psbt *psbt = NULL;
  if (parse_bytes(bytes, len, &psbt) != PSBT_PARSE_OK) {
    printf("ABORT: fixture does not parse\n");
    exit(1);
  }
  free(bytes);
  return psbt;
}

/* `psbt` serialized then parsed again as a request */
static psbt_parse_result_t reparse(const struct wally_psbt *psbt) {
  size_t len = 0, written = 0;
  struct wally_psbt *again = NULL;
  if (wally_psbt_get_length(psbt, 0, &len) != WALLY_OK)
    return PSBT_PARSE_INVALID;
  unsigned char *bytes = malloc(len);
  psbt_parse_result_t result =
      wally_psbt_to_bytes(psbt, 0, bytes, len, &written) == WALLY_OK
          ? parse_bytes(bytes, written, &again)
          : PSBT_PARSE_INVALID;
  wally_psbt_free(again);
  free(bytes);
  return result;
}

static const struct wally_map_item *find_type(const struct wally_map *map,
                                              unsigned char type) {
  for (size_t j = 0; j < map->num_items; j++)
    if (map->items[j].key_len && map->items[j].key[0] == type)
      return &map->items[j];
  return NULL;
}

/* The PSBT_IN_SHRINCS_SIG of `key_hex` on `leaf_hex` */
static const struct wally_map_item *shrincs_sig(const struct wally_psbt *psbt,
                                                const char *key_hex,
                                                const char *leaf_hex) {
  unsigned char key[1 + 48 + 32];
  size_t found = 0;
  key[0] = PSBT_IN_SHRINCS_SIG;
  hex_to(key_hex, key + 1, 48);
  hex_to(leaf_hex, key + 49, 32);
  if (wally_map_find(&psbt->inputs[0].unknowns, key, sizeof(key), &found) !=
          WALLY_OK ||
      !found)
    return NULL;
  return &psbt->inputs[0].unknowns.items[found - 1];
}

/* Every PSBT_IN_TAP_SCRIPT_SIG and PSBT_IN_SHRINCS_SIG of input 0 verifies
 * against its leaf's sighash, and there are `secp` and `shrincs` of them */
static bool signatures_verify(const struct wally_psbt *psbt, size_t secp,
                              size_t shrincs) {
  static const unsigned char ctx[] = "bitcoin/tapscript";
  const struct wally_psbt_input *in = &psbt->inputs[0];
  struct wally_tx *tx = psbt_tx_alloc(psbt);
  bool ok = tx && in->taproot_leaf_signatures.num_items == secp &&
            p2mr_psbt_shrincs_sig_count(psbt, 0) == shrincs;
  for (size_t j = 0; ok && j < in->taproot_leaf_signatures.num_items; j++) {
    const struct wally_map_item *item = &in->taproot_leaf_signatures.items[j];
    unsigned char sighash[32];
    p2mr_leaf_t leaf;
    ok = p2mr_psbt_find_leaf(psbt, 0, item->key + 32, &leaf) &&
         p2mr_psbt_sighash(psbt, tx, 0, &leaf, 0, WALLY_SIGHASH_DEFAULT,
                           sighash) &&
         item->value_len == EC_SIGNATURE_LEN &&
         wally_ec_sig_verify(item->key, 32, sighash, sizeof(sighash),
                             EC_FLAG_SCHNORR, item->value,
                             item->value_len) == WALLY_OK;
  }
  for (size_t j = 0; ok && j < in->unknowns.num_items; j++) {
    const struct wally_map_item *item = &in->unknowns.items[j];
    unsigned char sighash[32];
    p2mr_leaf_t leaf;
    if (item->key[0] != PSBT_IN_SHRINCS_SIG)
      continue;
    ok = p2mr_psbt_find_leaf(psbt, 0, item->key + 49, &leaf) &&
         p2mr_psbt_sighash(psbt, tx, 0, &leaf, 3, WALLY_SIGHASH_DEFAULT,
                           sighash) &&
         shrincs_verify(item->key + 1, sighash, ctx, sizeof(ctx) - 1,
                        item->value, item->value_len);
  }
  wally_tx_free(tx);
  return ok;
}

static size_t sign(struct wally_psbt *psbt, psbt_sign_result_t *result) {
  return psbt_sign(psbt, false, POLICY, result);
}

/* The counter of the only counter record */
static uint16_t only_counter(void) {
  shrincs_state_counter_t *counters = NULL;
  size_t count = 0;
  uint16_t counter = 0xffff;
  if (shrincs_state_list(&counters, &count) && count == 1)
    counter = counters[0].counter;
  free(counters);
  return counter;
}

/* ---------- vectors ---------- */

static const char VECTOR_TX[] =
    "02000000020101010101010101010101010101010101010101010101010101010101010101"
    "0000000000fdffffff020202020202020202020202020202020202020202020202020202"
    "02020202020100000000ffffffff02f04902000000000016001407070707070707070707"
    "07070707070707070707e0220200000000002252200909090909090909090909090909"
    "09090909090909090909090909090909090900000000";
#define VECTOR_P2MR                                                            \
  "52200909090909090909090909090909090909090909090909090909090909090909"

static void test_sighash_vectors(void) {
  struct wally_tx *tx = NULL;
  struct wally_psbt *psbt = NULL;
  unsigned char spk[34];
  hex_to(VECTOR_P2MR, spk, sizeof(spk));
  bool ok = wally_tx_from_hex(VECTOR_TX, 0, &tx) == WALLY_OK &&
            wally_psbt_from_tx(tx, 0, 0, &psbt) == WALLY_OK;
  const uint64_t values[] = {100000, 200000};
  for (size_t i = 0; ok && i < 2; i++) {
    struct wally_tx_output *utxo = NULL;
    ok = wally_tx_output_init_alloc(values[i], spk, sizeof(spk), &utxo) ==
             WALLY_OK &&
         wally_psbt_set_input_witness_utxo(psbt, i, utxo) == WALLY_OK;
    wally_tx_output_free(utxo);
  }
  check("vectors: the transaction and its prevouts load", ok);

  static const unsigned char script[] = {0x51};
  p2mr_leaf_t leaf = {.script = script, .script_len = 1};
  const struct {
    size_t index;
    uint32_t sighash, key_version;
    const char *expected;
  } cases[] = {
      {1, 0x00, 0,
       "49fee82ba73dffd151d0daa3db20baafe49165c32fbb89daf01c935d18eb3a70"},
      {1, 0x00, 3,
       "3e73a3be1ca5fd5d998a806c61f2bdffffd8da449de8237940d29129016ca6da"},
      {0, 0x81, 3,
       "153e8456af871e1d68aa5336680960fb1a4965773e92b6a40cc422051a797cdd"},
  };
  for (size_t c = 0; ok && c < sizeof(cases) / sizeof(cases[0]); c++) {
    unsigned char sighash[32], expected[32];
    char name[96];
    hex_to(cases[c].expected, expected, sizeof(expected));
    snprintf(name, sizeof(name), "sighash vector: input %zu, 0x%02x, key %u",
             cases[c].index, (unsigned)cases[c].sighash,
             (unsigned)cases[c].key_version);
    check(name,
          p2mr_psbt_sighash(psbt, tx, cases[c].index, &leaf,
                            cases[c].key_version, cases[c].sighash, sighash) &&
              memcmp(sighash, expected, sizeof(expected)) == 0);
  }

  /* Kern signs no annex: the last vector goes through libwally alone */
  struct wally_map scripts = {0};
  unsigned char sighash[32], expected[32];
  static const unsigned char annex[] = {0x50, 0x01};
  hex_to("1b58d9ef5bbf2ec842216794b259ce336f2a278e61107bd1acd98ade0f65b371",
         expected, sizeof(expected));
  ok = ok && wally_map_init(2, NULL, &scripts) == WALLY_OK &&
       wally_map_add_integer(&scripts, 0, spk, sizeof(spk)) == WALLY_OK &&
       wally_map_add_integer(&scripts, 1, spk, sizeof(spk)) == WALLY_OK &&
       wally_tx_get_btc_taproot_signature_hash(
           tx, 1, &scripts, values, 2, script, 1, 3, WALLY_NO_CODESEPARATOR,
           annex, sizeof(annex), 0x03, 0, sighash, 32) == WALLY_OK;
  check("sighash vector: input 1, annex 5001, 0x03, key 3",
        ok && memcmp(sighash, expected, sizeof(expected)) == 0);
  wally_map_clear(&scripts);
  wally_psbt_free(psbt);
  wally_tx_free(tx);
}

static bool leaf_item_parses(const char *key_hex, const char *value_hex,
                             p2mr_leaf_t *leaf) {
  size_t key_len = 0, value_len = 0;
  unsigned char *key = hex_alloc(key_hex, &key_len);
  unsigned char *value = hex_alloc(value_hex, &value_len);
  struct wally_map_item item = {
      .key = key, .key_len = key_len, .value = value, .value_len = value_len};
  bool ok = p2mr_leaf_parse(&item, leaf);
  free(key);
  free(value);
  return ok;
}

static bool sig_value_valid(unsigned char first, size_t fill, int last) {
  size_t len = 1 + fill + (last >= 0);
  unsigned char *value = malloc(len);
  value[0] = first;
  memset(value + 1, 0xab, fill);
  if (last >= 0)
    value[len - 1] = (unsigned char)last;
  bool ok = p2mr_shrincs_sig_valid(value, len);
  free(value);
  return ok;
}

static void test_field_vectors(void) {
  p2mr_leaf_t leaf;
  check("field 0x24: control block c1, script 5101, leaf version c0",
        leaf_item_parses("24c1", "5101c0", &leaf) && leaf.script_len == 2 &&
            leaf.control_len == 1);
  check("field 0x24: refused, leaf version c2 beside control byte c1",
        !leaf_item_parses(
            "24c1010101010101010101010101010101010101010101010101010101010101"
            "0101",
            "51c2", &leaf));
  check("field 0x24: refused, control byte c0",
        !leaf_item_parses("24c0", "51c0", &leaf));
  check("field 0x24: refused, control block of 1 + 31 bytes",
        !leaf_item_parses(
            "24c1010101010101010101010101010101010101010101010101010101010101"
            "01",
            "51c0", &leaf));

  size_t len = 0;
  unsigned char root[32], expected[32];
  unsigned char *tree = hex_alloc("01c002510002c002510202c0025101", &len);
  hex_to("b906652bb3b5a9b09f0feb2d3479927c32b143d949dc3c5c95933925bfeb0518",
         expected, sizeof(expected));
  check("field 0x0b: leaves 5100 at 1, 5102 and 5101 at 2",
        p2mr_tree_root(tree, len, root) && memcmp(root, expected, 32) == 0);
  check("field 0x0b: refused, a leaf missing",
        !p2mr_tree_root(tree, len - 5, root));
  free(tree);

  p2mr_shrincs_derivation_t derivation;
  unsigned char *value = hex_alloc(
      "0207070707070707070707070707070707070707070707070707070707070707"
      "0708080808080808080808080808080808080808080808080808080808080808"
      "08deadbeef570000800100008000000080000000000100000005000000",
      &len);
  check("field 0x25/0x0c: two leaf hashes, deadbeef, m/87'/1'/0'/0/1/5",
        p2mr_shrincs_derivation_parse(value, len, &derivation) &&
            derivation.num_leaf_hashes == 2 && derivation.path_len == 6 &&
            derivation.leaf_hashes[32] == 0x08 &&
            derivation.fingerprint[0] == 0xde && derivation.path[0] == 0x57 &&
            derivation.path[23] == 0x00 && derivation.path[20] == 0x05);
  free(value);
  value = hex_alloc(
      "00deadbeef570000800100008000000080000000000100000000000000", &len);
  check("field 0x25/0x0c: refused, no leaf hash",
        !p2mr_shrincs_derivation_parse(value, len, &derivation));
  free(value);

  check("field 0x26: fe, 547 bytes, then hash type 83",
        sig_value_valid(0xfe, 547, 0x83));
  check("field 0x26: fe and 547 bytes", sig_value_valid(0xfe, 547, -1));
  check("field 0x26: ff and 5776 bytes", sig_value_valid(0xff, 5776, -1));
  check("field 0x26: refused, fe and 546 bytes",
        !sig_value_valid(0xfe, 546, -1));
  check("field 0x26: refused, ff, 5776 bytes, then 00",
        !sig_value_valid(0xff, 5776, 0x00));
  check("field 0x26: refused, ff, 5776 bytes, then 04",
        !sig_value_valid(0xff, 5776, 0x04));
  check("field 0x26: refused, ff, 5776 bytes, then 80",
        !sig_value_valid(0xff, 5776, 0x80));
}

/* ---------- PSBTs ---------- */

static void test_claims(void) {
  struct wally_psbt *psbt = load(PSBT1_HEX);
  input_ownership_t in = psbt_classify_input(psbt, 0, false);
  check("claim: PSBT1's input is D1's at position 0, index 0",
        in.ownership == PSBT_OWNERSHIP_OWNED_SAFE &&
            in.claim.kind == CLAIM_REGISTRY &&
            strcmp(in.claim.registry.entry->id, "d1") == 0 &&
            in.claim.registry.multi_index == 0 &&
            in.claim.registry.child_num == 0);
  output_ownership_t change = psbt_classify_output(psbt, 1, false);
  check("change: PSBT1's output 1 is D1's at position 1, index 0",
        change.ownership == PSBT_OWNERSHIP_OWNED_SAFE &&
            strcmp(change.source.registry.entry->id, "d1") == 0 &&
            change.source.registry.multi_index == 1 &&
            change.source.registry.child_num == 0);
  check("change: the P2WPKH output is not ours",
        psbt_classify_output(psbt, 0, false).ownership ==
            PSBT_OWNERSHIP_EXTERNAL);
  wally_psbt_free(psbt);

  psbt = load(PSBT2_HEX);
  in = psbt_classify_input(psbt, 0, false);
  change = psbt_classify_output(psbt, 1, false);
  check("claim: PSBT2's input is D2's at position 0, index 1",
        in.ownership == PSBT_OWNERSHIP_OWNED_SAFE &&
            strcmp(in.claim.registry.entry->id, "d2") == 0 &&
            in.claim.registry.child_num == 1);
  check("change: PSBT2's output 1 is D2's at position 1, index 1",
        change.ownership == PSBT_OWNERSHIP_OWNED_SAFE &&
            change.source.registry.multi_index == 1 &&
            change.source.registry.child_num == 1);
  wally_psbt_free(psbt);
}

static void tamper_tree(struct wally_psbt *psbt) {
  const struct wally_map_item *tree =
      find_type(&psbt->outputs[1].unknowns, PSBT_OUT_P2MR_TREE);
  tree->value[tree->value_len - 2] ^= 1;
}

static void tamper_change_key(struct wally_psbt *psbt) {
  const struct wally_map_item *key =
      find_type(&psbt->outputs[1].unknowns, PSBT_OUT_SHRINCS_DERIVATION);
  key->key[1] ^= 1;
}

static void test_change_tampered(void) {
  struct wally_psbt *psbt = load(PSBT1_HEX);
  tamper_tree(psbt);
  check("change: refused, a tree that does not rebuild the output's root",
        psbt_classify_output(psbt, 1, false).ownership ==
            PSBT_OWNERSHIP_EXPECTED_OWNED);
  wally_psbt_free(psbt);

  psbt = load(PSBT1_HEX);
  tamper_change_key(psbt);
  check("change: refused, our SHRINCS key tampered with",
        psbt_classify_output(psbt, 1, false).ownership ==
            PSBT_OWNERSHIP_EXPECTED_OWNED);
  wally_psbt_free(psbt);
}

/* Before any signing generated it: QA's key is the one the review would
 * generate, and once generated nothing is left */
static void test_keys_to_generate(void) {
  struct wally_psbt *psbt = load(PSBT1_HEX);
  uint32_t path[KEY_MAX_DERIVATION_DEPTH];
  size_t path_len = 0;
  unsigned char key[SHRINCS_PUBKEY_LEN];
  check("keys to generate: QA's, not yet generated",
        !key_shrincs_public_key_cached(PATH_00, 6) &&
            p2mr_psbt_shrincs_keys_to_generate(psbt, 0, path, &path_len) == 1 &&
            path_len == 6 && memcmp(path, PATH_00, sizeof(PATH_00)) == 0);
  check("keys to generate: none once QA's is generated",
        key_get_shrincs_public_key(PATH_00, 6, key) &&
            key_shrincs_public_key_cached(PATH_00, 6) &&
            p2mr_psbt_shrincs_keys_to_generate(psbt, 0, NULL, NULL) == 0);
  wally_psbt_free(psbt);
}

static void test_stateless_import(void) {
  psbt_sign_result_t result;
  struct wally_psbt *psbt = load(PSBT1_HEX);
  size_t added = sign(psbt, &result);
  const struct wally_map_item *sig = shrincs_sig(psbt, QA_00, LEAF_1);
  check("imported mnemonic: A and QA sign PSBT1",
        added == 2 && result.attempted == 1 && result.signed_ok == 1);
  check("imported mnemonic: QA signs stateless",
        sig && sig->value_len == SHRINCS_STATELESS_SIG_LEN &&
            sig->value[0] == SHRINCS_STATELESS_INDICATOR);
  check("imported mnemonic: every signature verifies",
        signatures_verify(psbt, 1, 1));
  check("imported mnemonic: no counter",
        !shrincs_state_can_reserve(PATH_00, 6));
  wally_psbt_free(psbt);
}

static void test_stateful(void) {
  psbt_sign_result_t result;
  check("generated: the mnemonic is marked generated and QA issued",
        shrincs_state_mark_generated() && shrincs_state_issue(PATH_00, 6));

  struct wally_psbt *psbt = load(PSBT1_HEX);
  (void)sign(psbt, &result);
  const struct wally_map_item *sig = shrincs_sig(psbt, QA_00, LEAF_1);
  check("generated: QA signs at counter 0", result.signed_ok == 1 && sig &&
                                                sig->value_len == 548 &&
                                                sig->value[0] == 0xfe);
  check("generated: every signature verifies", signatures_verify(psbt, 1, 1));
  check("generated: the next counter is 1", only_counter() == 1);
  wally_psbt_free(psbt);

  psbt = load(PSBT1_HEX);
  (void)sign(psbt, &result);
  sig = shrincs_sig(psbt, QA_00, LEAF_1);
  check("generated: QA signs at counter 1 next", result.signed_ok == 1 && sig &&
                                                     sig->value_len == 564 &&
                                                     sig->value[0] == 0xfd);
  check("generated: the second signature verifies",
        signatures_verify(psbt, 1, 1));
  wally_psbt_free(psbt);
}

static void test_two_leaves(void) {
  psbt_sign_result_t result;
  check("two leaves: QA at index 1 issued", shrincs_state_issue(PATH_01, 6));

  struct wally_psbt *psbt = load(PSBT2_HEX);
  psbt_owners_t owners;
  psbt_review_t review;
  bool listed = psbt_review_classify_owners(psbt, false, &owners) &&
                psbt_review_collect(psbt, false, &owners, &review) &&
                review.num_shrincs == 2 && !review.shrincs[0].stateful &&
                !review.shrincs[1].stateful;
  check("two leaves: the review lists two stateless SHRINCS signatures",
        listed);
  psbt_review_free(&review);
  psbt_review_free_owners(&owners);

  (void)sign(psbt, &result);
  const struct wally_map_item *a = shrincs_sig(psbt, QA_01, LEAF_A);
  const struct wally_map_item *b = shrincs_sig(psbt, QA_01, LEAF_B);
  check("two leaves: QA signs both leaves stateless",
        result.signed_ok == 1 && a && b &&
            a->value[0] == SHRINCS_STATELESS_INDICATOR &&
            b->value[0] == SHRINCS_STATELESS_INDICATOR);
  check("two leaves: A signs its leaf, and every signature verifies",
        signatures_verify(psbt, 1, 2));
  check("two leaves: no counter spent", shrincs_state_can_reserve(PATH_01, 6));
  wally_psbt_free(psbt);

  psbt = load(PSBT2_ONE_HEX);
  (void)sign(psbt, &result);
  a = shrincs_sig(psbt, QA_01, LEAF_A);
  check("one leaf asked: QA signs it at counter 0",
        a && a->value[0] == 0xfe && signatures_verify(psbt, 1, 1));
  wally_psbt_free(psbt);
}

static struct wally_map_item *leaf_field(struct wally_psbt *psbt) {
  return (struct wally_map_item *)find_type(&psbt->inputs[0].unknowns,
                                            PSBT_IN_P2MR_LEAF_SCRIPT);
}

static void test_refusals(void) {
  struct wally_psbt *psbt = load(PSBT2_ONE_HEX);
  leaf_field(psbt)->key[5] ^= 1;
  check("refused: a leaf not under the root the input spends",
        reparse(psbt) == PSBT_PARSE_P2MR);
  wally_psbt_free(psbt);

  psbt = load(PSBT1_HEX);
  struct wally_map_item *leaf = leaf_field(psbt);
  leaf->value[leaf->value_len - 1] = 0xc2;
  check("refused: leaf version c2 in PSBT_IN_P2MR_LEAF_SCRIPT",
        reparse(psbt) == PSBT_PARSE_P2MR);
  wally_psbt_free(psbt);

  static const unsigned char internal[32] = {0x02};
  psbt = load(PSBT1_HEX);
  check("refused: PSBT_IN_TAP_INTERNAL_KEY on a P2MR input",
        wally_psbt_input_set_taproot_internal_key(
            &psbt->inputs[0], internal, sizeof(internal)) == WALLY_OK &&
            reparse(psbt) == PSBT_PARSE_P2MR);
  wally_psbt_free(psbt);

  /* QA at index 1 under the path of index 0 */
  psbt_sign_result_t result;
  psbt = load(PSBT1_HEX);
  const struct wally_map_item *derivation =
      find_type(&psbt->inputs[0].unknowns, PSBT_IN_SHRINCS_DERIVATION);
  hex_to(QA_01, derivation->key + 1, 48);
  check("refused: a PSBT_IN_SHRINCS_DERIVATION key of ours that is not",
        reparse(psbt) == PSBT_PARSE_OK && sign(psbt, &result) == 0 &&
            psbt->inputs[0].taproot_leaf_signatures.num_items == 0 &&
            p2mr_psbt_shrincs_sig_count(psbt, 0) == 0);
  wally_psbt_free(psbt);
}

static void test_trim(void) {
  psbt_sign_result_t result;
  struct wally_psbt *psbt = load(PSBT1_HEX);
  (void)sign(psbt, &result);
  const struct wally_map *unknowns = &psbt->inputs[0].unknowns;
  check("trim: the signed PSBT1 trims", psbt_trim(psbt));
  check("trim: the leaf, the SHRINCS derivation and signature are kept",
        unknowns->num_items == 3 &&
            find_type(unknowns, PSBT_IN_P2MR_LEAF_SCRIPT) &&
            find_type(unknowns, PSBT_IN_SHRINCS_DERIVATION) &&
            shrincs_sig(psbt, QA_00, LEAF_1) &&
            psbt->inputs[0].taproot_leaf_signatures.num_items == 1);
  wally_psbt_free(psbt);
}

int main(void) {
  char dir[] = "/tmp/kern_p2mr_psbt_XXXXXX";
  if (!mkdtemp(dir)) {
    perror("mkdtemp");
    return 1;
  }
  sim_nvs_set_data_dir(dir);
  if (wally_init(0) != WALLY_OK ||
      !key_load_from_mnemonic(TEST_MNEMONIC, "", false) ||
      !wallet_init(WALLET_NETWORK_MAINNET) ||
      !registry_add_from_string("d1", D1, STORAGE_FLASH, false) ||
      !registry_add_from_string("d2", D2, STORAGE_FLASH, false)) {
    printf("ABORT: cannot load the mnemonic and descriptors\n");
    return 1;
  }
  printf("=== p2mr_psbt tests ===\n\n");

  test_keys_to_generate();
  test_sighash_vectors();
  test_field_vectors();
  test_claims();
  test_change_tampered();
  test_stateless_import();
  test_stateful();
  test_two_leaves();
  test_refusals();
  test_trim();

  printf("\nResults: %d passed, %d failed\n", tests_run - tests_failed,
         tests_failed);
  return tests_failed == 0 ? 0 : 1;
}
