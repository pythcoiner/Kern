/*
 * SHRINCS descriptor tests (core/shrincs_descriptor.c).
 *
 * mr() descriptors of the "abandon ... about" mnemonic (fingerprint 73c5da0a)
 * and a cosigner deadbeef, resolved at an address. Our SHRINCS keys are the
 * bdk_shrincs 0.1.0 vectors of test_key.c. key_get_shrincs_public_key is
 * wrapped to count the keys generated.
 */

#include "core/key.h"
#include "core/shrincs_descriptor.h"
#include "core/wallet.h"
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wally_address.h>
#include <wally_core.h>
#include <wally_descriptor.h>

static int tests_run = 0;
static int tests_failed = 0;

static void check(const char *name, bool ok) {
  tests_run++;
  if (!ok)
    tests_failed++;
  printf("Testing: %s... %s\n", name, ok ? "PASS" : "FAIL");
}

/* descriptor_parse.c reads the wallet network */
wallet_network_t wallet_get_network(void) { return WALLET_NETWORK_MAINNET; }

static int keys_generated = 0;

bool __real_key_get_shrincs_public_key(const uint32_t *path, size_t path_depth,
                                       unsigned char *pubkey_out);

bool __wrap_key_get_shrincs_public_key(const uint32_t *path, size_t path_depth,
                                       unsigned char *pubkey_out) {
  keys_generated++;
  return __real_key_get_shrincs_public_key(path, path_depth, pubkey_out);
}

#define TEST_MNEMONIC                                                          \
  "abandon abandon abandon abandon abandon abandon abandon abandon abandon "   \
  "abandon abandon about"

#define H(n) ((n) | 0x80000000u)

/* m/87'/0'/0'/0 of the test mnemonic */
#define OUR_XPUB                                                               \
  "xpub6FGioSb9PJJKoDqxLrGFu8RJdFEBU7RdpYQD3frUPZyiGbztkzZwbcaQDERXYHtEcbxzNv" \
  "T4wBR9A2xSBXccbdzokk5pfsH4Ej6b3MWWjK9"
#define COSIGNER_XPUB                                                          \
  "xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5J" \
  "aHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL"

/* An xpub, our SHRINCS key, a cosigner's SHRINCS key and xpub */
#define MR_DESC                                                                \
  "mr({pk([73c5da0a/87'/0'/0'/0]" OUR_XPUB "/<0;1>/*),and_v(v:shrincs([73c5da" \
  "0a/87'/0'/0'/0]<0;1>/*),and_v(v:shrincs([deadbeef/87'/0'/0'/0]<0;1>/*),pk(" \
  "[deadbeef/87'/0'/1'/0]" COSIGNER_XPUB "/<0;1>/*)))})"

/* Our SHRINCS key twice, another of ours (m/87'/0'/0'/7/0/0 at 0, 0) and an
 * xpub, no cosigner */
#define MR_OWN_DESC                                                            \
  "mr({and_v(v:shrincs([73c5da0a/87'/0'/0'/0]<0;1>/*),pk([73c5da0a/87'/0'/0'/" \
  "0]" OUR_XPUB "/<0;1>/*)),multi_shrincs(1,[73c5da0a/87'/0'/0'/0]<0;1>/*,[73" \
  "c5da0a/87'/0'/0'/7]<0;1>/*)})"

/* m/87'/0'/0'/0/0/0, m/87'/0'/0'/0/0/1 and m/87'/0'/0'/0/1/0 */
static const char OUR_KEY_00[] =
    "f851c38e72ea0ef4132d048ef5e4289a3a79543291281ea3e9513126847dae39c3e7b64f6"
    "c142d5fcb6af28a889e50a1";
static const char OUR_KEY_01[] =
    "12e186e6990fd1fa66930082159ad7314fc9088e8f4c854b80c43221e5a7e6ac744dafb24"
    "2d9bc3921b53b6e34140c51";
static const char OUR_KEY_10[] =
    "abc30f1f4a41a36bf411ea83ce998fd62d0ba1d2c3e11f21681cc800c6456f7a25a1d558c"
    "ac71469413f25e932a98e4f";

/* What MR_DESC and MR_OWN_DESC pay, from rust-miniscript's hashcover branch
 * (mr_addr over Descriptor::at_derivation_index_with_resolver) given the same
 * SHRINCS keys */
#define ADDR_00 "bc1zmpzfqy62kx6g5ct2twwssnv8cjvwpgc5u7utc65l94l2xgx4zxdscz7jmh"
#define SCRIPT_00                                                              \
  "5220d84490134ab1b48a616a5b9d084d87c498e0a314e7b8bc6a9f2d7ea320d5119b"
#define ADDR_01 "bc1zpkzv3s3uwuvj52znl9ku82zyq825p2a99hvyk3vh8apva6ud60gqwdwftp"
#define SCRIPT_01                                                              \
  "52200d84c8c23c77192a2853f96dc3a84401d540aba52dd84b45973f42ceeb8dd3d0"
#define ADDR_10 "bc1zpd9hy2svqcfmfr6992nyhn8h9jgve74htfqpwf3qm5jdhdeehq2sfuq5u8"
#define SCRIPT_10                                                              \
  "52200b4b722a0c0613b48f452aa64bccf72c90ccfab75a40172620dd24dbb739b815"
#define ADDR_OWN_00                                                            \
  "bc1z9ed4upr7yytkph2elv4rfwjuqd2cppf3v4ktj6up9msx5q8r7fuqxktdah"
#define SCRIPT_OWN_00                                                          \
  "52202e5b5e047e211760dd59fb2a34ba5c0355808531656cb96b812ee06a00e3f278"

static const unsigned char COSIGNER_FP[4] = {0xde, 0xad, 0xbe, 0xef};
static const unsigned char OUR_FP[4] = {0x73, 0xc5, 0xda, 0x0a};

static const uint32_t PATH_00[] = {H(87), H(0), H(0), 0, 0, 0};
static const uint32_t PATH_01[] = {H(87), H(0), H(0), 0, 0, 1};
static const uint32_t PATH_10[] = {H(87), H(0), H(0), 0, 1, 0};
#define DEPTH (sizeof(PATH_00) / sizeof(PATH_00[0]))

/* Cosigner SHRINCS keys: 48 bytes of 0x11, 0x22 and 0x33 */
static unsigned char COSIGNER_KEY_00[SHRINCS_PUBKEY_LEN];
static unsigned char COSIGNER_KEY_01[SHRINCS_PUBKEY_LEN];
static unsigned char COSIGNER_KEY_10[SHRINCS_PUBKEY_LEN];

static unsigned char our_key_00[SHRINCS_PUBKEY_LEN];

static struct wally_descriptor *parse(const char *text) {
  struct wally_descriptor *desc = NULL;
  if (wally_descriptor_parse(text, NULL, WALLY_NETWORK_BITCOIN_MAINNET, 0,
                             &desc) != WALLY_OK) {
    printf("cannot parse %s\n", text);
    exit(1);
  }
  return desc;
}

static bool hex_is(const unsigned char *bytes, size_t len, const char *hex) {
  char *text = NULL;
  bool same = wally_hex_from_bytes(bytes, len, &text) == WALLY_OK &&
              strcmp(text, hex) == 0;
  wally_free_string(text);
  return same;
}

static shrincs_descriptor_key_t cosigner(const uint32_t *path,
                                         const unsigned char *key) {
  shrincs_descriptor_key_t entry = {
      .path = path, .path_len = DEPTH, .key = key};
  memcpy(entry.fingerprint, COSIGNER_FP, sizeof(entry.fingerprint));
  return entry;
}

/* Resolves `desc` and checks the address, scriptPubKey and key count */
static void check_output(const char *name, struct wally_descriptor *desc,
                         uint32_t multi_index, uint32_t child_num,
                         const shrincs_descriptor_key_t *keys, size_t num_keys,
                         const char *address, const char *script,
                         bool foreign_keys, int generated) {
  shrincs_descriptor_output_t out;
  char label[160];
  keys_generated = 0;
  shrincs_resolve_result_t result = shrincs_descriptor_resolve(
      desc, multi_index, child_num, keys, num_keys, &out);
  snprintf(label, sizeof(label), "%s: resolved", name);
  check(label, result == SHRINCS_RESOLVE_OK);
  if (result != SHRINCS_RESOLVE_OK)
    return;
  snprintf(label, sizeof(label), "%s: address", name);
  check(label, strcmp(out.address, address) == 0);
  snprintf(label, sizeof(label), "%s: scriptPubKey", name);
  check(label, hex_is(out.script, out.script_len, script));
  snprintf(label, sizeof(label), "%s: cosigner keys %s", name,
           foreign_keys ? "used" : "unused");
  check(label, out.foreign_keys == foreign_keys);
  snprintf(label, sizeof(label), "%s: %d of our keys generated", name,
           generated);
  check(label, keys_generated == generated);
  wally_free_string(out.address);
}

static shrincs_resolve_result_t
resolve(struct wally_descriptor *desc, uint32_t multi_index, uint32_t child_num,
        const shrincs_descriptor_key_t *keys, size_t num_keys) {
  shrincs_descriptor_output_t out;
  shrincs_resolve_result_t result = shrincs_descriptor_resolve(
      desc, multi_index, child_num, keys, num_keys, &out);
  if (result == SHRINCS_RESOLVE_OK)
    wally_free_string(out.address);
  return result;
}

static void test_key_path(void) {
  struct wally_descriptor *desc = parse(MR_DESC);
  uint32_t path[KEY_MAX_DERIVATION_DEPTH];
  size_t len = 0;
  check("key path: our SHRINCS key at position 1, index 5",
        shrincs_descriptor_key_path(desc, 1, 1, 5, path, &len) && len == 6 &&
            path[0] == H(87) && path[1] == H(0) && path[2] == H(0) &&
            path[3] == 0 && path[4] == 1 && path[5] == 5);
  check("key path: no position 2",
        !shrincs_descriptor_key_path(desc, 1, 2, 0, path, &len));
  wally_descriptor_free(desc);

  desc = parse("mr(shrincs([73c5da0a/87'/0'/0'/0/1/2/3/4/5]<0;1>/*))");
  check("key path: 11 steps do not fit",
        !shrincs_descriptor_key_path(desc, 0, 0, 0, path, &len));
  check("paths fit: 11 steps do not", !shrincs_descriptor_paths_fit(desc));
  wally_descriptor_free(desc);

  desc = parse(MR_DESC);
  check("paths fit: every key of MR_DESC", shrincs_descriptor_paths_fit(desc));
  check("derived keys: MR_DESC holds some",
        shrincs_descriptor_has_derived_keys(desc));
  wally_descriptor_free(desc);

  desc = parse("tr([73c5da0a/86'/0'/0']" OUR_XPUB "/<0;1>/*)");
  check("derived keys: none in a tr()",
        !shrincs_descriptor_has_derived_keys(desc) &&
            shrincs_descriptor_paths_fit(desc));
  wally_descriptor_free(desc);
}

static void test_resolve(void) {
  struct wally_descriptor *desc = parse(MR_DESC);
  shrincs_descriptor_key_t keys[] = {
      cosigner(PATH_00, COSIGNER_KEY_00),
      cosigner(PATH_01, COSIGNER_KEY_01),
      cosigner(PATH_10, COSIGNER_KEY_10),
  };
  size_t num_keys = sizeof(keys) / sizeof(keys[0]);

  check_output("receive 0", desc, 0, 0, keys, num_keys, ADDR_00, SCRIPT_00,
               true, 1);
  check_output("receive 1", desc, 0, 1, keys, num_keys, ADDR_01, SCRIPT_01,
               true, 1);
  check_output("change 0", desc, 1, 0, keys, num_keys, ADDR_10, SCRIPT_10, true,
               1);

  keys_generated = 0;
  check("no key for the cosigner's SHRINCS key: missing key",
        resolve(desc, 0, 0, keys + 1, 2) == SHRINCS_RESOLVE_ERR_MISSING_KEY);
  check("no table: missing key",
        resolve(desc, 0, 0, NULL, 0) == SHRINCS_RESOLVE_ERR_MISSING_KEY);
  shrincs_descriptor_key_t other_path = cosigner(PATH_01, COSIGNER_KEY_00);
  check("a cosigner key at another path: missing key",
        resolve(desc, 0, 0, &other_path, 1) == SHRINCS_RESOLVE_ERR_MISSING_KEY);
  check("no multipath position 2",
        resolve(desc, 2, 0, keys, num_keys) == SHRINCS_RESOLVE_ERR_PATH);

  /* A coordinator also sends our own key */
  shrincs_descriptor_key_t with_ours[] = {keys[0], keys[0]};
  memcpy(with_ours[1].fingerprint, OUR_FP, sizeof(OUR_FP));
  with_ours[1].key = our_key_00;
  check_output("our key in the table too", desc, 0, 0, with_ours, 2, ADDR_00,
               SCRIPT_00, true, 1);
  with_ours[1].key = COSIGNER_KEY_00;
  check("a key under our fingerprint that is not ours",
        resolve(desc, 0, 0, with_ours, 2) == SHRINCS_RESOLVE_ERR_NOT_OURS);
  with_ours[1].path = PATH_01;
  with_ours[1].key = our_key_00;
  check("our key at 0/0 given for 0/1: not ours",
        resolve(desc, 0, 0, with_ours, 2) == SHRINCS_RESOLVE_ERR_NOT_OURS);
  wally_descriptor_free(desc);

  desc = parse(MR_OWN_DESC);
  check_output("our keys only, one of them twice", desc, 0, 0, NULL, 0,
               ADDR_OWN_00, SCRIPT_OWN_00, false, 2);
  wally_descriptor_free(desc);
}

/* MR_DESC with its SHRINCS keys written in as definite keys pays the
 * resolved address: libwally alone, no rewriting */
static void check_definite(const char *name, const char *our_path,
                           const char *our_key, const char *cosigner_path,
                           char cosigner_byte, uint32_t multi_index,
                           uint32_t child_num, const char *address) {
  char cosigner_key[2 * SHRINCS_PUBKEY_LEN + 1];
  char text[1024];
  char *got = NULL;
  for (size_t i = 0; i < 2 * SHRINCS_PUBKEY_LEN; i++)
    cosigner_key[i] = cosigner_byte;
  cosigner_key[2 * SHRINCS_PUBKEY_LEN] = '\0';
  snprintf(text, sizeof(text),
           "mr({pk([73c5da0a/87'/0'/0'/0]" OUR_XPUB "/<0;1>/*),and_v(v:shrincs("
           "[73c5da0a/87'/0'/0'/0/%s]%s),and_v(v:shrincs([deadbeef/87'/0'/0'/0/"
           "%s]%s),pk([deadbeef/87'/0'/1'/0]" COSIGNER_XPUB "/<0;1>/*)))})",
           our_path, our_key, cosigner_path, cosigner_key);
  struct wally_descriptor *desc = parse(text);
  check(name, wally_descriptor_to_address(desc, 0, multi_index, child_num, 0,
                                          &got) == WALLY_OK &&
                  strcmp(got, address) == 0);
  wally_free_string(got);
  wally_descriptor_free(desc);
}

static void test_definite(void) {
  check_definite("receive 0 from the definite descriptor", "0/0", OUR_KEY_00,
                 "0/0", '1', 0, 0, ADDR_00);
  check_definite("receive 1 from the definite descriptor", "0/1", OUR_KEY_01,
                 "0/1", '2', 0, 1, ADDR_01);
  check_definite("change 0 from the definite descriptor", "1/0", OUR_KEY_10,
                 "1/0", '3', 1, 0, ADDR_10);
}

/* Address Verification's DERIV is the multipath position then the index: 1/7
 * of a descriptor with <0;1> and <2;3> keys takes the paths 1/7 and 3/7. The
 * address is rust-miniscript's, as for ADDR_00. */
static void test_position(void) {
  struct wally_descriptor *desc = parse(
      "mr({pk([73c5da0a/87'/0'/0'/0]" OUR_XPUB "/<0;1>/*),and_v(v:shrincs([dead"
      "beef/87'/0'/0'/0]<2;3>/*),pk([deadbeef/87'/0'/1'/0]" COSIGNER_XPUB
      "/<0;1>/*))})");
  static const uint32_t step_3[] = {H(87), H(0), H(0), 0, 3, 7};
  static const uint32_t step_1[] = {H(87), H(0), H(0), 0, 1, 7};
  unsigned char key[SHRINCS_PUBKEY_LEN];
  memset(key, 0x44, sizeof(key));
  shrincs_descriptor_key_t at_3 = cosigner(step_3, key);
  shrincs_descriptor_key_t at_1 = cosigner(step_1, key);
  check_output("position 1, index 7", desc, 1, 7, &at_3, 1,
               "bc1zs0q84hrsn6wgtcy4l7tt5vjxy2hk9vedvg2hcxl84fn38fs2enhsm25fd3",
               "522083c07adc709e9c85e095ff96ba324622af62b32d62157c1be7aa6713a6"
               "0accef",
               true, 0);
  check("position 1 of <2;3> is step 3, not 1",
        resolve(desc, 1, 7, &at_1, 1) == SHRINCS_RESOLVE_ERR_MISSING_KEY);
  wally_descriptor_free(desc);
}

static void test_no_mnemonic(void) {
  key_unload();
  struct wally_descriptor *desc = parse(MR_DESC);
  shrincs_descriptor_key_t key = cosigner(PATH_00, COSIGNER_KEY_00);
  check("no mnemonic loaded: internal error",
        resolve(desc, 0, 0, &key, 1) == SHRINCS_RESOLVE_ERR_INTERNAL);
  wally_descriptor_free(desc);
}

static void test_stand_in(void) {
  unsigned char a[WALLY_SCRIPTPUBKEY_P2MR_LEN];
  unsigned char b[WALLY_SCRIPTPUBKEY_P2MR_LEN];
  size_t a_len = 0, b_len = 0;
  struct wally_descriptor *desc = parse(MR_DESC);
  struct wally_descriptor *upper = parse(
      "mr({pk([73c5da0a/87h/0h/0h/0]" OUR_XPUB "/<0;1>/*),and_v(v:shrincs([73C5"
      "DA0A/87h/0h/0h/0]<0;1>/*),and_v(v:shrincs([DEADBEEF/87'/0'/0'/0]<0;1>/"
      "*),pk([deadbeef/87'/0'/1'/0]" COSIGNER_XPUB "/<0;1>/*)))})");
  struct wally_descriptor *other = parse(
      "mr({pk([73c5da0a/87'/0'/0'/0]" OUR_XPUB "/<0;1>/*),and_v(v:shrincs([73c5"
      "da0a/87'/0'/0'/0]<0;1>/*),and_v(v:shrincs([deadbeef/87'/0'/0'/1]<0;1>/"
      "*),pk([deadbeef/87'/0'/1'/0]" COSIGNER_XPUB "/<0;1>/*)))})");
  keys_generated = 0;
  check("stand-in script of the same keys written otherwise is the same",
        shrincs_descriptor_stand_in_script(desc, 0, 0, a, sizeof(a), &a_len) &&
            shrincs_descriptor_stand_in_script(upper, 0, 0, b, sizeof(b),
                                               &b_len) &&
            a_len == WALLY_SCRIPTPUBKEY_P2MR_LEN && a_len == b_len &&
            memcmp(a, b, a_len) == 0);
  check("stand-in script of another SHRINCS key differs",
        shrincs_descriptor_stand_in_script(other, 0, 0, b, sizeof(b), &b_len) &&
            memcmp(a, b, a_len) != 0);
  check("stand-in script at another index differs",
        shrincs_descriptor_stand_in_script(desc, 0, 1, b, sizeof(b), &b_len) &&
            memcmp(a, b, a_len) != 0);
  check("stand-in scripts generate no key", keys_generated == 0);
  check("stand-in script: no position 2",
        !shrincs_descriptor_stand_in_script(desc, 2, 0, b, sizeof(b), &b_len));
  wally_descriptor_free(desc);
  wally_descriptor_free(upper);
  wally_descriptor_free(other);
}

int main(void) {
  if (wally_init(0) != WALLY_OK) {
    printf("ABORT: wally_init failed\n");
    return 1;
  }
  memset(COSIGNER_KEY_00, 0x11, sizeof(COSIGNER_KEY_00));
  memset(COSIGNER_KEY_01, 0x22, sizeof(COSIGNER_KEY_01));
  memset(COSIGNER_KEY_10, 0x33, sizeof(COSIGNER_KEY_10));
  size_t written = 0;
  if (!key_load_from_mnemonic(TEST_MNEMONIC, "", false) ||
      wally_hex_to_bytes(OUR_KEY_00, our_key_00, sizeof(our_key_00),
                         &written) != WALLY_OK) {
    printf("ABORT: cannot load the test mnemonic\n");
    return 1;
  }
  printf("=== shrincs_descriptor tests ===\n\n");

  test_key_path();
  test_resolve();
  test_definite();
  test_position();
  test_stand_in();
  test_no_mnemonic();

  printf("\nResults: %d passed, %d failed\n", tests_run - tests_failed,
         tests_failed);
  return tests_failed == 0 ? 0 : 1;
}
