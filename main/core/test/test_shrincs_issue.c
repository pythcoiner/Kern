/*
 * SHRINCS Key Issuance tests (core/shrincs_issue.c).
 *
 * The "abandon ... about" mnemonic (fingerprint 73c5da0a) on mainnet. Keys are
 * the bdk_shrincs 0.1.0 vectors of test_key.c; counter records go to the
 * simulator's NVS under a fresh temp directory, their names those of
 * test_shrincs_state.c. nvs_set_u16 is wrapped to fail on demand.
 */

#include "core/key.h"
#include "core/shrincs_issue.h"
#include "core/wallet.h"
#include "sim_nvs.h"
#include <nvs.h>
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

static bool fail_set_u16 = false;

esp_err_t __real_nvs_set_u16(nvs_handle_t handle, const char *key,
                             uint16_t value);

esp_err_t __wrap_nvs_set_u16(nvs_handle_t handle, const char *key,
                             uint16_t value) {
  return fail_set_u16 ? ESP_FAIL : __real_nvs_set_u16(handle, key, value);
}

#define TEST_MNEMONIC                                                          \
  "abandon abandon abandon abandon abandon abandon abandon abandon abandon "   \
  "abandon abandon about"

#define H(n) ((n) | 0x80000000u)

/* m/87'/0'/0'/0 of the test mnemonic */
#define OUR_XPUB                                                               \
  "xpub6FGioSb9PJJKoDqxLrGFu8RJdFEBU7RdpYQD3frUPZyiGbztkzZwbcaQDERXYHtEcbxzNv" \
  "T4wBR9A2xSBXccbdzokk5pfsH4Ej6b3MWWjK9"

/* Our SHRINCS key 87'/0'/0'/0 on legs 0 and 1, a cosigner's 87'/0'/0'/1 on
 * legs 2 and 3, our 87'/0'/0'/7 on leg 5 alone */
#define MR_DESC                                                                \
  "mr({and_v(v:shrincs([73c5da0a/87'/0'/0'/0]<0;1>/*),pk([73c5da0a/87'/0'/0'/" \
  "0]" OUR_XPUB "/<0;1>/*)),and_v(v:shrincs([deadbeef/87'/0'/0'/1]<2;3>/*),"   \
  "shrincs([73c5da0a/87'/0'/0'/7]5/*))})"

/* m/87'/0'/0'/0/0/0, m/87'/0'/0'/0/0/1 and m/87'/0'/0'/0/1/0 */
static const char KEY_000[] =
    "f851c38e72ea0ef4132d048ef5e4289a3a79543291281ea3e9513126847dae39c3e7b64f6"
    "c142d5fcb6af28a889e50a1";
static const char KEY_001[] =
    "12e186e6990fd1fa66930082159ad7314fc9088e8f4c854b80c43221e5a7e6ac744dafb24"
    "2d9bc3921b53b6e34140c51";
static const char KEY_010[] =
    "abc30f1f4a41a36bf411ea83ce998fd62d0ba1d2c3e11f21681cc800c6456f7a25a1d558c"
    "ac71469413f25e932a98e4f";

/* The NVS names of the test mnemonic and of its keys at m/87'/0'/0'/0/0/0 and
 * m/87'/0'/0'/0/0/1 */
#define MNEMONIC_NS "s04cf9d6ebdef7d"
#define RECORD_000 "c6077b1f4ff23a0"
#define RECORD_001 "c776ea2c2c455b8"

#define ABSENT 0xffff

static const uint32_t ORIGIN[] = {H(87), H(0), H(0), 0};
static const uint32_t ORIGIN_7[] = {H(87), H(0), H(0), 7};
static const uint32_t COSIGNER_ORIGIN[] = {H(87), H(0), H(0), 1};
#define DEPTH 4

static uint16_t stored_u16(const char *ns, const char *key) {
  nvs_handle_t nvs;
  uint16_t value;
  if (nvs_open(ns, NVS_READONLY, &nvs) != ESP_OK)
    return ABSENT;
  esp_err_t err = nvs_get_u16(nvs, key, &value);
  nvs_close(nvs);
  return err == ESP_OK ? value : ABSENT;
}

static bool hex_is(const unsigned char *bytes, size_t len, const char *hex) {
  char *text = NULL;
  bool same = wally_hex_from_bytes(bytes, len, &text) == WALLY_OK &&
              strcmp(text, hex) == 0;
  wally_free_string(text);
  return same;
}

static void test_path(void) {
  check("path: 87'/0'/0'/0 on mainnet",
        shrincs_issue_path_ok(ORIGIN, 4, false));
  check("path: 87'/0'/5'/7 on mainnet",
        shrincs_issue_path_ok((const uint32_t[]){H(87), H(0), H(5), 7}, 4,
                              false));
  check(
      "path: 87'/1'/0'/0 on testnet",
      shrincs_issue_path_ok((const uint32_t[]){H(87), H(1), H(0), 0}, 4, true));
  check("path: 87'/1'/0'/0 refused on mainnet",
        !shrincs_issue_path_ok((const uint32_t[]){H(87), H(1), H(0), 0}, 4,
                               false));
  check("path: 87'/0'/0'/0 refused on testnet",
        !shrincs_issue_path_ok(ORIGIN, 4, true));
  check("path: purpose 86' refused",
        !shrincs_issue_path_ok((const uint32_t[]){H(86), H(0), H(0), 0}, 4,
                               false));
  check(
      "path: unhardened coin refused",
      !shrincs_issue_path_ok((const uint32_t[]){H(87), 0, H(0), 0}, 4, false));
  check(
      "path: unhardened account refused",
      !shrincs_issue_path_ok((const uint32_t[]){H(87), H(0), 0, 0}, 4, false));
  check("path: hardened R refused",
        !shrincs_issue_path_ok((const uint32_t[]){H(87), H(0), H(0), H(0)}, 4,
                               false));
  check("path: 87'/0'/0' refused", !shrincs_issue_path_ok(ORIGIN, 3, false));
  check("path: 87'/0'/0'/0/0 refused",
        !shrincs_issue_path_ok((const uint32_t[]){H(87), H(0), H(0), 0, 0}, 5,
                               false));
}

static void test_names_leg(void) {
  struct wally_descriptor *desc = NULL;
  if (wally_descriptor_parse(MR_DESC, NULL, WALLY_NETWORK_BITCOIN_MAINNET, 0,
                             &desc) != WALLY_OK) {
    printf("cannot parse the test descriptor\n");
    exit(1);
  }
  check("descriptor: our key, leg 0 of <0;1>",
        shrincs_issue_names_leg(desc, ORIGIN, DEPTH, 0));
  check("descriptor: our key, leg 1 of <0;1>",
        shrincs_issue_names_leg(desc, ORIGIN, DEPTH, 1));
  check("descriptor: leg 2 is not in our key's tuple",
        !shrincs_issue_names_leg(desc, ORIGIN, DEPTH, 2));
  check("descriptor: our key with a single leg 5",
        shrincs_issue_names_leg(desc, ORIGIN_7, DEPTH, 5));
  check("descriptor: leg 0 of 87'/0'/0'/7 not named",
        !shrincs_issue_names_leg(desc, ORIGIN_7, DEPTH, 0));
  check("descriptor: the cosigner's key is not ours",
        !shrincs_issue_names_leg(desc, COSIGNER_ORIGIN, DEPTH, 2));
  check("descriptor: an origin of no key",
        !shrincs_issue_names_leg(desc, (const uint32_t[]){H(87), H(0), H(1), 0},
                                 DEPTH, 0));
  wally_descriptor_free(desc);

  if (wally_descriptor_parse("mr(shrincs([73c5da0a/87'/0'/0'/0]<0;1>/2/*))",
                             NULL, WALLY_NETWORK_BITCOIN_MAINNET, 0,
                             &desc) != WALLY_OK) {
    printf("cannot parse the test descriptor\n");
    exit(1);
  }
  check("descriptor: a step between the leg and the wildcard",
        !shrincs_issue_names_leg(desc, ORIGIN, DEPTH, 0));
  wally_descriptor_free(desc);
}

static void test_count(void) {
  check("count: START alone is 1", shrincs_issue_count(5, false, 0) == 1);
  check("count: 0..3 is 4", shrincs_issue_count(0, true, 3) == 4);
  check("count: 0..7 is 8", shrincs_issue_count(0, true, 7) == 8);
  check("count: 0..8 stops at 8", shrincs_issue_count(0, true, 8) == 8);
  check("count: 10..4294967295 stops at 8",
        shrincs_issue_count(10, true, UINT32_MAX) == 8);
  check("count: 2147483645..2147483650 stops at 2147483647",
        shrincs_issue_count(2147483645u, true, 2147483650u) == 3);
  check("count: hardened START is 0",
        shrincs_issue_count(0x80000000u, false, 0) == 0);
}

static void test_issue(void) {
  unsigned char key[SHRINCS_PUBKEY_LEN];
  check("before issuance: no record of 87'/0'/0'/0/0/0",
        stored_u16(MNEMONIC_NS, RECORD_000) == ABSENT);
  check("issue 87'/0'/0'/0, leg 0, index 0",
        shrincs_issue_key(ORIGIN, DEPTH, 0, 0, key) &&
            hex_is(key, sizeof(key), KEY_000));
  check("its counter record is created at 0",
        stored_u16(MNEMONIC_NS, RECORD_000) == 0);
  check("issue 87'/0'/0'/0, leg 0, index 1",
        shrincs_issue_key(ORIGIN, DEPTH, 0, 1, key) &&
            hex_is(key, sizeof(key), KEY_001));
  check("its counter record is created at 0",
        stored_u16(MNEMONIC_NS, RECORD_001) == 0);
  check("issue 87'/0'/0'/0, leg 1, index 0",
        shrincs_issue_key(ORIGIN, DEPTH, 1, 0, key) &&
            hex_is(key, sizeof(key), KEY_010));

  fail_set_u16 = true;
  check("issuing fails when its record cannot be written",
        !shrincs_issue_key(ORIGIN, DEPTH, 0, 2, key));
  fail_set_u16 = false;

  key_unload();
  check("no mnemonic loaded: issuing fails",
        !shrincs_issue_key(ORIGIN, DEPTH, 0, 0, key));
}

int main(void) {
  char dir[] = "/tmp/kern_shrincs_issue_XXXXXX";
  if (!mkdtemp(dir)) {
    perror("mkdtemp");
    return 1;
  }
  sim_nvs_set_data_dir(dir);
  if (wally_init(0) != WALLY_OK ||
      !key_load_from_mnemonic(TEST_MNEMONIC, "", false)) {
    printf("ABORT: cannot load the test mnemonic\n");
    return 1;
  }
  printf("=== shrincs_issue tests ===\n\n");

  test_path();
  test_names_leg();
  test_count();
  test_issue();

  printf("\nResults: %d passed, %d failed\n", tests_run - tests_failed,
         tests_failed);
  return tests_failed == 0 ? 0 : 1;
}
