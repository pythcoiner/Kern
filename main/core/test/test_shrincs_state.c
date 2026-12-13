/*
 * SHRINCS state tests (core/shrincs_state.c).
 *
 * Counter records in the simulator's NVS, under a fresh temp directory, for
 * keys of mnemonics loaded through key.c. nvs_set_u16 and nvs_commit are
 * wrapped to fail on demand.
 */

#include "core/key.h"
#include "core/shrincs_state.h"
#include "sim_nvs.h"
#include <nvs.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int tests_run = 0;
static int tests_failed = 0;

static void check(const char *name, bool ok) {
  tests_run++;
  if (!ok)
    tests_failed++;
  printf("Testing: %s... %s\n", name, ok ? "PASS" : "FAIL");
}

static bool fail_set_u16 = false;
static bool fail_commit = false;

esp_err_t __real_nvs_set_u16(nvs_handle_t handle, const char *key,
                             uint16_t value);
esp_err_t __real_nvs_commit(nvs_handle_t handle);

esp_err_t __wrap_nvs_set_u16(nvs_handle_t handle, const char *key,
                             uint16_t value) {
  return fail_set_u16 ? ESP_FAIL : __real_nvs_set_u16(handle, key, value);
}

esp_err_t __wrap_nvs_commit(nvs_handle_t handle) {
  return fail_commit ? ESP_FAIL : __real_nvs_commit(handle);
}

#define H 0x80000000u

static const char *MNEMONIC = "abandon abandon abandon abandon abandon abandon "
                              "abandon abandon abandon abandon abandon about";
static const char *OTHER_MNEMONIC =
    "legal winner thank year wave sausage worth useful legal winner thank "
    "yellow";

static const uint32_t PATH_0[] = {H | 87, H | 0, H | 0, 0, 0, 0};
static const uint32_t PATH_1[] = {H | 87, H | 0, H | 0, 0, 0, 1};
#define DEPTH 6

/* The NVS names of MNEMONIC, of OTHER_MNEMONIC, and of the keys at PATH_0 and
 * PATH_1 of their seeds */
#define GENERATED_NS "shrincs_gen"
#define MNEMONIC_GENERATED "g04cf9d6ebdef7d"
#define MNEMONIC_NS "s04cf9d6ebdef7d"
#define KEY_0 "c6077b1f4ff23a0"
#define KEY_1 "c776ea2c2c455b8"
#define TREZOR_KEY_0 "ceca276cac48c75"
#define OTHER_GENERATED "gf51517f3bec169"
#define OTHER_NS "sf51517f3bec169"
#define OTHER_KEY_0 "c7882ec7c0c98ed"

#define ABSENT 0xffff

static void load(const char *mnemonic, const char *passphrase) {
  if (!key_load_from_mnemonic(mnemonic, passphrase, false)) {
    printf("cannot load the test mnemonic\n");
    exit(1);
  }
}

/* The u16 at `key` of the namespace `ns`, ABSENT when there is none */
static uint16_t stored_u16(const char *ns, const char *key) {
  nvs_handle_t nvs;
  uint16_t value;
  if (nvs_open(ns, NVS_READONLY, &nvs) != ESP_OK)
    return ABSENT;
  esp_err_t err = nvs_get_u16(nvs, key, &value);
  nvs_close(nvs);
  return err == ESP_OK ? value : ABSENT;
}

static bool namespace_exists(const char *ns) {
  nvs_handle_t nvs;
  esp_err_t err = nvs_open(ns, NVS_READONLY, &nvs);
  if (err == ESP_OK)
    nvs_close(nvs);
  return err != ESP_ERR_NVS_NOT_FOUND;
}

static bool generated_record(const char *key) {
  nvs_handle_t nvs;
  uint8_t value = 0;
  if (nvs_open(GENERATED_NS, NVS_READONLY, &nvs) != ESP_OK)
    return false;
  esp_err_t err = nvs_get_u8(nvs, key, &value);
  nvs_close(nvs);
  return err == ESP_OK && value == 1;
}

static void store_u16(const char *ns, const char *key, uint16_t value) {
  nvs_handle_t nvs;
  if (nvs_open(ns, NVS_READWRITE, &nvs) != ESP_OK ||
      nvs_set_u16(nvs, key, value) != ESP_OK || nvs_commit(nvs) != ESP_OK) {
    printf("cannot store %s/%s\n", ns, key);
    exit(1);
  }
  nvs_close(nvs);
}

/* Whether the key at `path` may sign statefully with `expected` */
static bool reserves(const uint32_t *path, uint16_t expected) {
  uint16_t counter = ABSENT;
  return shrincs_state_reserve(path, DEPTH, &counter) && counter == expected;
}

static bool refused(const uint32_t *path) {
  uint16_t counter = ABSENT;
  return !shrincs_state_reserve(path, DEPTH, &counter) && counter == ABSENT;
}

static void test_not_loaded(void) {
  key_unload();
  check("no mnemonic loaded: issuing fails",
        !shrincs_state_issue(PATH_0, DEPTH));
  check("no mnemonic loaded: stateful refused", refused(PATH_0));
  check("no mnemonic loaded: marking generated fails",
        !shrincs_state_mark_generated());
}

static void test_imported(void) {
  load(OTHER_MNEMONIC, NULL);
  check("imported: issuing creates the record at 0",
        shrincs_state_issue(PATH_0, DEPTH) &&
            stored_u16(OTHER_NS, OTHER_KEY_0) == 0);
  check("imported: stateful refused", refused(PATH_0));
  check("imported: refused reserve keeps the record at 0",
        stored_u16(OTHER_NS, OTHER_KEY_0) == 0);
  check("imported: no generated record", !generated_record(OTHER_GENERATED));
}

static void test_generated(void) {
  load(MNEMONIC, NULL);
  check("generated: marking writes the record",
        shrincs_state_mark_generated() && generated_record(MNEMONIC_GENERATED));
  check("generated, not issued: stateful refused", refused(PATH_0));
  check("generated, not issued: reserve leaves no s04cf9d6ebdef7d namespace",
        !namespace_exists(MNEMONIC_NS));
  check("issuing creates the record at 0",
        shrincs_state_issue(PATH_0, DEPTH) &&
            stored_u16(MNEMONIC_NS, KEY_0) == 0);
  check("first reserve hands out 0", reserves(PATH_0, 0));
  check("record holds 1 after it", stored_u16(MNEMONIC_NS, KEY_0) == 1);
  check("second reserve hands out 1", reserves(PATH_0, 1));
  check("third reserve hands out 2", reserves(PATH_0, 2));
  check("issuing again keeps the record at 3",
        shrincs_state_issue(PATH_0, DEPTH) &&
            stored_u16(MNEMONIC_NS, KEY_0) == 3);
  check("another key of the seed is not issued", refused(PATH_1));

  key_unload();
  load(MNEMONIC, NULL);
  check("after a reboot, reserve hands out 3", reserves(PATH_0, 3));
}

static void test_passphrase(void) {
  load(MNEMONIC, "TREZOR");
  check("other passphrase: key not issued", refused(PATH_0));
  check("other passphrase: issuing creates its own record at 0",
        shrincs_state_issue(PATH_0, DEPTH) &&
            stored_u16(MNEMONIC_NS, TREZOR_KEY_0) == 0);
  check("other passphrase: stateful allowed, reserve hands out 0",
        reserves(PATH_0, 0));
  check("other passphrase: the first passphrase's record stays at 4",
        stored_u16(MNEMONIC_NS, KEY_0) == 4);
  load(MNEMONIC, NULL);
  check("first passphrase: reserve hands out 4", reserves(PATH_0, 4));
  check("other passphrase's record stays at 1",
        stored_u16(MNEMONIC_NS, TREZOR_KEY_0) == 1);
  check("other mnemonic's record stays at 0",
        stored_u16(OTHER_NS, OTHER_KEY_0) == 0);
}

static void test_nvs_failure(void) {
  load(MNEMONIC, NULL);
  fail_commit = true;
  check("commit failure: stateful refused", refused(PATH_0));
  fail_commit = false;
  check("after a commit failure, 5 is never handed out", reserves(PATH_0, 6));
  fail_set_u16 = true;
  check("write failure: stateful refused", refused(PATH_0));
  fail_set_u16 = false;
  check("after a write failure, the record still holds 7",
        stored_u16(MNEMONIC_NS, KEY_0) == 7);
  fail_commit = true;
  check("commit failure: issuing fails", !shrincs_state_issue(PATH_1, DEPTH));
  fail_commit = false;
}

static void test_exhaustion(void) {
  load(MNEMONIC, NULL);
  store_u16(MNEMONIC_NS, KEY_0, 254);
  check("reserve hands out 254", reserves(PATH_0, 254));
  check("reserve hands out 255, the last leaf", reserves(PATH_0, 255));
  check("record holds 256 once exhausted",
        stored_u16(MNEMONIC_NS, KEY_0) == 256);
  check("exhausted: stateful refused", refused(PATH_0));
  check("exhausted: record stays at 256",
        stored_u16(MNEMONIC_NS, KEY_0) == 256);
  check("exhausted: issuing keeps the record at 256",
        shrincs_state_issue(PATH_0, DEPTH) &&
            stored_u16(MNEMONIC_NS, KEY_0) == 256);
}

/* Whether every namespace in NVS is one of `expected`, all present */
static bool namespaces_are(const char *const *expected, size_t count) {
  bool seen[8] = {false};
  nvs_iterator_t it = NULL;
  esp_err_t err = nvs_entry_find("nvs", NULL, NVS_TYPE_ANY, &it);
  bool ok = true;
  while (err == ESP_OK && ok) {
    nvs_entry_info_t info;
    ok = nvs_entry_info(it, &info) == ESP_OK &&
         strlen(info.namespace_name) <= 15;
    size_t i = 0;
    while (ok && i < count && strcmp(info.namespace_name, expected[i]) != 0)
      i++;
    ok = ok && i < count;
    if (ok)
      seen[i] = true;
    err = nvs_entry_next(&it);
  }
  nvs_release_iterator(it);
  for (size_t i = 0; i < count; i++)
    ok = ok && seen[i];
  return ok && err == ESP_ERR_NVS_NOT_FOUND;
}

static void test_names(void) {
  const char *const state[] = {GENERATED_NS, MNEMONIC_NS, OTHER_NS};
  check("NVS holds exactly shrincs_gen, s04cf9d6ebdef7d, sf51517f3bec169",
        namespaces_are(state, 3));
  check("namespace and key names are 15 characters",
        strlen(MNEMONIC_NS) == 15 && strlen(OTHER_NS) == 15 &&
            strlen(MNEMONIC_GENERATED) == 15 && strlen(KEY_0) == 15);
}

static void test_erase_all(void) {
  store_u16("settings", "unrelated", 42);
  check("erase_all succeeds", shrincs_state_erase_all());
  const char *const left[] = {"settings"};
  check("only the unrelated namespace is left", namespaces_are(left, 1));
  check("unrelated record kept", stored_u16("settings", "unrelated") == 42);
  check("generated record erased", !generated_record(MNEMONIC_GENERATED));
  check("counter records erased",
        stored_u16(MNEMONIC_NS, KEY_0) == ABSENT &&
            stored_u16(OTHER_NS, OTHER_KEY_0) == ABSENT);
  load(MNEMONIC, NULL);
  check("issued again after erase: stateful refused, not generated",
        shrincs_state_issue(PATH_0, DEPTH) && refused(PATH_0));
  check("erase_all with nothing left succeeds",
        shrincs_state_erase_all() && shrincs_state_erase_all());
}

int main(void) {
  char dir[] = "/tmp/kern_shrincs_state_XXXXXX";
  if (!mkdtemp(dir)) {
    perror("mkdtemp");
    return 1;
  }
  sim_nvs_set_data_dir(dir);
  printf("=== shrincs_state tests ===\n\n");
  test_not_loaded();
  test_imported();
  test_generated();
  test_passphrase();
  test_nvs_failure();
  test_exhaustion();
  test_names();
  test_erase_all();
  key_unload();
  printf("\nResults: %d passed, %d failed\n", tests_run - tests_failed,
         tests_failed);
  return tests_failed == 0 ? 0 : 1;
}
