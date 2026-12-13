/*
 * SHRINCS state migration tests (core/shrincs_migrate.c).
 *
 * Each device is the simulator's NVS under its own temp directory, loaded
 * with a mnemonic through key.c. nvs_commit is wrapped to fail on demand.
 */

#include "core/key.h"
#include "core/shrincs_migrate.h"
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

static bool fail_commit = false;

esp_err_t __real_nvs_commit(nvs_handle_t handle);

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
#define DEPTH 6

/* The NVS names of MNEMONIC, of the keys at PATH_0 and PATH_1 of its seed,
 * and of the key at PATH_0 of its seed with passphrase "TREZOR" */
#define GENERATED_NS "shrincs_gen"
#define MNEMONIC_GENERATED "g04cf9d6ebdef7d"
#define MNEMONIC_NS "s04cf9d6ebdef7d"
#define KEY_0 "c6077b1f4ff23a0"
#define KEY_1 "c776ea2c2c455b8"
#define TREZOR_KEY_0 "ceca276cac48c75"
#define OTHER_NS "sf51517f3bec169"
#define OTHER_KEY_0 "c7882ec7c0c98ed"

/* The package of the three records of the source: 66 bytes around a state of
 * 10 + 3 * 9 */
#define PACKAGE_LEN 103

#define ABSENT 0xffff

static char source_dir[] = "/tmp/kern_shrincs_migrate_src_XXXXXX";
static char dest_dir[] = "/tmp/kern_shrincs_migrate_dst_XXXXXX";
static char third_dir[] = "/tmp/kern_shrincs_migrate_3rd_XXXXXX";
static char retry_dir[] = "/tmp/kern_shrincs_migrate_rty_XXXXXX";

/* Switches to the device in `dir`, loaded with `mnemonic` */
static void device(const char *dir, const char *mnemonic) {
  sim_nvs_set_data_dir(dir);
  if (!key_load_from_mnemonic(mnemonic, NULL, false)) {
    printf("cannot load the test mnemonic\n");
    exit(1);
  }
}

static uint16_t stored_u16(const char *ns, const char *key) {
  nvs_handle_t nvs;
  uint16_t value;
  if (nvs_open(ns, NVS_READONLY, &nvs) != ESP_OK)
    return ABSENT;
  esp_err_t err = nvs_get_u16(nvs, key, &value);
  nvs_close(nvs);
  return err == ESP_OK ? value : ABSENT;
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

/* The source: MNEMONIC generated, KEY_0 at 5, KEY_1 at 3, TREZOR_KEY_0 at 7 */
static void fill_source(void) {
  device(source_dir, MNEMONIC);
  if (!shrincs_state_mark_generated()) {
    printf("cannot mark the source generated\n");
    exit(1);
  }
  store_u16(MNEMONIC_NS, KEY_0, 5);
  store_u16(MNEMONIC_NS, KEY_1, 3);
  store_u16(MNEMONIC_NS, TREZOR_KEY_0, 7);
}

/* The source's package for `request`, exits when it builds none */
static uint8_t *package_for(const uint8_t *request, size_t *len_out) {
  uint8_t *package = NULL;
  fill_source();
  if (shrincs_migrate_send(request, SHRINCS_MIGRATE_REQUEST_LEN, &package,
                           len_out) != SHRINCS_MIGRATE_OK) {
    printf("cannot build a package\n");
    exit(1);
  }
  return package;
}

static void test_request(void) {
  uint8_t request[SHRINCS_MIGRATE_REQUEST_LEN];
  uint8_t pubkey[EC_PUBLIC_KEY_LEN];
  shrincs_migrate_receiver_t *receiver = shrincs_migrate_receiver_new(request);
  check("request: receiver created", receiver != NULL);
  check("request: starts with KSMR then version 1",
        memcmp(request, "KSMR\x01", 5) == 0);
  check("request: decodes to the public key it carries",
        shrincs_migrate_request_decode(request, sizeof(request), pubkey) &&
            memcmp(pubkey, request + 5, EC_PUBLIC_KEY_LEN) == 0);
  check("request: compressed public key",
        pubkey[0] == 0x02 || pubkey[0] == 0x03);
  check("request: 37 bytes refused",
        !shrincs_migrate_request_decode(request, 37, pubkey));
  request[0] = 'X';
  check("request: wrong magic refused",
        !shrincs_migrate_request_decode(request, sizeof(request), pubkey));
  request[0] = 'K';
  request[4] = 2;
  check("request: version 2 refused",
        !shrincs_migrate_request_decode(request, sizeof(request), pubkey));
  request[4] = 1;
  request[5] = 0x05;
  check("request: invalid public key refused",
        !shrincs_migrate_request_decode(request, sizeof(request), pubkey));
  shrincs_migrate_receiver_free(receiver);
}

static void test_not_generated(void) {
  uint8_t request[SHRINCS_MIGRATE_REQUEST_LEN];
  uint8_t *package = NULL;
  size_t len = 0;
  shrincs_migrate_receiver_t *receiver = shrincs_migrate_receiver_new(request);
  device(source_dir, OTHER_MNEMONIC);
  store_u16(OTHER_NS, OTHER_KEY_0, 4);
  check("not generated: source refuses",
        shrincs_migrate_send(request, sizeof(request), &package, &len) ==
                SHRINCS_MIGRATE_NOT_GENERATED &&
            package == NULL);
  check("not generated: the record stays at 4",
        stored_u16(OTHER_NS, OTHER_KEY_0) == 4);
  shrincs_migrate_receiver_free(receiver);
}

static void test_migrate(void) {
  uint8_t request[SHRINCS_MIGRATE_REQUEST_LEN];
  size_t len = 0, records = 0;
  device(dest_dir, MNEMONIC);
  store_u16(MNEMONIC_NS, KEY_0, 2);
  store_u16(MNEMONIC_NS, KEY_1, 9);
  shrincs_migrate_receiver_t *receiver = shrincs_migrate_receiver_new(request);

  uint8_t *package = package_for(request, &len);
  check("source: package of 103 bytes", len == PACKAGE_LEN);
  check("source: starts with KSMP then version 1",
        memcmp(package, "KSMP\x01", 5) == 0);
  check("source: generated record erased",
        !generated_record(MNEMONIC_GENERATED));
  check("source: counter records erased",
        stored_u16(MNEMONIC_NS, KEY_0) == ABSENT &&
            stored_u16(MNEMONIC_NS, KEY_1) == ABSENT &&
            stored_u16(MNEMONIC_NS, TREZOR_KEY_0) == ABSENT);
  uint16_t counter = ABSENT;
  check("source: stateful refused",
        !shrincs_state_reserve(PATH_0, DEPTH, &counter));

  device(dest_dir, MNEMONIC);
  check("destination: imports 3 records",
        shrincs_migrate_receive(&receiver, package, len, &records) ==
                SHRINCS_MIGRATE_OK &&
            records == 3);
  check("destination: ephemeral key wiped", receiver == NULL);
  check("destination: generated record written",
        generated_record(MNEMONIC_GENERATED));
  check("destination: KEY_0 takes the source's 5 over its 2",
        stored_u16(MNEMONIC_NS, KEY_0) == 5);
  check("destination: KEY_1 keeps its 9 over the source's 3",
        stored_u16(MNEMONIC_NS, KEY_1) == 9);
  check("destination: TREZOR_KEY_0 written at 7",
        stored_u16(MNEMONIC_NS, TREZOR_KEY_0) == 7);
  check("destination: stateful allowed, reserve hands out 5",
        shrincs_state_reserve(PATH_0, DEPTH, &counter) && counter == 5);
  check("destination: second import of the package fails",
        shrincs_migrate_receive(&receiver, package, len, &records) ==
            SHRINCS_MIGRATE_FAILED);
  check("destination: KEY_0 stays at 6", stored_u16(MNEMONIC_NS, KEY_0) == 6);
  free(package);
}

/* Opens a package for a new request of the third device, altered by `alter`,
 * and expects `expected` with the ephemeral key kept */
static void refused(const char *name, const char *mnemonic,
                    void (*alter)(uint8_t *package, size_t *len),
                    shrincs_migrate_result_t expected) {
  uint8_t request[SHRINCS_MIGRATE_REQUEST_LEN];
  size_t len = 0, records = ABSENT;
  shrincs_migrate_receiver_t *receiver = shrincs_migrate_receiver_new(request);
  uint8_t *package = package_for(request, &len);
  if (alter)
    alter(package, &len);
  device(third_dir, mnemonic);
  check(name, shrincs_migrate_receive(&receiver, package, len, &records) ==
                      expected &&
                  receiver != NULL && records == ABSENT);
  shrincs_migrate_receiver_free(receiver);
  free(package);
}

static void flip_ciphertext(uint8_t *package, size_t *len) {
  (void)len;
  package[60] ^= 0x01;
}

static void cut_one(uint8_t *package, size_t *len) {
  (void)package;
  *len -= 1;
}

static void cut_to_header(uint8_t *package, size_t *len) {
  (void)package;
  *len = 38;
}

static void wrong_magic(uint8_t *package, size_t *len) {
  (void)len;
  package[3] = 'R';
}

static void version_2(uint8_t *package, size_t *len) {
  (void)len;
  package[4] = 2;
}

static void test_refused(void) {
  refused("wrong mnemonic: rejected, key kept", OTHER_MNEMONIC, NULL,
          SHRINCS_MIGRATE_REJECTED);
  refused("tampered ciphertext: rejected, key kept", MNEMONIC, flip_ciphertext,
          SHRINCS_MIGRATE_REJECTED);
  refused("one byte cut: rejected, key kept", MNEMONIC, cut_one,
          SHRINCS_MIGRATE_REJECTED);
  refused("cut to 38 bytes: invalid, key kept", MNEMONIC, cut_to_header,
          SHRINCS_MIGRATE_INVALID);
  refused("magic KSMR: invalid, key kept", MNEMONIC, wrong_magic,
          SHRINCS_MIGRATE_INVALID);
  refused("version 2: invalid, key kept", MNEMONIC, version_2,
          SHRINCS_MIGRATE_INVALID);

  uint8_t request[SHRINCS_MIGRATE_REQUEST_LEN];
  uint8_t other_request[SHRINCS_MIGRATE_REQUEST_LEN];
  size_t len = 0, records = 0;
  shrincs_migrate_receiver_t *receiver = shrincs_migrate_receiver_new(request);
  shrincs_migrate_receiver_t *other =
      shrincs_migrate_receiver_new(other_request);
  uint8_t *package = package_for(request, &len);
  device(third_dir, MNEMONIC);
  check("another destination key: rejected, key kept",
        shrincs_migrate_receive(&other, package, len, &records) ==
                SHRINCS_MIGRATE_REJECTED &&
            other != NULL);
  shrincs_migrate_receiver_free(other);
  shrincs_migrate_receiver_free(receiver);
  free(package);

  check("after every refusal: no generated record",
        !generated_record(MNEMONIC_GENERATED));
  check("after every refusal: no counter record",
        stored_u16(MNEMONIC_NS, KEY_0) == ABSENT &&
            stored_u16(MNEMONIC_NS, KEY_1) == ABSENT);
}

static void test_retry(void) {
  uint8_t request[SHRINCS_MIGRATE_REQUEST_LEN];
  size_t len = 0, records = 0;
  shrincs_migrate_receiver_t *receiver = shrincs_migrate_receiver_new(request);
  uint8_t *package = package_for(request, &len);
  uint8_t *tampered = malloc(len);
  if (!tampered) {
    printf("out of memory\n");
    exit(1);
  }
  memcpy(tampered, package, len);
  tampered[60] ^= 0x01;
  const char *text = "not a package";

  device(retry_dir, MNEMONIC);
  check("retry: a text QR is invalid, key kept",
        shrincs_migrate_receive(&receiver, (const uint8_t *)text, strlen(text),
                                &records) == SHRINCS_MIGRATE_INVALID &&
            receiver != NULL);
  check("retry: a tampered package is rejected, key kept",
        shrincs_migrate_receive(&receiver, tampered, len, &records) ==
                SHRINCS_MIGRATE_REJECTED &&
            receiver != NULL);
  fail_commit = true;
  check("retry: a failed write fails, key kept",
        shrincs_migrate_receive(&receiver, package, len, &records) ==
                SHRINCS_MIGRATE_FAILED &&
            receiver != NULL);
  fail_commit = false;
  check("retry: no generated record after the failed write",
        !generated_record(MNEMONIC_GENERATED));
  check("retry: then the package imports 3 records",
        shrincs_migrate_receive(&receiver, package, len, &records) ==
                SHRINCS_MIGRATE_OK &&
            records == 3 && receiver == NULL);
  check("retry: records written",
        generated_record(MNEMONIC_GENERATED) &&
            stored_u16(MNEMONIC_NS, KEY_0) == 5 &&
            stored_u16(MNEMONIC_NS, KEY_1) == 3 &&
            stored_u16(MNEMONIC_NS, TREZOR_KEY_0) == 7);
  check("retry: a second import fails",
        shrincs_migrate_receive(&receiver, package, len, &records) ==
            SHRINCS_MIGRATE_FAILED);
  free(tampered);
  free(package);
}

static void test_erase_failure(void) {
  uint8_t request[SHRINCS_MIGRATE_REQUEST_LEN];
  uint8_t *package = NULL;
  size_t len = 0;
  shrincs_migrate_receiver_t *receiver = shrincs_migrate_receiver_new(request);
  fill_source();
  fail_commit = true;
  check("erase failure: no package",
        shrincs_migrate_send(request, sizeof(request), &package, &len) ==
                SHRINCS_MIGRATE_FAILED &&
            package == NULL);
  fail_commit = false;
  shrincs_migrate_receiver_free(receiver);
}

static void test_no_mnemonic(void) {
  uint8_t request[SHRINCS_MIGRATE_REQUEST_LEN];
  uint8_t *package = NULL;
  size_t len = 0;
  shrincs_migrate_receiver_t *receiver = shrincs_migrate_receiver_new(request);
  key_unload();
  check("no mnemonic loaded: source fails",
        shrincs_migrate_send(request, sizeof(request), &package, &len) ==
                SHRINCS_MIGRATE_FAILED &&
            package == NULL);
  shrincs_migrate_receiver_free(receiver);
}

int main(void) {
  if (!mkdtemp(source_dir) || !mkdtemp(dest_dir) || !mkdtemp(third_dir) ||
      !mkdtemp(retry_dir)) {
    perror("mkdtemp");
    return 1;
  }
  printf("=== shrincs_migrate tests ===\n\n");
  test_request();
  test_not_generated();
  test_migrate();
  test_refused();
  test_retry();
  test_erase_failure();
  test_no_mnemonic();
  key_unload();
  printf("\nResults: %d passed, %d failed\n", tests_run - tests_failed,
         tests_failed);
  return tests_failed == 0 ? 0 : 1;
}
