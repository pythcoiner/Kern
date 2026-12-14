/*
 * On-device check and timing of SHRINCS key generation, signing and
 * verification.
 *
 * The host tests prove the bytes; only the board tells how long a key
 * generation or a signature takes, which sets how many keys a Key Issuance
 * answers and whether signing needs a progress dialog.
 *
 * Known answers from components/shrincs/test/vectors/shrincs.json, the first
 * key: its public key, stateful signatures at counters 0, 63 and 254, the
 * deterministic stateless signature, compared by their SHA-256. Each is
 * checked and timed hashing in software, then on the SHA accelerator with
 * CONFIG_KERN_SHRINCS_HW_SHA; a timing next to a failed check is worthless.
 *
 * Development only; enable with CONFIG_KERN_SHRINCS_SELFTEST.
 */

#include "sdkconfig.h"

#ifdef CONFIG_KERN_SHRINCS_SELFTEST

#include "shrincs_accel.h"
#include "shrincs_selftest.h"

#include <esp_timer.h>
#include <shrincs.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <wally_crypto.h>

static const char CONTEXT[] = "bitcoin/tapscript";

/* The vectors' first key, seed 00 01 .. 2f */
static const uint8_t PUBKEY[SHRINCS_PUBKEY_LEN] = {
    0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b,
    0x2c, 0x2d, 0x2e, 0x2f, 0x01, 0x7b, 0xd5, 0xa6, 0x3a, 0x0e, 0xc4, 0x68,
    0x9a, 0x6e, 0x7a, 0xb0, 0x2a, 0x58, 0x18, 0x2b, 0x38, 0x03, 0x3e, 0xd2,
    0xe4, 0x91, 0xf2, 0x1b, 0x70, 0xe0, 0x6e, 0xa4, 0x1c, 0x20, 0xe5, 0x40};

typedef struct {
  const char *name;
  bool stateful;
  uint64_t counter;
  const char *message; /* hex */
  size_t sig_len;
  const char *sig_hash; /* hex SHA-256 of the signature */
} vector_t;

static const vector_t VECTORS[] = {
    {"stateful 0", true, 0,
     "010e1b2835424f5c697683909daab7c4d1deebf805121f2c394653606d7a8794", 548,
     "c2546b710abe1fd9a2ad6fa0bf4e60f55e18b18cd94358525bd31773dc324ef4"},
    {"stateful 63", true, 63,
     "5865727f8c99a6b3c0cddae7f4010e1b2835424f5c697683909daab7c4d1deeb", 1563,
     "5adf1dadcabfdf487b8e499a02f5edb9cd7698be9230b953560199393f5aab37"},
    {"stateful 254", true, 254,
     "afbcc9d6e3f0fd0a1724313e4b5865727f8c99a6b3c0cddae7f4010e1b283542", 4619,
     "acea0be3289e2bf0a9849d40cc4c2b196a3b7e508585f7e8b5fc3b96ef141b1a"},
    {"stateless", false, 0,
     "55626f7c8996a3b0bdcad7e4f1fe0b1825323f4c596673808d9aa7b4c1cedbe8", 5777,
     "6e163bfaeccbee73d2e769c1e144801cc35ffe228d762a2546c54b9b3943f42e"},
};

#define NUM_VECTORS (sizeof(VECTORS) / sizeof(VECTORS[0]))

static uint8_t sig[SHRINCS_SIG_LEN_MAX];

static bool hex_decode(const char *hex, uint8_t *out, size_t len) {
  size_t written = 0;
  return wally_hex_to_bytes(hex, out, len, &written) == WALLY_OK &&
         written == len;
}

/* Signs `msg`, `v`'s message, with the vectors' seed. Returns the time taken
 * in us, -1 on failure. */
static int64_t sign(const uint8_t seed[SHRINCS_SEED_LEN], const vector_t *v,
                    const uint8_t msg[SHRINCS_MSG_LEN], size_t *sig_len) {
  int64_t start = esp_timer_get_time();
  shrincs_status status =
      v->stateful
          ? shrincs_sign_stateful(seed, PUBKEY, v->counter, msg,
                                  (const uint8_t *)CONTEXT, strlen(CONTEXT),
                                  sig, sizeof(sig), sig_len)
          : shrincs_sign_stateless(seed, PUBKEY, NULL, msg,
                                   (const uint8_t *)CONTEXT, strlen(CONTEXT),
                                   sig, sizeof(sig), sig_len);
  int64_t elapsed = esp_timer_get_time() - start;
  return status == SHRINCS_OK ? elapsed : -1;
}

static bool sig_matches(const vector_t *v, size_t sig_len) {
  uint8_t expected[SHA256_LEN];
  uint8_t got[SHA256_LEN];
  return sig_len == v->sig_len &&
         hex_decode(v->sig_hash, expected, sizeof(expected)) &&
         wally_sha256(sig, sig_len, got, sizeof(got)) == WALLY_OK &&
         memcmp(got, expected, sizeof(got)) == 0;
}

/* Checks and times every vector, hashing in software or, with `accel`, on
 * the accelerator. Returns the number of failed checks. */
static int run(bool accel) {
  const char *path = accel ? "hw" : "sw";
  uint8_t seed[SHRINCS_SEED_LEN];
  for (size_t i = 0; i < sizeof(seed); i++)
    seed[i] = (uint8_t)i;

  int failed = 0;
  uint8_t pubkey[SHRINCS_PUBKEY_LEN];
  if (accel)
    shrincs_accel_begin();
  int64_t start = esp_timer_get_time();
  shrincs_keygen(seed, pubkey);
  int64_t keygen_us = esp_timer_get_time() - start;
  if (accel)
    shrincs_accel_end();
  bool ok = memcmp(pubkey, PUBKEY, sizeof(pubkey)) == 0;
  failed += !ok;
  printf("SHRINCS %s %-14s %s %10lld us\n", path, "keygen",
         ok ? "ok  " : "FAIL", keygen_us);

  for (size_t i = 0; i < NUM_VECTORS; i++) {
    const vector_t *v = &VECTORS[i];
    size_t sig_len = 0;
    uint8_t msg[SHRINCS_MSG_LEN];
    int64_t verify_us = -1;
    /* Nothing but SHRINCS between begin and end: libwally's SHA-256 waits on
     * the crypto lock the accelerator holds */
    ok = hex_decode(v->message, msg, sizeof(msg));
    if (accel)
      shrincs_accel_begin();
    int64_t sign_us = ok ? sign(seed, v, msg, &sig_len) : -1;
    bool verified = false;
    if (sign_us >= 0) {
      start = esp_timer_get_time();
      verified = shrincs_verify(PUBKEY, msg, (const uint8_t *)CONTEXT,
                                strlen(CONTEXT), sig, sig_len);
      verify_us = esp_timer_get_time() - start;
    }
    if (accel)
      shrincs_accel_end();
    ok = verified && sig_matches(v, sig_len);
    failed += !ok;
    printf("SHRINCS %s %-14s %s %10lld us   verify %8lld us   %4u bytes\n",
           path, v->name, ok ? "ok  " : "FAIL", sign_us, verify_us,
           (unsigned)sig_len);
  }
  return failed;
}

/* Not SHA-256: leaves the state as it is */
static void identity_compress(uint32_t state[8], const uint8_t block[64]) {
  (void)state;
  (void)block;
}

/* A key generation with a compression that does nothing: the time SHRINCS
 * spends outside SHA-256 */
static void time_overhead(void) {
  uint8_t seed[SHRINCS_SEED_LEN] = {0};
  uint8_t pubkey[SHRINCS_PUBKEY_LEN];
  shrincs_set_compress(identity_compress);
  int64_t start = esp_timer_get_time();
  shrincs_keygen(seed, pubkey);
  int64_t elapsed = esp_timer_get_time() - start;
  shrincs_set_compress(NULL);
  printf("SHRINCS keygen without hashing %10lld us\n", elapsed);
}

void shrincs_selftest(void) {
  printf("\n===== SHRINCS BEGIN =====\n");
  time_overhead();
  int failed = run(false);
#ifdef CONFIG_KERN_SHRINCS_HW_SHA
  failed += run(true);
#endif
  if (failed)
    printf("SHRINCS %d check(s) failed -- timings are not to be trusted\n",
           failed);
  printf("===== SHRINCS END =====\n\n");
}

#endif /* CONFIG_KERN_SHRINCS_SELFTEST */
