/* The calling contract: measuring, refusals, signature lengths, and verify on
 * malformed input. */

#include "shrincs.h"
#include "vectors.h"

static int failures;

#define CHECK(cond)                                                            \
  do {                                                                         \
    if (!(cond)) {                                                             \
      fprintf(stderr, "%s:%d: check failed: %s\n", __FILE__, __LINE__, #cond); \
      failures++;                                                              \
    }                                                                          \
  } while (0)

static const uint8_t CTX[] = "bitcoin/tapscript";
#define CTX_LEN (sizeof(CTX) - 1)

static void test_sig_len(void) {
  CHECK(shrincs_sig_len(254) == SHRINCS_STATEFUL_SIG_LEN_MIN);
  CHECK(shrincs_sig_len(253) == 564);
  /* depth 9 takes a 2-byte leaf index */
  CHECK(shrincs_sig_len(246) == 1 + 16 + 2 + 514 + 9 * 16);
  CHECK(shrincs_sig_len(0) == SHRINCS_STATEFUL_SIG_LEN_MAX);
  CHECK(shrincs_sig_len(255) == SHRINCS_STATELESS_SIG_LEN);
}

static void test_measure(const key_vector *k) {
  size_t len = 0;
  CHECK(shrincs_sign_stateful(k->seed, k->pubkey, 0, k->sigs[0].msg, CTX,
                              CTX_LEN, NULL, 0, &len) == SHRINCS_OK);
  CHECK(len == SHRINCS_STATEFUL_SIG_LEN_MIN);
  CHECK(shrincs_sign_stateful(k->seed, k->pubkey, 254, k->sigs[0].msg, CTX,
                              CTX_LEN, NULL, 0, &len) == SHRINCS_OK);
  CHECK(len == SHRINCS_STATEFUL_SIG_LEN_MAX);
  CHECK(shrincs_sign_stateful(k->seed, k->pubkey, 255, k->sigs[0].msg, CTX,
                              CTX_LEN, NULL, 0, &len) == SHRINCS_OK);
  CHECK(len == SHRINCS_STATEFUL_SIG_LEN_MAX);
  CHECK(shrincs_sign_stateless(k->seed, k->pubkey, NULL, k->sigs[0].msg, CTX,
                               CTX_LEN, NULL, 0, &len) == SHRINCS_OK);
  CHECK(len == SHRINCS_STATELESS_SIG_LEN);
}

static void test_refusals(const key_vector *k) {
  uint8_t sig[SHRINCS_SIG_LEN_MAX];
  uint8_t long_ctx[SHRINCS_MAX_CONTEXT_LEN + 1] = {0};
  size_t len = 0;
  const uint8_t *msg = k->sigs[0].msg;

  CHECK(shrincs_sign_stateful(k->seed, k->pubkey, SHRINCS_STATEFUL_COUNT, msg,
                              CTX, CTX_LEN, sig, sizeof(sig),
                              &len) == SHRINCS_ERR_COUNTER_EXHAUSTED);
  CHECK(shrincs_sign_stateful(k->seed, k->pubkey, UINT64_MAX, msg, CTX, CTX_LEN,
                              NULL, 0, &len) == SHRINCS_ERR_COUNTER_EXHAUSTED);
  CHECK(shrincs_sign_stateful(k->seed, k->pubkey, 0, msg, long_ctx,
                              sizeof(long_ctx), sig, sizeof(sig),
                              &len) == SHRINCS_ERR_CONTEXT_TOO_LONG);
  CHECK(shrincs_sign_stateless(k->seed, k->pubkey, NULL, msg, long_ctx,
                               sizeof(long_ctx), sig, sizeof(sig),
                               &len) == SHRINCS_ERR_CONTEXT_TOO_LONG);
  CHECK(shrincs_sign_stateful(k->seed, k->pubkey, 0, msg, CTX, CTX_LEN, sig,
                              SHRINCS_STATEFUL_SIG_LEN_MIN - 1,
                              &len) == SHRINCS_ERR_BUFFER_TOO_SMALL);
  CHECK(len == SHRINCS_STATEFUL_SIG_LEN_MIN);
  CHECK(shrincs_sign_stateless(k->seed, k->pubkey, NULL, msg, CTX, CTX_LEN, sig,
                               SHRINCS_STATELESS_SIG_LEN - 1,
                               &len) == SHRINCS_ERR_BUFFER_TOO_SMALL);
  CHECK(len == SHRINCS_STATELESS_SIG_LEN);
}

static void test_verify_malformed(const key_vector *k) {
  const sig_vector *s = &k->sigs[0];
  uint8_t long_ctx[SHRINCS_MAX_CONTEXT_LEN + 1] = {0};
  uint8_t *sig = malloc(SHRINCS_SIG_LEN_MAX);

  CHECK(!shrincs_verify(k->pubkey, s->msg, CTX, CTX_LEN, s->sig, 0));
  CHECK(!shrincs_verify(k->pubkey, s->msg, long_ctx, sizeof(long_ctx), s->sig,
                        s->sig_len));

  /* a leaf index past its depth: depth 1 holds leaves 0 and 1 */
  memcpy(sig, s->sig, s->sig_len);
  CHECK(sig[0] == 254 && sig[17] == 1);
  sig[17] = 2;
  CHECK(!shrincs_verify(k->pubkey, s->msg, CTX, CTX_LEN, sig, s->sig_len));

  /* every indicator with a buffer of the length it implies, all zero */
  memset(sig, 0, SHRINCS_SIG_LEN_MAX);
  for (unsigned indicator = 0; indicator <= 255; indicator++) {
    sig[0] = (uint8_t)indicator;
    CHECK(!shrincs_verify(k->pubkey, s->msg, CTX, CTX_LEN, sig,
                          shrincs_sig_len((uint8_t)indicator)));
  }
  free(sig);
}

static unsigned long hook_calls;

/* Not SHA-256: leaves the state as it is */
static void identity_compress(uint32_t state[8], const uint8_t block[64]) {
  (void)state;
  (void)block;
  hook_calls++;
}

/* Every block goes through the compression set, and NULL restores SHA-256 */
static void test_compress_hook(const key_vector *k) {
  uint8_t pubkey[SHRINCS_PUBKEY_LEN];
  shrincs_set_compress(identity_compress);
  shrincs_keygen(k->seed, pubkey);
  shrincs_set_compress(NULL);
  CHECK(hook_calls > 0);
  CHECK(memcmp(pubkey, k->pubkey, sizeof(pubkey)) != 0);

  unsigned long calls = hook_calls;
  shrincs_keygen(k->seed, pubkey);
  CHECK(hook_calls == calls);
  CHECK(memcmp(pubkey, k->pubkey, sizeof(pubkey)) == 0);
}

int main(void) {
  vector_file *f = vectors_load();
  const key_vector *k = &f->keys[0];
  if (f->key_count == 0 || k->sig_count == 0 || !k->sigs[0].stateful ||
      k->sigs[0].counter != 0)
    vectors_fail("the first key does not start with counter 0");

  test_sig_len();
  test_measure(k);
  test_refusals(k);
  test_verify_malformed(k);
  test_compress_hook(k);
  vectors_free(f);

  printf("test_api: %d failures\n", failures);
  return failures ? 1 : 0;
}
