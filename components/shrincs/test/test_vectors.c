/* The bdk_shrincs 0.1.0 vectors: every public key and signature is reproduced
 * byte for byte, verify accepts every signature and refuses it with a byte
 * flipped, a wrong message, a wrong key, a wrong context or a wrong length. */

#include "shrincs.h"
#include "vectors.h"

/* every FLIP_STRIDE-th byte of a signature is flipped, then the last one */
#define FLIP_STRIDE 67

static int failures;
static int keys_checked, sigs_checked;
static char current_name[64] = "";

#define CHECK(cond)                                                            \
  do {                                                                         \
    if (!(cond)) {                                                             \
      fprintf(stderr, "%s:%d: %s: check failed: %s\n", __FILE__, __LINE__,     \
              current_name, #cond);                                            \
      failures++;                                                              \
    }                                                                          \
  } while (0)

static const uint8_t *ctx;
static size_t ctx_len;

static bool verify(const uint8_t *pubkey, const uint8_t *msg,
                   const uint8_t *sig, size_t len) {
  return shrincs_verify(pubkey, msg, ctx, ctx_len, sig, len);
}

static shrincs_status sign(const key_vector *k, const sig_vector *s,
                           uint8_t *sig, size_t size, size_t *len) {
  if (s->stateful)
    return shrincs_sign_stateful(k->seed, k->pubkey, s->counter, s->msg, ctx,
                                 ctx_len, sig, size, len);
  return shrincs_sign_stateless(k->seed, k->pubkey,
                                s->has_opt_rand ? s->opt_rand : NULL, s->msg,
                                ctx, ctx_len, sig, size, len);
}

static void check_sign(const key_vector *k, const sig_vector *s) {
  size_t len = 0;
  CHECK(sign(k, s, NULL, 0, &len) == SHRINCS_OK);
  CHECK(len == s->sig_len);
  uint8_t *sig = malloc(s->sig_len);
  CHECK(sign(k, s, sig, s->sig_len, &len) == SHRINCS_OK);
  CHECK(len == s->sig_len && memcmp(sig, s->sig, s->sig_len) == 0);
  free(sig);
}

static void check_flip(const key_vector *k, const sig_vector *s, uint8_t *sig,
                       size_t i) {
  sig[i] ^= 0x01;
  CHECK(!verify(k->pubkey, s->msg, sig, s->sig_len));
  sig[i] ^= 0x01;
}

static void check_flips(const key_vector *k, const sig_vector *s) {
  uint8_t *sig = malloc(s->sig_len);
  memcpy(sig, s->sig, s->sig_len);
  for (size_t i = 0; i < s->sig_len; i += FLIP_STRIDE)
    check_flip(k, s, sig, i);
  check_flip(k, s, sig, s->sig_len - 1);
  free(sig);
}

static void check_verify(const vector_file *f, size_t key_index,
                         const sig_vector *s) {
  const key_vector *k = &f->keys[key_index];
  const key_vector *other = &f->keys[(key_index + 1) % f->key_count];
  CHECK(shrincs_sig_len(s->sig[0]) == s->sig_len);
  CHECK(verify(k->pubkey, s->msg, s->sig, s->sig_len));
  check_flips(k, s);

  uint8_t msg[SHRINCS_MSG_LEN];
  memcpy(msg, s->msg, sizeof(msg));
  msg[SHRINCS_MSG_LEN - 1] ^= 0x80;
  CHECK(!verify(k->pubkey, msg, s->sig, s->sig_len));
  CHECK(!verify(other->pubkey, s->msg, s->sig, s->sig_len));
  CHECK(
      !shrincs_verify(k->pubkey, s->msg, ctx, ctx_len - 1, s->sig, s->sig_len));
  CHECK(!verify(k->pubkey, s->msg, s->sig, s->sig_len - 1));
  uint8_t *longer = malloc(s->sig_len + 1);
  memcpy(longer, s->sig, s->sig_len);
  longer[s->sig_len] = 0;
  CHECK(!verify(k->pubkey, s->msg, longer, s->sig_len + 1));
  free(longer);
}

int main(void) {
  vector_file *f = vectors_load();
  ctx = (const uint8_t *)f->context;
  ctx_len = strlen(f->context);
  CHECK(strcmp(f->context, "bitcoin/tapscript") == 0);
  CHECK(f->key_count >= 2);

  for (size_t k = 0; k < f->key_count; k++) {
    const key_vector *key = &f->keys[k];
    uint8_t pubkey[SHRINCS_PUBKEY_LEN];
    snprintf(current_name, sizeof(current_name), "key %zu", k);
    shrincs_keygen(key->seed, pubkey);
    CHECK(memcmp(pubkey, key->pubkey, sizeof(pubkey)) == 0);
    keys_checked++;
    for (size_t i = 0; i < key->sig_count; i++) {
      const sig_vector *s = &key->sigs[i];
      if (s->stateful)
        snprintf(current_name, sizeof(current_name),
                 "key %zu stateful counter %llu", k,
                 (unsigned long long)s->counter);
      else
        snprintf(current_name, sizeof(current_name), "key %zu stateless%s", k,
                 s->has_opt_rand ? " with opt_rand" : "");
      check_sign(key, s);
      check_verify(f, k, s);
      sigs_checked++;
    }
  }
  vectors_free(f);

  printf("test_vectors: %d keys, %d signatures, %d failures\n", keys_checked,
         sigs_checked, failures);
  return failures ? 1 : 0;
}
