#include "shrincs_descriptor.h"

#include "bip32_path.h"
#include "descriptor_keys.h"
#include "key.h"
#include "wallet.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <wally_core.h>
#include <wally_crypto.h>
#include <wally_descriptor.h>

/* "[fingerprint/full path]key hex": every step at most "/4294967295'" */
#define DEFINITE_KEY_MAX_LEN                                                   \
  (1 + 2 * BIP32_KEY_FINGERPRINT_LEN + KEY_MAX_DERIVATION_DEPTH * 12 + 1 +     \
   2 * SHRINCS_PUBKEY_LEN)

/* The key a derived SHRINCS key stands for, at its fingerprint and full path */
typedef shrincs_resolve_result_t (*key_source_t)(
    void *ctx, const unsigned char *fingerprint, const uint32_t *path,
    size_t path_len, unsigned char key_out[SHRINCS_PUBKEY_LEN]);

static bool is_derived_shrincs_key(const struct wally_descriptor *desc,
                                   uint32_t index) {
  uint32_t features = 0;
  return wally_descriptor_get_key_features(desc, index, &features) ==
             WALLY_OK &&
         (features & WALLY_MS_IS_SHRINCS) && !(features & WALLY_MS_IS_RAW);
}

bool shrincs_descriptor_key_path(const struct wally_descriptor *desc,
                                 uint32_t index, uint32_t multi_index,
                                 uint32_t child_num,
                                 uint32_t path[KEY_MAX_DERIVATION_DEPTH],
                                 size_t *path_len) {
  descriptor_key_ref_t ref = {.index = index,
                              .participant = DESCRIPTOR_KEY_NOT_MUSIG};
  char *origin = descriptor_key_origin_path_alloc(desc, ref);
  size_t depth = 0;
  size_t steps = 0;
  bool ok =
      origin &&
      (origin[0] == '\0' ||
       bip32_path_parse(origin, path, &depth, KEY_MAX_DERIVATION_DEPTH)) &&
      descriptor_key_child_steps(desc, ref, multi_index, child_num,
                                 path + depth, KEY_MAX_DERIVATION_DEPTH - depth,
                                 &steps);
  wally_free_string(origin);
  *path_len = depth + steps;
  return ok;
}

bool shrincs_descriptor_paths_fit(const struct wally_descriptor *desc) {
  uint32_t num_keys = 0;
  if (wally_descriptor_get_num_keys(desc, &num_keys) != WALLY_OK)
    return false;
  for (uint32_t i = 0; i < num_keys; i++) {
    uint32_t path[KEY_MAX_DERIVATION_DEPTH];
    size_t path_len = 0;
    if (is_derived_shrincs_key(desc, i) &&
        !shrincs_descriptor_key_path(desc, i, 0, 0, path, &path_len))
      return false;
  }
  return true;
}

bool shrincs_descriptor_has_derived_keys(const struct wally_descriptor *desc) {
  uint32_t num_keys = 0;
  if (wally_descriptor_get_num_keys(desc, &num_keys) != WALLY_OK)
    return false;
  for (uint32_t i = 0; i < num_keys; i++)
    if (is_derived_shrincs_key(desc, i))
      return true;
  return false;
}

/* "[fingerprint/origin]child path", the derived SHRINCS key at `index` as
 * written. Freed with free(). */
static char *written_key_alloc(const struct wally_descriptor *desc,
                               uint32_t index) {
  unsigned char fp[BIP32_KEY_FINGERPRINT_LEN];
  char *origin = NULL;
  char *child = NULL;
  char *text = NULL;
  if (wally_descriptor_get_key_origin_fingerprint(desc, index, fp,
                                                  sizeof(fp)) == WALLY_OK &&
      wally_descriptor_get_key_origin_path_str(desc, index, &origin) ==
          WALLY_OK &&
      wally_descriptor_get_key_child_path_str(desc, index, &child) ==
          WALLY_OK) {
    const char *sep = origin[0] ? "/" : "";
    int len = snprintf(NULL, 0, "[%02x%02x%02x%02x%s%s]%s", fp[0], fp[1], fp[2],
                       fp[3], sep, origin, child);
    text = len > 0 ? malloc((size_t)len + 1) : NULL;
    if (text)
      snprintf(text, (size_t)len + 1, "[%02x%02x%02x%02x%s%s]%s", fp[0], fp[1],
               fp[2], fp[3], sep, origin, child);
  }
  wally_free_string(origin);
  wally_free_string(child);
  return text;
}

/* Where `key` is written in `text` from `from` on as a whole key expression.
 * libwally keeps the fingerprint as written, in either case. */
static const char *find_written_key(const char *from, const char *key) {
  size_t len = strlen(key);
  for (const char *p = strchr(from, '['); p; p = strchr(p + 1, '[')) {
    if (strncasecmp(p, key, len) == 0 && (p[len] == ')' || p[len] == ','))
      return p;
  }
  return NULL;
}

static bool definite_key_text(const unsigned char *fingerprint,
                              const uint32_t *path, size_t path_len,
                              const unsigned char *key,
                              char out[DEFINITE_KEY_MAX_LEN + 1]) {
  char path_text[KEY_MAX_DERIVATION_DEPTH * 12 + 2];
  if (!bip32_path_format(path, path_len, path_text, sizeof(path_text)))
    return false;
  /* past the "m" */
  int off = snprintf(out, DEFINITE_KEY_MAX_LEN + 1, "[%02x%02x%02x%02x%s]",
                     fingerprint[0], fingerprint[1], fingerprint[2],
                     fingerprint[3], path_text + 1);
  for (size_t i = 0; i < SHRINCS_PUBKEY_LEN; i++)
    off += snprintf(out + off, DEFINITE_KEY_MAX_LEN + 1 - (size_t)off, "%02x",
                    key[i]);
  return true;
}

/* `desc` with each derived SHRINCS key rewritten into the definite key
 * `source` gives at `multi_index` and `child_num`, parsed */
static shrincs_resolve_result_t
definite_alloc(const struct wally_descriptor *desc, uint32_t multi_index,
               uint32_t child_num, key_source_t source, void *ctx,
               struct wally_descriptor **out) {
  uint32_t num_keys = 0;
  uint32_t num_paths = 0;
  uint32_t network = 0;
  char *text = NULL;
  *out = NULL;
  if (wally_descriptor_get_num_keys(desc, &num_keys) != WALLY_OK ||
      wally_descriptor_get_num_paths(desc, &num_paths) != WALLY_OK ||
      wally_descriptor_get_network(desc, &network) != WALLY_OK ||
      wally_descriptor_canonicalize(desc, WALLY_MS_CANONICAL_NO_CHECKSUM,
                                    &text) != WALLY_OK)
    return SHRINCS_RESOLVE_ERR_INTERNAL;
  if (multi_index >= num_paths) {
    wally_free_string(text);
    return SHRINCS_RESOLVE_ERR_PATH;
  }

  size_t text_len = strlen(text);
  char *rewritten = malloc(text_len + num_keys * DEFINITE_KEY_MAX_LEN + 1);
  shrincs_resolve_result_t result =
      rewritten ? SHRINCS_RESOLVE_OK : SHRINCS_RESOLVE_ERR_INTERNAL;
  size_t len = 0;
  const char *p = text;
  /* Key expressions are numbered in the order they are written */
  for (uint32_t i = 0; result == SHRINCS_RESOLVE_OK && i < num_keys; i++) {
    if (!is_derived_shrincs_key(desc, i))
      continue;
    unsigned char fp[BIP32_KEY_FINGERPRINT_LEN];
    uint32_t path[KEY_MAX_DERIVATION_DEPTH];
    size_t path_len = 0;
    unsigned char key[SHRINCS_PUBKEY_LEN];
    char definite[DEFINITE_KEY_MAX_LEN + 1];
    char *written = written_key_alloc(desc, i);
    const char *at = written ? find_written_key(p, written) : NULL;
    if (!at || wally_descriptor_get_key_origin_fingerprint(
                   desc, i, fp, sizeof(fp)) != WALLY_OK) {
      result = SHRINCS_RESOLVE_ERR_INTERNAL;
    } else if (!shrincs_descriptor_key_path(desc, i, multi_index, child_num,
                                            path, &path_len)) {
      result = SHRINCS_RESOLVE_ERR_PATH;
    } else {
      result = source(ctx, fp, path, path_len, key);
      if (result == SHRINCS_RESOLVE_OK &&
          !definite_key_text(fp, path, path_len, key, definite))
        result = SHRINCS_RESOLVE_ERR_INTERNAL;
    }
    if (result == SHRINCS_RESOLVE_OK) {
      memcpy(rewritten + len, p, (size_t)(at - p));
      len += (size_t)(at - p);
      memcpy(rewritten + len, definite, strlen(definite));
      len += strlen(definite);
      p = at + strlen(written);
    }
    free(written);
  }
  if (result == SHRINCS_RESOLVE_OK) {
    memcpy(rewritten + len, p, strlen(p) + 1);
    if (wallet_descriptor_parse(rewritten, NULL, network, out) != WALLY_OK)
      result = SHRINCS_RESOLVE_ERR_INTERNAL;
  }
  free(rewritten);
  wally_free_string(text);
  return result;
}

/* The position and index of a definite descriptor: its SHRINCS keys no
 * longer carry the multipath tuple or wildcard they were written with */
static void definite_indexes(const struct wally_descriptor *definite,
                             uint32_t *multi_index, uint32_t *child_num) {
  uint32_t num_paths = 0;
  uint32_t features = 0;
  if (wally_descriptor_get_num_paths(definite, &num_paths) != WALLY_OK ||
      num_paths < 2)
    *multi_index = 0;
  if (wally_descriptor_get_features(definite, &features) != WALLY_OK ||
      !(features & WALLY_MS_IS_RANGED))
    *child_num = 0;
}

static bool definite_script(const struct wally_descriptor *definite,
                            uint32_t multi_index, uint32_t child_num,
                            unsigned char *script, size_t script_len,
                            size_t *written) {
  return wally_descriptor_to_script(definite, 0, 0, 0, multi_index, child_num,
                                    0, script, script_len,
                                    written) == WALLY_OK &&
         *written <= script_len;
}

/* Our keys generated during one call */
typedef struct {
  uint32_t path[KEY_MAX_DERIVATION_DEPTH];
  size_t path_len;
  unsigned char key[SHRINCS_PUBKEY_LEN];
} own_key_t;

typedef struct {
  unsigned char wallet_fp[BIP32_KEY_FINGERPRINT_LEN];
  const shrincs_descriptor_key_t *keys;
  size_t num_keys;
  own_key_t *own;
  size_t num_own;
  size_t own_cap;
  bool foreign_keys;
} resolve_ctx_t;

static bool same_path(const uint32_t *a, size_t a_len, const uint32_t *b,
                      size_t b_len) {
  return a_len == b_len && memcmp(a, b, a_len * sizeof(*a)) == 0;
}

static shrincs_resolve_result_t own_key(resolve_ctx_t *ctx,
                                        const uint32_t *path, size_t path_len,
                                        const unsigned char **key_out) {
  for (size_t i = 0; i < ctx->num_own; i++) {
    if (same_path(ctx->own[i].path, ctx->own[i].path_len, path, path_len)) {
      *key_out = ctx->own[i].key;
      return SHRINCS_RESOLVE_OK;
    }
  }
  if (path_len > KEY_MAX_DERIVATION_DEPTH)
    return SHRINCS_RESOLVE_ERR_PATH;
  if (ctx->num_own == ctx->own_cap)
    return SHRINCS_RESOLVE_ERR_INTERNAL;
  own_key_t *own = &ctx->own[ctx->num_own];
  memcpy(own->path, path, path_len * sizeof(*path));
  own->path_len = path_len;
  if (!key_get_shrincs_public_key(path, path_len, own->key))
    return SHRINCS_RESOLVE_ERR_INTERNAL;
  ctx->num_own++;
  *key_out = own->key;
  return SHRINCS_RESOLVE_OK;
}

static shrincs_resolve_result_t
resolve_key(void *opaque, const unsigned char *fingerprint,
            const uint32_t *path, size_t path_len,
            unsigned char key_out[SHRINCS_PUBKEY_LEN]) {
  resolve_ctx_t *ctx = opaque;
  const unsigned char *key = NULL;
  if (memcmp(fingerprint, ctx->wallet_fp, BIP32_KEY_FINGERPRINT_LEN) == 0) {
    shrincs_resolve_result_t result = own_key(ctx, path, path_len, &key);
    if (result != SHRINCS_RESOLVE_OK)
      return result;
  }
  for (size_t i = 0; !key && i < ctx->num_keys; i++) {
    const shrincs_descriptor_key_t *given = &ctx->keys[i];
    if (memcmp(given->fingerprint, fingerprint, BIP32_KEY_FINGERPRINT_LEN) ==
            0 &&
        same_path(given->path, given->path_len, path, path_len)) {
      key = given->key;
      ctx->foreign_keys = true;
    }
  }
  if (!key)
    return SHRINCS_RESOLVE_ERR_MISSING_KEY;
  memcpy(key_out, key, SHRINCS_PUBKEY_LEN);
  return SHRINCS_RESOLVE_OK;
}

/* Every key of `keys` under our fingerprint is ours at its path */
static shrincs_resolve_result_t check_own_keys(resolve_ctx_t *ctx) {
  for (size_t i = 0; i < ctx->num_keys; i++) {
    const shrincs_descriptor_key_t *given = &ctx->keys[i];
    const unsigned char *ours = NULL;
    if (memcmp(given->fingerprint, ctx->wallet_fp, BIP32_KEY_FINGERPRINT_LEN) !=
        0)
      continue;
    shrincs_resolve_result_t result =
        own_key(ctx, given->path, given->path_len, &ours);
    if (result != SHRINCS_RESOLVE_OK)
      return result;
    if (memcmp(ours, given->key, SHRINCS_PUBKEY_LEN) != 0)
      return SHRINCS_RESOLVE_ERR_NOT_OURS;
  }
  return SHRINCS_RESOLVE_OK;
}

shrincs_resolve_result_t shrincs_descriptor_resolve(
    const struct wally_descriptor *desc, uint32_t multi_index,
    uint32_t child_num, const shrincs_descriptor_key_t *keys, size_t num_keys,
    shrincs_descriptor_output_t *output) {
  uint32_t num_desc_keys = 0;
  if (!desc || !output || (!keys && num_keys) ||
      wally_descriptor_get_num_keys(desc, &num_desc_keys) != WALLY_OK)
    return SHRINCS_RESOLVE_ERR_INTERNAL;
  memset(output, 0, sizeof(*output));
  resolve_ctx_t ctx = {
      .keys = keys, .num_keys = num_keys, .own_cap = num_desc_keys + num_keys};
  ctx.own = calloc(ctx.own_cap, sizeof(*ctx.own));
  if (!ctx.own || !key_get_fingerprint(ctx.wallet_fp)) {
    free(ctx.own);
    return SHRINCS_RESOLVE_ERR_INTERNAL;
  }

  struct wally_descriptor *definite = NULL;
  shrincs_resolve_result_t result = check_own_keys(&ctx);
  if (result == SHRINCS_RESOLVE_OK)
    result = definite_alloc(desc, multi_index, child_num, resolve_key, &ctx,
                            &definite);
  if (result == SHRINCS_RESOLVE_OK) {
    definite_indexes(definite, &multi_index, &child_num);
    if (!definite_script(definite, multi_index, child_num, output->script,
                         sizeof(output->script), &output->script_len) ||
        wally_descriptor_to_address(definite, 0, multi_index, child_num, 0,
                                    &output->address) != WALLY_OK)
      result = SHRINCS_RESOLVE_ERR_INTERNAL;
    output->foreign_keys = ctx.foreign_keys;
  }
  wally_descriptor_free(definite);
  free(ctx.own);
  return result;
}

/* The first SHRINCS_PUBKEY_LEN bytes of SHA-512(fingerprint || path) */
static shrincs_resolve_result_t
stand_in_key(void *ctx, const unsigned char *fingerprint, const uint32_t *path,
             size_t path_len, unsigned char key_out[SHRINCS_PUBKEY_LEN]) {
  (void)ctx;
  unsigned char data[BIP32_KEY_FINGERPRINT_LEN + 4 * KEY_MAX_DERIVATION_DEPTH];
  unsigned char hash[SHA512_LEN];
  memcpy(data, fingerprint, BIP32_KEY_FINGERPRINT_LEN);
  for (size_t i = 0; i < path_len; i++)
    for (int b = 0; b < 4; b++)
      data[BIP32_KEY_FINGERPRINT_LEN + 4 * i + b] =
          (unsigned char)(path[i] >> (24 - 8 * b));
  if (wally_sha512(data, BIP32_KEY_FINGERPRINT_LEN + 4 * path_len, hash,
                   sizeof(hash)) != WALLY_OK)
    return SHRINCS_RESOLVE_ERR_INTERNAL;
  memcpy(key_out, hash, SHRINCS_PUBKEY_LEN);
  return SHRINCS_RESOLVE_OK;
}

bool shrincs_descriptor_stand_in_script(const struct wally_descriptor *desc,
                                        uint32_t multi_index,
                                        uint32_t child_num,
                                        unsigned char *script,
                                        size_t script_len, size_t *written) {
  struct wally_descriptor *definite = NULL;
  if (!desc || !script || !written ||
      definite_alloc(desc, multi_index, child_num, stand_in_key, NULL,
                     &definite) != SHRINCS_RESOLVE_OK)
    return false;
  definite_indexes(definite, &multi_index, &child_num);
  bool ok = definite_script(definite, multi_index, child_num, script,
                            script_len, written);
  wally_descriptor_free(definite);
  return ok;
}
