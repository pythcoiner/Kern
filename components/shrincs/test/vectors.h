/* Loads test/vectors/shrincs.json. The file is walked key by key in order:
 * "seed" opens a key, "counter" a stateful signature, "opt_rand" a stateless
 * one, and the "signature" that follows closes it. */

#ifndef SHRINCS_TEST_VECTORS_H
#define SHRINCS_TEST_VECTORS_H

#include "shrincs.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define VECTOR_FILE "test/vectors/shrincs.json"
#define MAX_KEYS 8
#define MAX_SIGS 16

typedef struct {
  bool stateful;
  uint64_t counter;
  bool has_opt_rand;
  uint8_t opt_rand[SHRINCS_OPT_RAND_LEN];
  uint8_t msg[SHRINCS_MSG_LEN];
  uint8_t *sig; /* exactly `sig_len` bytes, so a sanitizer sees an overread */
  size_t sig_len;
} sig_vector;

typedef struct {
  uint8_t seed[SHRINCS_SEED_LEN];
  uint8_t pubkey[SHRINCS_PUBKEY_LEN];
  sig_vector sigs[MAX_SIGS];
  size_t sig_count;
} key_vector;

typedef struct {
  char context[SHRINCS_MAX_CONTEXT_LEN + 1];
  key_vector keys[MAX_KEYS];
  size_t key_count;
} vector_file;

static void vectors_fail(const char *what) {
  fprintf(stderr, "%s: %s\n", VECTOR_FILE, what);
  exit(2);
}

static int hex_nibble(char c) {
  if (c >= '0' && c <= '9')
    return c - '0';
  if (c >= 'a' && c <= 'f')
    return c - 'a' + 10;
  return -1;
}

/* Decodes the hex string at `p`, up to its closing quote, into exactly `len`
 * bytes */
static void unhex(const char *p, uint8_t *out, size_t len) {
  for (size_t i = 0; i < len; i++) {
    int hi = hex_nibble(p[2 * i]), lo = hex_nibble(p[2 * i + 1]);
    if (hi < 0 || lo < 0)
      vectors_fail("bad hex");
    out[i] = (uint8_t)(hi << 4 | lo);
  }
  if (p[2 * len] != '"')
    vectors_fail("hex of the wrong length");
}

static size_t hex_len(const char *p) {
  size_t n = 0;
  while (p[n] != '"' && p[n])
    n++;
  if (n % 2)
    vectors_fail("odd hex length");
  return n / 2;
}

/* Moves to the next key and returns it, its value at `*value` */
static bool next_key(const char **p, char key[32], const char **value) {
  const char *q = strchr(*p, '"');
  if (!q)
    return false;
  const char *end = strchr(q + 1, '"');
  if (!end || end - q - 1 >= 32)
    vectors_fail("bad key");
  memcpy(key, q + 1, (size_t)(end - q - 1));
  key[end - q - 1] = 0;
  const char *v = end + 1;
  while (*v == ' ' || *v == ':')
    v++;
  if (*v == '"')
    v++;
  *value = v;
  /* skip a string value so its content is not read as a key */
  *p = v[-1] == '"' ? strchr(v, '"') + 1 : v;
  return true;
}

static key_vector *current_key(vector_file *f) {
  if (f->key_count == 0)
    vectors_fail("signature before any seed");
  return &f->keys[f->key_count - 1];
}

static sig_vector *open_sig(vector_file *f, bool stateful) {
  key_vector *k = current_key(f);
  if (k->sig_count == MAX_SIGS)
    vectors_fail("too many signatures");
  sig_vector *s = &k->sigs[k->sig_count++];
  s->stateful = stateful;
  return s;
}

static sig_vector *last_sig(vector_file *f) {
  key_vector *k = current_key(f);
  if (k->sig_count == 0)
    vectors_fail("message before any signature");
  return &k->sigs[k->sig_count - 1];
}

static void parse_value(vector_file *f, const char *key, const char *v) {
  if (strcmp(key, "context") == 0) {
    size_t n = (size_t)(strchr(v, '"') - v);
    if (n > SHRINCS_MAX_CONTEXT_LEN)
      vectors_fail("context too long");
    memcpy(f->context, v, n);
    f->context[n] = 0;
  } else if (strcmp(key, "seed") == 0) {
    if (f->key_count == MAX_KEYS)
      vectors_fail("too many keys");
    unhex(v, f->keys[f->key_count++].seed, SHRINCS_SEED_LEN);
  } else if (strcmp(key, "public_key") == 0) {
    unhex(v, current_key(f)->pubkey, SHRINCS_PUBKEY_LEN);
  } else if (strcmp(key, "counter") == 0) {
    open_sig(f, true)->counter = strtoull(v, NULL, 10);
  } else if (strcmp(key, "opt_rand") == 0) {
    sig_vector *s = open_sig(f, false);
    s->has_opt_rand = v[-1] == '"';
    if (s->has_opt_rand)
      unhex(v, s->opt_rand, SHRINCS_OPT_RAND_LEN);
  } else if (strcmp(key, "message") == 0) {
    unhex(v, last_sig(f)->msg, SHRINCS_MSG_LEN);
  } else if (strcmp(key, "signature") == 0) {
    sig_vector *s = last_sig(f);
    s->sig_len = hex_len(v);
    s->sig = malloc(s->sig_len);
    if (!s->sig)
      vectors_fail("out of memory");
    unhex(v, s->sig, s->sig_len);
  } else if (strcmp(key, "keys") != 0 && strcmp(key, "stateful") != 0 &&
             strcmp(key, "stateless") != 0) {
    vectors_fail("unknown key");
  }
}

static vector_file *vectors_load(void) {
  FILE *fp = fopen(VECTOR_FILE, "rb");
  if (!fp)
    vectors_fail("cannot open");
  fseek(fp, 0, SEEK_END);
  long size = ftell(fp);
  fseek(fp, 0, SEEK_SET);
  char *text = malloc((size_t)size + 1);
  vector_file *f = calloc(1, sizeof(*f));
  if (!text || !f || fread(text, 1, (size_t)size, fp) != (size_t)size)
    vectors_fail("cannot read");
  fclose(fp);
  text[size] = 0;
  const char *p = text;
  const char *value;
  char key[32];
  while (next_key(&p, key, &value))
    parse_value(f, key, value);
  free(text);
  return f;
}

static void vectors_free(vector_file *f) {
  for (size_t k = 0; k < f->key_count; k++)
    for (size_t s = 0; s < f->keys[k].sig_count; s++)
      free(f->keys[k].sigs[s].sig);
  free(f);
}

#endif
