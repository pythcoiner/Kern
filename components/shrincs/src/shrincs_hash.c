#include "shrincs_internal.h"

#include <string.h>

static void be32(uint8_t *out, uint32_t x) {
  for (int i = 0; i < 4; i++)
    out[i] = (uint8_t)(x >> (24 - 8 * i));
}

static void be64(uint8_t *out, uint64_t x) {
  for (int i = 0; i < 8; i++)
    out[i] = (uint8_t)(x >> (56 - 8 * i));
}

void shrincs_adrs(uint8_t adrs[ADRS_LEN], uint8_t height, uint64_t index,
                  uint8_t type, uint32_t w1, uint32_t w2, uint32_t w3) {
  adrs[0] = height;
  be64(adrs + 1, index);
  adrs[9] = type;
  be32(adrs + 10, w1);
  be32(adrs + 14, w2);
  be32(adrs + 18, w3);
}

void shrincs_adrs_set_word3(uint8_t adrs[ADRS_LEN], uint32_t w3) {
  be32(adrs + 18, w3);
}

void shrincs_hasher_init(shrincs_hasher *h, const uint8_t pk_seed[NODE_LEN]) {
  uint8_t block[64] = {0};
  memcpy(block, pk_seed, NODE_LEN);
  shrincs_sha256 s;
  shrincs_sha256_init(&s);
  shrincs_sha256_compress(s.state, block);
  memcpy(h->midstate, s.state, sizeof(h->midstate));
  h->pk_seed = pk_seed;
}

void shrincs_th_begin(const shrincs_hasher *h, shrincs_sha256 *s,
                      const uint8_t adrs[ADRS_LEN]) {
  memcpy(s->state, h->midstate, sizeof(s->state));
  s->buf_len = 0;
  s->total = 64;
  shrincs_sha256_update(s, adrs, ADRS_LEN);
}

void shrincs_th_end(shrincs_sha256 *s, uint8_t out[NODE_LEN]) {
  uint8_t digest[32];
  shrincs_sha256_final(s, digest);
  memcpy(out, digest, NODE_LEN);
}

void shrincs_th(const shrincs_hasher *h, const uint8_t adrs[ADRS_LEN],
                const uint8_t *m, size_t len, uint8_t out[NODE_LEN]) {
  shrincs_sha256 s;
  shrincs_th_begin(h, &s, adrs);
  shrincs_sha256_update(&s, m, len);
  shrincs_th_end(&s, out);
}

void shrincs_h2(const shrincs_hasher *h, const uint8_t adrs[ADRS_LEN],
                const uint8_t left[NODE_LEN], const uint8_t right[NODE_LEN],
                uint8_t out[NODE_LEN]) {
  shrincs_sha256 s;
  shrincs_th_begin(h, &s, adrs);
  shrincs_sha256_update(&s, left, NODE_LEN);
  shrincs_sha256_update(&s, right, NODE_LEN);
  shrincs_th_end(&s, out);
}

void shrincs_h_grind(const shrincs_hasher *h, const uint8_t adrs[ADRS_LEN],
                     const uint8_t digest[32], uint16_t counter,
                     uint8_t out[NODE_LEN]) {
  uint8_t tail[10] = {0};
  tail[8] = (uint8_t)(counter >> 8);
  tail[9] = (uint8_t)counter;
  shrincs_sha256 s;
  memcpy(s.state, h->midstate, sizeof(s.state));
  s.buf_len = 0;
  s.total = 64;
  /* only the first 10 ADRS bytes: height, index, type */
  shrincs_sha256_update(&s, adrs, 10);
  shrincs_sha256_update(&s, digest, 32);
  shrincs_sha256_update(&s, tail, sizeof(tail));
  shrincs_th_end(&s, out);
}

static void absorb_bound(shrincs_sha256 *s, const shrincs_bound *m) {
  uint8_t prefix[2] = {0, (uint8_t)m->ctx_len};
  shrincs_sha256_update(s, prefix, sizeof(prefix));
  shrincs_sha256_update(s, m->ctx, m->ctx_len);
  shrincs_sha256_update(s, m->root, NODE_LEN);
  shrincs_sha256_update(s, m->msg, SHRINCS_MSG_LEN);
}

static void leaf_bytes(uint8_t out[9], uint8_t leaf_height,
                       uint64_t leaf_index) {
  out[0] = leaf_height;
  be64(out + 1, leaf_index);
}

void shrincs_h_msg_sl(const uint8_t r[NODE_LEN],
                      const uint8_t pk_seed[NODE_LEN],
                      const uint8_t sl_root[NODE_LEN], const shrincs_bound *m,
                      uint8_t out[32]) {
  uint8_t inner[32];
  static const uint8_t zero[4] = {0};
  shrincs_sha256 s;
  shrincs_sha256_init(&s);
  shrincs_sha256_update(&s, r, NODE_LEN);
  shrincs_sha256_update(&s, pk_seed, NODE_LEN);
  shrincs_sha256_update(&s, sl_root, NODE_LEN);
  absorb_bound(&s, m);
  shrincs_sha256_final(&s, inner);
  shrincs_sha256_init(&s);
  shrincs_sha256_update(&s, r, NODE_LEN);
  shrincs_sha256_update(&s, pk_seed, NODE_LEN);
  shrincs_sha256_update(&s, inner, sizeof(inner));
  shrincs_sha256_update(&s, zero, sizeof(zero));
  shrincs_sha256_final(&s, out);
}

void shrincs_h_msg_sf(const uint8_t r[NODE_LEN],
                      const uint8_t pk_seed[NODE_LEN],
                      const uint8_t sf_root[NODE_LEN], uint8_t leaf_height,
                      uint64_t leaf_index, const shrincs_bound *m,
                      uint8_t out[32]) {
  uint8_t inner[32];
  uint8_t leaf[9];
  leaf_bytes(leaf, leaf_height, leaf_index);
  shrincs_sha256 s;
  shrincs_sha256_init(&s);
  shrincs_sha256_update(&s, r, NODE_LEN);
  shrincs_sha256_update(&s, pk_seed, NODE_LEN);
  shrincs_sha256_update(&s, sf_root, NODE_LEN);
  shrincs_sha256_update(&s, leaf, sizeof(leaf));
  absorb_bound(&s, m);
  shrincs_sha256_final(&s, inner);
  shrincs_sha256_init(&s);
  shrincs_sha256_update(&s, r, NODE_LEN);
  shrincs_sha256_update(&s, pk_seed, NODE_LEN);
  shrincs_sha256_update(&s, inner, sizeof(inner));
  shrincs_sha256_update(&s, leaf, sizeof(leaf));
  shrincs_sha256_final(&s, out);
}

/* HMAC-SHA256 keyed with one block whose first NODE_LEN bytes are `sk_prf`
 * and the rest `fill`, on `head` then the bound message. */
static void prf_msg(const uint8_t sk_prf[NODE_LEN], uint8_t fill,
                    const uint8_t *head, size_t head_len, const uint8_t *head2,
                    size_t head2_len, const shrincs_bound *m,
                    uint8_t out[NODE_LEN]) {
  uint8_t pad[64];
  uint8_t inner[32];
  shrincs_sha256 s;
  memset(pad, fill ^ 0x36, sizeof(pad));
  for (int i = 0; i < NODE_LEN; i++)
    pad[i] = sk_prf[i] ^ 0x36;
  shrincs_sha256_init(&s);
  shrincs_sha256_update(&s, pad, sizeof(pad));
  shrincs_sha256_update(&s, head, head_len);
  shrincs_sha256_update(&s, head2, head2_len);
  absorb_bound(&s, m);
  shrincs_sha256_final(&s, inner);
  memset(pad, fill ^ 0x5c, sizeof(pad));
  for (int i = 0; i < NODE_LEN; i++)
    pad[i] = sk_prf[i] ^ 0x5c;
  shrincs_sha256_init(&s);
  shrincs_sha256_update(&s, pad, sizeof(pad));
  shrincs_sha256_update(&s, inner, sizeof(inner));
  shrincs_sha256_final(&s, inner);
  memcpy(out, inner, NODE_LEN);
  shrincs_wipe(pad, sizeof(pad));
  shrincs_wipe(&s, sizeof(s));
}

void shrincs_prf_msg_sl(const uint8_t sk_prf[NODE_LEN],
                        const uint8_t opt_rand[NODE_LEN],
                        const shrincs_bound *m, uint8_t out[NODE_LEN]) {
  prf_msg(sk_prf, 0x00, opt_rand, NODE_LEN, NULL, 0, m, out);
}

void shrincs_prf_msg_sf(const uint8_t sk_prf[NODE_LEN],
                        const uint8_t pk_seed[NODE_LEN], uint8_t leaf_height,
                        uint64_t leaf_index, const shrincs_bound *m,
                        uint8_t out[NODE_LEN]) {
  uint8_t leaf[9];
  leaf_bytes(leaf, leaf_height, leaf_index);
  prf_msg(sk_prf, 0xff, pk_seed, NODE_LEN, leaf, sizeof(leaf), m, out);
}

void shrincs_base_2b(const uint8_t *x, size_t x_len, unsigned b, uint32_t *out,
                     size_t out_len) {
  size_t j = 0;
  unsigned bits = 0;
  uint64_t total = 0;
  for (size_t i = 0; i < out_len; i++) {
    while (bits < b) {
      total = (total << 8) + (j < x_len ? x[j] : 0);
      j++;
      bits += 8;
    }
    bits -= b;
    out[i] = (uint32_t)(total >> bits);
    total &= ((uint64_t)1 << bits) - 1;
  }
}
