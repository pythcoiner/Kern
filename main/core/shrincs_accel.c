#include "shrincs_accel.h"

#ifdef CONFIG_KERN_SHRINCS_HW_SHA

#include "../utils/secure_mem.h"
#include <hal/sha_types.h>
#include <sha/sha_core.h>
#include <shrincs.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

/*
 * Compressions per hold. While the peripheral is held nothing else on the
 * device can hash or encrypt; releasing and reacquiring it costs about 19 us
 * and pulses a peripheral reset, clobbering the mode, which hold_begin()
 * reasserts. The state is reloaded every block anyway.
 */
#define HOLD_BLOCKS CONFIG_KERN_SHRINCS_HW_SHA_CHUNK

static unsigned held_blocks;

static void hold_begin(void) {
  esp_sha_acquire_hardware();
  esp_sha_set_mode(SHA2_256);
  held_blocks = 0;
}

static void hold_end(void) { esp_sha_release_hardware(); }

/*
 * The engine keeps the state and takes the block as big-endian bytes in
 * memory, word-aligned: SHRINCS keeps its state as host-order words, the
 * P4's little-endian. The buffers live across the hold and are wiped once, at
 * its end, rather than every block.
 */
static uint32_t h[8];
static uint32_t m[16];

static void hw_compress(uint32_t state[8], const uint8_t block[64]) {
  if (held_blocks == HOLD_BLOCKS) {
    hold_end();
    hold_begin();
  }
  for (int i = 0; i < 8; i++)
    h[i] = __builtin_bswap32(state[i]);
  const void *words = block;
  if ((uintptr_t)block & 3) {
    memcpy(m, block, sizeof(m));
    words = m;
  }
  esp_sha_write_digest_state(SHA2_256, h);
  esp_sha_block(SHA2_256, words, false);
  esp_sha_read_digest_state(SHA2_256, h);
  for (int i = 0; i < 8; i++)
    state[i] = __builtin_bswap32(h[i]);
  held_blocks++;
}

/*
 * SHA-256("abc"), one block from the IV, through hw_compress. A wrong layout
 * or mode would give wrong keys and signatures that verify nowhere: check it
 * at each begin, about 10 us, and keep software on a wrong answer.
 */
static bool self_check(void) {
  uint32_t state[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                       0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
  static const uint32_t expected[8] = {0xba7816bf, 0x8f01cfea, 0x414140de,
                                       0x5dae2223, 0xb00361a3, 0x96177a9c,
                                       0xb410ff61, 0xf20015ad};
  uint8_t block[64] = {'a', 'b', 'c', 0x80};
  block[63] = 24; /* the message length in bits */
  hw_compress(state, block);
  return memcmp(state, expected, sizeof(state)) == 0;
}

/* Whether begin routed SHRINCS to the accelerator, which it then holds */
static bool routed;

void shrincs_accel_begin(void) {
  hold_begin();
  routed = self_check();
  if (routed)
    shrincs_set_compress(hw_compress);
  else
    hold_end();
}

void shrincs_accel_end(void) {
  shrincs_set_compress(NULL);
  secure_memzero(h, sizeof(h));
  secure_memzero(m, sizeof(m));
  if (routed)
    hold_end();
  routed = false;
}

#endif /* CONFIG_KERN_SHRINCS_HW_SHA */
