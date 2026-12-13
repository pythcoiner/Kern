#ifndef DICE_MNEMONIC_H
#define DICE_MNEMONIC_H

#include "../utils/attributes.h"
#include <stdbool.h>
#include <stddef.h>

#define DICE_MNEMONIC_MAX_ROLLS 256
#define DICE_MNEMONIC_RANDOM_LEN 32

/* The mnemonic of d6 rolls typed as digits, mixed with `device_random` from
 * the device RNG: the SHA-256 of the digits then the random bytes, all 32
 * bytes for 24 words, the first 16 for 12. The rolls add to the device
 * randomness rather than replace it, so the same rolls on two devices never
 * give the same mnemonic: a SHRINCS signing counter then belongs to one
 * device. SENSITIVE: free *mnemonic_out with SECURE_FREE_STRING(). */
KERN_WARN_UNUSED_RESULT bool dice_mnemonic_from_rolls(
    const char *rolls, size_t rolls_len,
    const unsigned char device_random[DICE_MNEMONIC_RANDOM_LEN], int word_count,
    char **mnemonic_out);

#endif
