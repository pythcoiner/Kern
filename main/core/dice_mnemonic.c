#include "dice_mnemonic.h"
#include "../utils/secure_mem.h"
#include "kern_wally.h"
#include <wally_core.h>
#include <wally_crypto.h>

bool dice_mnemonic_from_rolls(
    const char *rolls, size_t rolls_len,
    const unsigned char device_random[DICE_MNEMONIC_RANDOM_LEN], int word_count,
    char **mnemonic_out) {
  if (mnemonic_out)
    *mnemonic_out = NULL;
  if (!rolls || rolls_len == 0 || rolls_len > DICE_MNEMONIC_MAX_ROLLS ||
      !device_random || !mnemonic_out || (word_count != 12 && word_count != 24))
    return false;

  unsigned char preimage[DICE_MNEMONIC_MAX_ROLLS + DICE_MNEMONIC_RANDOM_LEN];
  unsigned char hash[SHA256_LEN];
  memcpy(preimage, rolls, rolls_len);
  memcpy(preimage + rolls_len, device_random, DICE_MNEMONIC_RANDOM_LEN);
  bool ok =
      wally_sha256(preimage, rolls_len + DICE_MNEMONIC_RANDOM_LEN, hash,
                   sizeof(hash)) == WALLY_OK &&
      kern_bip39_mnemonic_from_bytes(NULL, hash, word_count == 12 ? 16 : 32,
                                     mnemonic_out) == WALLY_OK &&
      *mnemonic_out;
  secure_memzero(preimage, sizeof(preimage));
  secure_memzero(hash, sizeof(hash));
  return ok;
}
