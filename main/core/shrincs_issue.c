#include "shrincs_issue.h"

#include "bip32_path.h"
#include "descriptor_keys.h"
#include "key.h"
#include "shrincs_descriptor.h"
#include "shrincs_state.h"
#include <string.h>
#include <wally_bip32.h>
#include <wally_core.h>

/* 87'/coin'/account'/R */
#define ISSUE_PATH_DEPTH 4
#define SHRINCS_PURPOSE 87
#define COIN_MAINNET 0
#define COIN_TESTNET 1

bool shrincs_issue_path_ok(const uint32_t *path, size_t path_len,
                           bool testnet) {
  uint32_t coin = testnet ? COIN_TESTNET : COIN_MAINNET;
  return path && path_len == ISSUE_PATH_DEPTH &&
         path[0] == (SHRINCS_PURPOSE | BIP32_INITIAL_HARDENED_CHILD) &&
         path[1] == (coin | BIP32_INITIAL_HARDENED_CHILD) &&
         bip32_path_is_hardened(path[2]) && !bip32_path_is_hardened(path[3]);
}

/* Whether the key at `index` has `path` / `leg` / i for its key of child i */
static bool key_names_leg(const struct wally_descriptor *desc, uint32_t index,
                          uint32_t num_paths, const uint32_t *path,
                          size_t path_len, uint32_t leg) {
  uint32_t full[KEY_MAX_DERIVATION_DEPTH];
  size_t len = 0;
  for (uint32_t m = 0; m < num_paths; m++) {
    bool named = true;
    /* the last step follows the child index: the wildcard */
    for (uint32_t child = 0; named && child < 2; child++)
      named = shrincs_descriptor_key_path(desc, index, m, child, full, &len) &&
              len == path_len + 2 &&
              memcmp(full, path, path_len * sizeof(*path)) == 0 &&
              full[path_len] == leg && full[path_len + 1] == child;
    if (named)
      return true;
  }
  return false;
}

bool shrincs_issue_names_leg(const struct wally_descriptor *desc,
                             const uint32_t *path, size_t path_len,
                             uint32_t leg) {
  unsigned char wallet_fp[BIP32_KEY_FINGERPRINT_LEN];
  uint32_t num_keys = 0;
  uint32_t num_paths = 0;
  if (!desc || !path || !key_get_fingerprint(wallet_fp) ||
      wally_descriptor_get_num_keys(desc, &num_keys) != WALLY_OK ||
      wally_descriptor_get_num_paths(desc, &num_paths) != WALLY_OK)
    return false;
  for (uint32_t i = 0; i < num_keys; i++) {
    unsigned char fp[BIP32_KEY_FINGERPRINT_LEN];
    if (descriptor_key_is_shrincs(desc, i) &&
        wally_descriptor_get_key_origin_fingerprint(desc, i, fp, sizeof(fp)) ==
            WALLY_OK &&
        memcmp(fp, wallet_fp, sizeof(fp)) == 0 &&
        key_names_leg(desc, i, num_paths, path, path_len, leg))
      return true;
  }
  return false;
}

uint32_t shrincs_issue_count(uint32_t start, bool has_end, uint32_t end) {
  if (bip32_path_is_hardened(start))
    return 0;
  uint32_t last = has_end ? end : start;
  if (bip32_path_is_hardened(last))
    last = BIP32_INITIAL_HARDENED_CHILD - 1;
  uint32_t count = last - start + 1;
  return count < SHRINCS_ISSUE_MAX_KEYS ? count : SHRINCS_ISSUE_MAX_KEYS;
}

bool shrincs_issue_key(const uint32_t *path, size_t path_len, uint32_t leg,
                       uint32_t index,
                       unsigned char key_out[SHRINCS_PUBKEY_LEN]) {
  uint32_t full[KEY_MAX_DERIVATION_DEPTH];
  if (!path || path_len > KEY_MAX_DERIVATION_DEPTH - 2)
    return false;
  memcpy(full, path, path_len * sizeof(*path));
  full[path_len] = leg;
  full[path_len + 1] = index;
  return key_get_shrincs_public_key(full, path_len + 2, key_out) &&
         shrincs_state_issue(full, path_len + 2);
}
