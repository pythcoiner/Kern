#ifndef SHRINCS_ISSUE_H
#define SHRINCS_ISSUE_H

#include "../utils/attributes.h"
#include <shrincs.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <wally_descriptor.h>

/* SHRINCS Key Issuance (bip-shrincs-signing.md at 42234be6, hashcover branch
 * of pythcoiner's bips): the key of child index i is the SHRINCS key at
 * DERIVATION_PATH / LEG / i. */

/* The most keys one answer holds, each a full SHRINCS key generation of about
 * 426k compressions: 2.8 s on the P4 with the SHA accelerator, so about 23 s
 * behind the progress dialog. The coordinator asks again for the rest. */
#define SHRINCS_ISSUE_MAX_KEYS 8

/* Whether `path` is 87'/coin'/account'/R, coin 1' on testnet and 0' else */
KERN_WARN_UNUSED_RESULT bool
shrincs_issue_path_ok(const uint32_t *path, size_t path_len, bool testnet);

/* Whether `desc` holds a derived SHRINCS key under our fingerprint whose
 * origin is `path` and whose child path, at some multipath position, is `leg`
 * then the wildcard */
KERN_WARN_UNUSED_RESULT bool
shrincs_issue_names_leg(const struct wally_descriptor *desc,
                        const uint32_t *path, size_t path_len, uint32_t leg);

/* How many keys the answer to START..END, or START alone, holds: at most
 * SHRINCS_ISSUE_MAX_KEYS, and none past an unhardened index. 0 when START is
 * hardened: no wildcard reaches it. */
KERN_WARN_UNUSED_RESULT uint32_t shrincs_issue_count(uint32_t start,
                                                     bool has_end,
                                                     uint32_t end);

/* The key at `path` / `leg` / `index` of the loaded mnemonic, then its
 * counter record (shrincs_state_issue) */
KERN_WARN_UNUSED_RESULT bool
shrincs_issue_key(const uint32_t *path, size_t path_len, uint32_t leg,
                  uint32_t index, unsigned char key_out[SHRINCS_PUBKEY_LEN]);

#endif // SHRINCS_ISSUE_H
