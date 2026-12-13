#ifndef SHRINCS_DESCRIPTOR_H
#define SHRINCS_DESCRIPTOR_H

#include "../utils/attributes.h"
#include "key.h"
#include <shrincs.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <wally_bip32.h>
#include <wally_script.h>

struct wally_descriptor;

/* The SHRINCS keys of mr() descriptors (bip-hashcover-descriptors.md at
 * d262abd, hashcover branch of pythcoiner's bips). A derived SHRINCS key, an
 * origin then a child path such as <0;1> and a wildcard, has no public
 * derivation, so libwally generates no script for it: each one is rewritten
 * into the definite key it stands for at an address, [fingerprint/full
 * path]<key hex>, and the script generated from that. */

/* A SHRINCS key at its full path from the master key of `fingerprint` */
typedef struct {
  unsigned char fingerprint[BIP32_KEY_FINGERPRINT_LEN];
  const uint32_t *path;
  size_t path_len;
  const unsigned char *key; /* SHRINCS_PUBKEY_LEN bytes */
} shrincs_descriptor_key_t;

typedef enum {
  SHRINCS_RESOLVE_OK = 0,
  /* A derived SHRINCS key of another signer has no key in `keys` */
  SHRINCS_RESOLVE_ERR_MISSING_KEY,
  /* A key of `keys` under our fingerprint is not ours at its path */
  SHRINCS_RESOLVE_ERR_NOT_OURS,
  /* No such multipath position, or a path Kern does not derive */
  SHRINCS_RESOLVE_ERR_PATH,
  SHRINCS_RESOLVE_ERR_INTERNAL,
} shrincs_resolve_result_t;

typedef struct {
  unsigned char script[WALLY_SCRIPTPUBKEY_P2MR_LEN];
  size_t script_len;
  /* From wally_descriptor_to_address, freed with wally_free_string() */
  char *address;
  /* A key of another signer from `keys` went in: it is used as given */
  bool foreign_keys;
} shrincs_descriptor_output_t;

/* The full path from the master key of the SHRINCS key at `index`: its
 * origin, then its child path at `multi_index` and `child_num`. False past
 * KEY_MAX_DERIVATION_DEPTH steps. */
KERN_WARN_UNUSED_RESULT bool
shrincs_descriptor_key_path(const struct wally_descriptor *desc, uint32_t index,
                            uint32_t multi_index, uint32_t child_num,
                            uint32_t path[KEY_MAX_DERIVATION_DEPTH],
                            size_t *path_len);

/* Whether the full path of every derived SHRINCS key of `desc` is at most
 * KEY_MAX_DERIVATION_DEPTH steps, the deepest Kern derives. Every position and
 * index takes as many steps as position 0, index 0. */
KERN_WARN_UNUSED_RESULT bool
shrincs_descriptor_paths_fit(const struct wally_descriptor *desc);

/* Whether `desc` holds a derived SHRINCS key: libwally derives no address for
 * it, each address needs its SHRINCS keys at that address. */
#define SHRINCS_ADDRESSES_MESSAGE                                              \
  "Addresses with SHRINCS keys need the coordinator's keys: verify them "      \
  "through Address Verification"

KERN_WARN_UNUSED_RESULT bool
shrincs_descriptor_has_derived_keys(const struct wally_descriptor *desc);

/* The scriptPubKey and address `desc` pays at multipath position
 * `multi_index` and index `child_num`. A derived SHRINCS key under our
 * fingerprint is our key at its origin, then its child path at that position
 * and index, from the loaded mnemonic; one under another fingerprint is the
 * key of `keys` at the same fingerprint and full path. Every key of `keys`
 * under our fingerprint must be ours at its path. Each of our keys is
 * generated once per call, a full SHRINCS key generation. */
KERN_WARN_UNUSED_RESULT shrincs_resolve_result_t shrincs_descriptor_resolve(
    const struct wally_descriptor *desc, uint32_t multi_index,
    uint32_t child_num, const shrincs_descriptor_key_t *keys, size_t num_keys,
    shrincs_descriptor_output_t *output);

/* The scriptPubKey of `desc` at `multi_index` and `child_num` with each
 * derived SHRINCS key replaced by a stand-in drawn from its fingerprint and
 * full path, for checks on the script's shape: two descriptors get the same
 * stand-ins exactly when their SHRINCS keys have the same origins and paths.
 */
KERN_WARN_UNUSED_RESULT bool
shrincs_descriptor_stand_in_script(const struct wally_descriptor *desc,
                                   uint32_t multi_index, uint32_t child_num,
                                   unsigned char *script, size_t script_len,
                                   size_t *written);

#endif // SHRINCS_DESCRIPTOR_H
