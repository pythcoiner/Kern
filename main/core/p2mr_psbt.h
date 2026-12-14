#ifndef P2MR_PSBT_H
#define P2MR_PSBT_H

#include "../utils/attributes.h"
#include "key.h"
#include "p2mr_fields.h"
#include "psbt.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* P2MR inputs and outputs of registered mr() descriptors, SHRINCS keys
 * included (bip-hashcover-psbt.md at d262abd). */

typedef enum {
  P2MR_PSBT_OK,
  /* nothing of ours, or not P2MR */
  P2MR_PSBT_NONE,
  /* a SHRINCS key under our fingerprint is not ours at its path: the whole
   * PSBT is refused */
  P2MR_PSBT_ERR_NOT_OURS,
  P2MR_PSBT_ERR_INTERNAL,
} p2mr_psbt_result_t;

/* Claims P2MR input `i` for a registered mr() descriptor: an mr() holding our
 * fingerprint, at a multipath position and the index a derivation of the
 * input ends with, which resolves with the input's PSBT_IN_SHRINCS_DERIVATION
 * keys to the spent scriptPubKey. */
KERN_WARN_UNUSED_RESULT p2mr_psbt_result_t p2mr_psbt_claim_input(
    const struct wally_psbt *psbt, size_t i, claim_t *claim_out);

/* The same for P2MR output `i`, from its PSBT_OUT_TAP_BIP32_DERIVATION and
 * PSBT_OUT_SHRINCS_DERIVATION, once its PSBT_OUT_P2MR_TREE rebuilds the
 * output's root. A cosigner's SHRINCS key is used as the PSBT gives it. */
KERN_WARN_UNUSED_RESULT p2mr_psbt_result_t p2mr_psbt_claim_output(
    const struct wally_psbt *psbt, size_t i, claim_t *claim_out);

/* The first derivation of P2MR input or output keys, x-only or SHRINCS,
 * under `fp`: its fingerprint then its path, as a PSBT keypath. */
KERN_WARN_UNUSED_RESULT bool
p2mr_psbt_input_keypath(const struct wally_psbt *psbt, size_t i,
                        const unsigned char *fp, unsigned char *keypath_out,
                        size_t keypath_cap, size_t *keypath_len);
KERN_WARN_UNUSED_RESULT bool
p2mr_psbt_output_keypath(const struct wally_psbt *psbt, size_t i,
                         const unsigned char *fp, unsigned char *keypath_out,
                         size_t keypath_cap, size_t *keypath_len);

/* The leaf of input `i` PSBT_IN_P2MR_LEAF_SCRIPT gives for `leaf_hash` */
KERN_WARN_UNUSED_RESULT bool p2mr_psbt_find_leaf(const struct wally_psbt *psbt,
                                                 size_t i,
                                                 const unsigned char *leaf_hash,
                                                 p2mr_leaf_t *leaf_out);

/* BIP-342 sighash of a leaf of a P2MR input, with key version 0 (BIP-340) or
 * 3 (SHRINCS), every input's spent script and amount in it */
KERN_WARN_UNUSED_RESULT bool
p2mr_psbt_sighash(const struct wally_psbt *psbt, const struct wally_tx *tx,
                  size_t i, const p2mr_leaf_t *leaf, uint32_t key_version,
                  uint32_t sighash_type, unsigned char *sighash_out);

/* Signs the leaves of claimed P2MR input `i` that PSBT_IN_TAP_BIP32_DERIVATION
 * lists for an own secp256k1 key of the claim's descriptor, at the claim's
 * position and index, into PSBT_IN_TAP_SCRIPT_SIG. Writes the number of
 * signatures added. */
KERN_WARN_UNUSED_RESULT bool p2mr_psbt_sign_keys(struct wally_psbt *psbt,
                                                 const struct wally_tx *tx,
                                                 size_t i, const claim_t *claim,
                                                 size_t *added_out);

/* One SHRINCS signature of ours: a key PSBT_IN_SHRINCS_DERIVATION lists, and a
 * leaf it lists for it that pushes the key and has no signature by it yet */
typedef struct {
  size_t input_index;
  unsigned char key[P2MR_SHRINCS_KEY_LEN];
  unsigned char leaf_hash[P2MR_HASH_LEN];
  uint32_t path[KEY_MAX_DERIVATION_DEPTH];
  size_t path_len;
  /* the key signs one leaf of the input, and the state lets it sign
   * statefully (shrincs_state.h); else stateless */
  bool stateful;
} p2mr_shrincs_job_t;

/* The SHRINCS keys of input `i` under our fingerprint that
 * p2mr_psbt_plan_shrincs() would generate, not yet generated: how many, and
 * the path of the first in `path` and `*path_len` when there is one. Lets a
 * caller generate them one by one ahead of the plan, each a full SHRINCS key
 * generation. */
KERN_WARN_UNUSED_RESULT size_t p2mr_psbt_shrincs_keys_to_generate(
    const struct wally_psbt *psbt, size_t i,
    uint32_t path[KEY_MAX_DERIVATION_DEPTH], size_t *path_len);

/* Appends the SHRINCS signatures of claimed P2MR input `i` to `*jobs`, from
 * realloc(). Each key under our fingerprint is generated again and must be
 * the one the PSBT gives. */
KERN_WARN_UNUSED_RESULT p2mr_psbt_result_t
p2mr_psbt_plan_shrincs(const struct wally_psbt *psbt, size_t i,
                       p2mr_shrincs_job_t **jobs, size_t *num_jobs);

/* Makes and verifies the SHRINCS signature of `job`, then writes it as the
 * input's PSBT_IN_SHRINCS_SIG, with the hash type byte when it is not
 * DEFAULT. A stateful job reserves its counter first, and signs stateless when
 * the state refuses or the stateful signature fails. */
KERN_WARN_UNUSED_RESULT bool
p2mr_psbt_sign_shrincs(struct wally_psbt *psbt, const struct wally_tx *tx,
                       const p2mr_shrincs_job_t *job);

/* PSBT_IN_SHRINCS_SIG entries of input `i` */
KERN_WARN_UNUSED_RESULT size_t
p2mr_psbt_shrincs_sig_count(const struct wally_psbt *psbt, size_t i);

#endif // P2MR_PSBT_H
