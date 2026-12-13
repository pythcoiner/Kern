#ifndef P2MR_FIELDS_H
#define P2MR_FIELDS_H

#include "../utils/attributes.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <wally_core.h>
#include <wally_psbt.h>

/* The P2MR and SHRINCS PSBT fields (bip-hashcover-psbt.md at d262abd,
 * hashcover branch of pythcoiner's bips). libwally keeps them among the
 * unknown fields, keyed by the type byte then the key data. */
#define PSBT_IN_P2MR_LEAF_SCRIPT 0x24
#define PSBT_IN_SHRINCS_DERIVATION 0x25
#define PSBT_IN_SHRINCS_SIG 0x26
#define PSBT_OUT_P2MR_TREE 0x0b
#define PSBT_OUT_SHRINCS_DERIVATION 0x0c

#define P2MR_LEAF_VERSION 0xc0
/* The control byte of a P2MR control block: the leaf version, parity bit
 * set */
#define P2MR_CONTROL_BYTE 0xc1
#define P2MR_HASH_LEN 32
#define P2MR_SHRINCS_KEY_LEN 48
#define P2MR_MAX_DEPTH 128

/* OP_2, then a push of 32 bytes */
KERN_WARN_UNUSED_RESULT bool p2mr_spk_is_p2mr(const unsigned char *spk,
                                              size_t spk_len);

/* The TapLeaf hash of a leaf script */
KERN_WARN_UNUSED_RESULT bool p2mr_leaf_hash(uint8_t leaf_version,
                                            const unsigned char *script,
                                            size_t script_len,
                                            unsigned char *hash_out);

/* A PSBT_IN_P2MR_LEAF_SCRIPT entry, pointing into the map item */
typedef struct {
  const unsigned char *control;
  size_t control_len;
  const unsigned char *script;
  size_t script_len;
  unsigned char leaf_hash[P2MR_HASH_LEN];
} p2mr_leaf_t;

/* Parses an unknowns item of type PSBT_IN_P2MR_LEAF_SCRIPT: a control block
 * of 1 + 32m bytes whose control byte is P2MR_CONTROL_BYTE, the leaf version
 * the value ends with. */
KERN_WARN_UNUSED_RESULT bool p2mr_leaf_parse(const struct wally_map_item *item,
                                             p2mr_leaf_t *leaf_out);

/* The merkle root the control block of `leaf` folds its leaf hash into */
KERN_WARN_UNUSED_RESULT bool p2mr_leaf_root(const p2mr_leaf_t *leaf,
                                            unsigned char *root_out);

/* A PSBT_IN_SHRINCS_DERIVATION or PSBT_OUT_SHRINCS_DERIVATION value: at least
 * one leaf hash, a fingerprint and a path of little-endian steps, pointing
 * into the value */
typedef struct {
  const unsigned char *leaf_hashes;
  size_t num_leaf_hashes;
  const unsigned char *fingerprint;
  const unsigned char *path;
  size_t path_len;
} p2mr_shrincs_derivation_t;

KERN_WARN_UNUSED_RESULT bool
p2mr_shrincs_derivation_parse(const unsigned char *value, size_t value_len,
                              p2mr_shrincs_derivation_t *out);

/* Whether a PSBT_IN_SHRINCS_SIG value is a SHRINCS signature of the length its
 * first byte gives, then an optional BIP-341 hash type other than DEFAULT */
KERN_WARN_UNUSED_RESULT bool p2mr_shrincs_sig_valid(const unsigned char *value,
                                                    size_t value_len);

/* The merkle root of a PSBT_OUT_P2MR_TREE value: leaves in depth-first order,
 * each a depth, a leaf version and a script */
KERN_WARN_UNUSED_RESULT bool p2mr_tree_root(const unsigned char *value,
                                            size_t value_len,
                                            unsigned char *root_out);

/* Whether input `i` spends a P2MR output, from its witness_utxo */
KERN_WARN_UNUSED_RESULT bool p2mr_input_is_p2mr(const struct wally_psbt *psbt,
                                                size_t i);

/* Whether every P2MR and SHRINCS field of `psbt` parses, a P2MR input carries
 * no taproot key path, internal key, merkle root or TAP_LEAF_SCRIPT field and
 * each of its leaves is under the root it spends, and a P2MR output carries
 * no taproot internal key or tree. */
KERN_WARN_UNUSED_RESULT bool p2mr_fields_valid(const struct wally_psbt *psbt);

#endif // P2MR_FIELDS_H
