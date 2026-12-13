#ifndef SHRINCS_STATE_H
#define SHRINCS_STATE_H

#include "../utils/attributes.h"
#include "key.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* The stateful signing state of SHRINCS keys, in NVS, never in a backup or an
 * export.
 *
 * A key of the loaded mnemonic signs statefully only when the mnemonic was
 * generated on this device and this device issued the key: its counter record
 * holds the next unused counter, committed before a signature uses one. Every
 * other case, a failed NVS read or write included, signs stateless.
 *
 * NVS layout, every name 15 characters at most:
 *  - namespace "shrincs_gen", key "g" + hex(mnemonic ID): u8 1, the mnemonic
 *    was generated on this device;
 *  - namespace "s" + hex(mnemonic ID), every passphrase of the mnemonic: key
 *    "c" + hex of the first 7 bytes of SHA-256("kern/shrincs/key" || seed ID
 *    || path as big-endian u32), u16 next unused counter, 256 once exhausted.
 * The IDs are key_get_shrincs_mnemonic_id and key_get_shrincs_seed_id. */

/* A counter record of the loaded mnemonic: the ID its name holds, then its
 * counter */
typedef struct {
  unsigned char id[KEY_SHRINCS_ID_LEN];
  uint16_t counter;
} shrincs_state_counter_t;

/* Records the loaded mnemonic as generated on this device. */
KERN_WARN_UNUSED_RESULT bool shrincs_state_mark_generated(void);

/* Whether the loaded mnemonic is recorded as generated on this device. */
KERN_WARN_UNUSED_RESULT bool shrincs_state_is_generated(void);

/* Creates the counter record of the key at `path` of the loaded seed at 0,
 * when it has none. An existing record is kept as is. */
KERN_WARN_UNUSED_RESULT bool shrincs_state_issue(const uint32_t *path,
                                                 size_t path_depth);

/* Whether shrincs_state_reserve would give the key at `path` of the loaded
 * seed a counter, without taking one. */
KERN_WARN_UNUSED_RESULT bool shrincs_state_can_reserve(const uint32_t *path,
                                                       size_t path_depth);

/* Whether the key at `path` of the loaded seed may sign statefully. If so,
 * sets `*counter_out` to the counter to sign with, after committing the next
 * one to NVS. */
KERN_WARN_UNUSED_RESULT bool shrincs_state_reserve(const uint32_t *path,
                                                   size_t path_depth,
                                                   uint16_t *counter_out);

/* Every counter record of the loaded mnemonic, of every passphrase, in
 * `*counters_out` from malloc() or NULL when there is none. */
KERN_WARN_UNUSED_RESULT bool
shrincs_state_list(shrincs_state_counter_t **counters_out, size_t *count_out);

/* Deletes the generated record and every counter record of the loaded
 * mnemonic. */
KERN_WARN_UNUSED_RESULT bool shrincs_state_erase_mnemonic(void);

/* Writes `counters` as counter records of the loaded mnemonic, keeping the
 * larger value where a record exists. */
KERN_WARN_UNUSED_RESULT bool
shrincs_state_merge(const shrincs_state_counter_t *counters, size_t count);

/* Deletes every SHRINCS state record, of every mnemonic. */
KERN_WARN_UNUSED_RESULT bool shrincs_state_erase_all(void);

#endif // SHRINCS_STATE_H
