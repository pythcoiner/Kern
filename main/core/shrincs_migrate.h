#ifndef SHRINCS_MIGRATE_H
#define SHRINCS_MIGRATE_H

#include "../utils/attributes.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <wally_crypto.h>

/* Moves the SHRINCS signing state of the loaded mnemonic to another device
 * loaded with the same mnemonic, the only way the state leaves a device.
 *
 * The destination shows a request from a new ephemeral key. The source
 * answers it with a package and erases its state of the mnemonic. The
 * destination imports the package once: only a successful import uses up its
 * ephemeral key, so a failed scan can be retried.
 *
 * Request, 38 bytes: "KSMR", version 1, the destination's ephemeral
 * secp256k1 public key (33, compressed).
 * Package: "KSMP", version 1, the source's ephemeral public key (33), the
 * AES-256-GCM nonce (12), the encrypted state, the tag (16). The AES key is
 * key_shrincs_migration_key of the ECDH secret of the two ephemeral keys.
 * State: the mnemonic ID (7), the generated flag (1, 0 or 1), the counter
 * record count (u16), then per record its ID (7) and counter (u16). Integers
 * are big-endian. */

#define SHRINCS_MIGRATE_VERSION 1
#define SHRINCS_MIGRATE_REQUEST_LEN 38

typedef enum {
  SHRINCS_MIGRATE_OK,
  /* the loaded mnemonic was not generated on this device */
  SHRINCS_MIGRATE_NOT_GENERATED,
  /* not a request or package of this version */
  SHRINCS_MIGRATE_INVALID,
  /* a package for another mnemonic or request, or altered */
  SHRINCS_MIGRATE_REJECTED,
  /* no mnemonic or request, or a randomness, memory or NVS failure */
  SHRINCS_MIGRATE_FAILED,
} shrincs_migrate_result_t;

/* The ephemeral key of a destination, in internal RAM */
typedef struct shrincs_migrate_receiver shrincs_migrate_receiver_t;

/* Destination: a new ephemeral key and its request. NULL on failure. */
KERN_WARN_UNUSED_RESULT shrincs_migrate_receiver_t *
shrincs_migrate_receiver_new(uint8_t request_out[SHRINCS_MIGRATE_REQUEST_LEN]);

/* Wipes and frees the ephemeral key. NULL is a no-op. */
void shrincs_migrate_receiver_free(shrincs_migrate_receiver_t *receiver);

/* The public key of a request, false when `request` is not one. */
KERN_WARN_UNUSED_RESULT bool
shrincs_migrate_request_decode(const uint8_t *request, size_t request_len,
                               uint8_t pubkey_out[EC_PUBLIC_KEY_LEN]);

/* Source: answers `request` with the state of the loaded mnemonic, then
 * erases that state. `*package_out` is from malloc(), set only on
 * SHRINCS_MIGRATE_OK; on any other result the state is kept, unless the erase
 * itself failed part way. */
KERN_WARN_UNUSED_RESULT shrincs_migrate_result_t
shrincs_migrate_send(const uint8_t *request, size_t request_len,
                     uint8_t **package_out, size_t *package_len_out);

/* Destination: opens `package` with `*receiver` and writes its state for the
 * loaded mnemonic, keeping the larger counter where a record exists. On
 * SHRINCS_MIGRATE_OK frees `*receiver`, sets it to NULL and sets
 * `*records_out` to the number of counter records received; on any other
 * result keeps `*receiver` for another package. */
KERN_WARN_UNUSED_RESULT shrincs_migrate_result_t shrincs_migrate_receive(
    shrincs_migrate_receiver_t **receiver, const uint8_t *package,
    size_t package_len, size_t *records_out);

#endif // SHRINCS_MIGRATE_H
