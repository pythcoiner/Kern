#include "shrincs_migrate.h"
#include "../utils/secure_mem.h"
#include "crypto_utils.h"
#include "key.h"
#include "secure_memory.h"
#include "shrincs_state.h"
#include <stdlib.h>
#include <string.h>
#include <wally_core.h>

#define MAGIC_LEN 4
#define REQUEST_MAGIC "KSMR"
#define PACKAGE_MAGIC "KSMP"
#define HEADER_LEN (MAGIC_LEN + 1)
#define TAG_LEN 16
/* the package around its encrypted state */
#define PACKAGE_OVERHEAD                                                       \
  (HEADER_LEN + EC_PUBLIC_KEY_LEN + CRYPTO_AES_GCM_NONCE_SIZE + TAG_LEN)
/* mnemonic ID, generated flag, record count */
#define STATE_HEADER_LEN (KEY_SHRINCS_ID_LEN + 1 + 2)
#define RECORD_LEN (KEY_SHRINCS_ID_LEN + 2)

struct shrincs_migrate_receiver {
  unsigned char privkey[EC_PRIVATE_KEY_LEN];
};

/* A new ephemeral key pair */
static bool new_key_pair(unsigned char privkey[EC_PRIVATE_KEY_LEN],
                         unsigned char pubkey[EC_PUBLIC_KEY_LEN]) {
  return crypto_random_bytes(privkey, EC_PRIVATE_KEY_LEN) == CRYPTO_OK &&
         wally_ec_public_key_from_private_key(privkey, EC_PRIVATE_KEY_LEN,
                                              pubkey,
                                              EC_PUBLIC_KEY_LEN) == WALLY_OK;
}

/* The AES key of an ECDH between `privkey` and `pubkey` */
static bool aes_key(const unsigned char privkey[EC_PRIVATE_KEY_LEN],
                    const unsigned char pubkey[EC_PUBLIC_KEY_LEN],
                    unsigned char key_out[CRYPTO_AES_KEY_SIZE]) {
  unsigned char secret[KEY_SHRINCS_ECDH_SECRET_LEN];
  bool ok = wally_ecdh(pubkey, EC_PUBLIC_KEY_LEN, privkey, EC_PRIVATE_KEY_LEN,
                       secret, sizeof(secret)) == WALLY_OK &&
            key_shrincs_migration_key(secret, key_out);
  secure_memzero(secret, sizeof(secret));
  return ok;
}

shrincs_migrate_receiver_t *
shrincs_migrate_receiver_new(uint8_t request_out[SHRINCS_MIGRATE_REQUEST_LEN]) {
  if (!request_out)
    return NULL;
  shrincs_migrate_receiver_t *receiver = kern_secret_alloc(sizeof(*receiver));
  if (!receiver)
    return NULL;
  memcpy(request_out, REQUEST_MAGIC, MAGIC_LEN);
  request_out[MAGIC_LEN] = SHRINCS_MIGRATE_VERSION;
  if (!new_key_pair(receiver->privkey, request_out + HEADER_LEN)) {
    shrincs_migrate_receiver_free(receiver);
    return NULL;
  }
  return receiver;
}

void shrincs_migrate_receiver_free(shrincs_migrate_receiver_t *receiver) {
  SECURE_FREE_BUFFER(receiver, sizeof(*receiver));
}

bool shrincs_migrate_request_decode(const uint8_t *request, size_t request_len,
                                    uint8_t pubkey_out[EC_PUBLIC_KEY_LEN]) {
  if (!request || request_len != SHRINCS_MIGRATE_REQUEST_LEN || !pubkey_out ||
      memcmp(request, REQUEST_MAGIC, MAGIC_LEN) != 0 ||
      request[MAGIC_LEN] != SHRINCS_MIGRATE_VERSION ||
      wally_ec_public_key_verify(request + HEADER_LEN, EC_PUBLIC_KEY_LEN) !=
          WALLY_OK)
    return false;
  memcpy(pubkey_out, request + HEADER_LEN, EC_PUBLIC_KEY_LEN);
  return true;
}

static void put_u16(uint8_t *out, uint16_t value) {
  out[0] = (uint8_t)(value >> 8);
  out[1] = (uint8_t)value;
}

static uint16_t get_u16(const uint8_t *in) {
  return (uint16_t)((in[0] << 8) | in[1]);
}

/* The state of the loaded mnemonic, from malloc() */
static shrincs_migrate_result_t encode_state(uint8_t **state_out,
                                             size_t *state_len_out) {
  shrincs_state_counter_t *counters = NULL;
  size_t count = 0;
  unsigned char mnemonic_id[KEY_SHRINCS_ID_LEN];
  if (!key_get_shrincs_mnemonic_id(mnemonic_id) ||
      !shrincs_state_list(&counters, &count))
    return SHRINCS_MIGRATE_FAILED;
  size_t len = STATE_HEADER_LEN + count * RECORD_LEN;
  uint8_t *state = count <= UINT16_MAX ? malloc(len) : NULL;
  if (!state) {
    free(counters);
    return SHRINCS_MIGRATE_FAILED;
  }
  memcpy(state, mnemonic_id, KEY_SHRINCS_ID_LEN);
  state[KEY_SHRINCS_ID_LEN] = 1;
  put_u16(state + KEY_SHRINCS_ID_LEN + 1, (uint16_t)count);
  for (size_t i = 0; i < count; i++) {
    uint8_t *record = state + STATE_HEADER_LEN + i * RECORD_LEN;
    memcpy(record, counters[i].id, KEY_SHRINCS_ID_LEN);
    put_u16(record + KEY_SHRINCS_ID_LEN, counters[i].counter);
  }
  free(counters);
  *state_out = state;
  *state_len_out = len;
  return SHRINCS_MIGRATE_OK;
}

shrincs_migrate_result_t shrincs_migrate_send(const uint8_t *request,
                                              size_t request_len,
                                              uint8_t **package_out,
                                              size_t *package_len_out) {
  unsigned char pubkey[EC_PUBLIC_KEY_LEN];
  if (!package_out || !package_len_out || !key_is_loaded())
    return SHRINCS_MIGRATE_FAILED;
  if (!shrincs_state_is_generated())
    return SHRINCS_MIGRATE_NOT_GENERATED;
  if (!shrincs_migrate_request_decode(request, request_len, pubkey))
    return SHRINCS_MIGRATE_INVALID;

  uint8_t *state = NULL;
  size_t state_len = 0;
  shrincs_migrate_result_t result = encode_state(&state, &state_len);
  if (result != SHRINCS_MIGRATE_OK)
    return result;

  size_t package_len = PACKAGE_OVERHEAD + state_len;
  uint8_t *package = malloc(package_len);
  unsigned char privkey[EC_PRIVATE_KEY_LEN];
  unsigned char key[CRYPTO_AES_KEY_SIZE];
  bool ok = package != NULL;
  if (ok) {
    uint8_t *source_pubkey = package + HEADER_LEN;
    uint8_t *nonce = source_pubkey + EC_PUBLIC_KEY_LEN;
    uint8_t *ciphertext = nonce + CRYPTO_AES_GCM_NONCE_SIZE;
    memcpy(package, PACKAGE_MAGIC, MAGIC_LEN);
    package[MAGIC_LEN] = SHRINCS_MIGRATE_VERSION;
    ok = new_key_pair(privkey, source_pubkey) &&
         aes_key(privkey, pubkey, key) &&
         crypto_random_bytes(nonce, CRYPTO_AES_GCM_NONCE_SIZE) == CRYPTO_OK &&
         crypto_aes_gcm_encrypt(key, nonce, CRYPTO_AES_GCM_NONCE_SIZE, state,
                                state_len, ciphertext, ciphertext + state_len,
                                TAG_LEN) == CRYPTO_OK;
  }
  secure_memzero(privkey, sizeof(privkey));
  secure_memzero(key, sizeof(key));
  SECURE_FREE_BUFFER(state, state_len);

  /* the package leaves only once this device no longer holds the state */
  if (!ok || !shrincs_state_erase_mnemonic()) {
    free(package);
    return SHRINCS_MIGRATE_FAILED;
  }
  *package_out = package;
  *package_len_out = package_len;
  return SHRINCS_MIGRATE_OK;
}

/* Decrypts `package` with `privkey` into `*state_out`, from malloc() */
static shrincs_migrate_result_t
open_package(const unsigned char privkey[EC_PRIVATE_KEY_LEN],
             const uint8_t *package, size_t package_len, uint8_t **state_out,
             size_t *state_len_out) {
  if (!package || package_len < PACKAGE_OVERHEAD + STATE_HEADER_LEN ||
      memcmp(package, PACKAGE_MAGIC, MAGIC_LEN) != 0 ||
      package[MAGIC_LEN] != SHRINCS_MIGRATE_VERSION)
    return SHRINCS_MIGRATE_INVALID;
  const uint8_t *source_pubkey = package + HEADER_LEN;
  const uint8_t *nonce = source_pubkey + EC_PUBLIC_KEY_LEN;
  const uint8_t *ciphertext = nonce + CRYPTO_AES_GCM_NONCE_SIZE;
  size_t state_len = package_len - PACKAGE_OVERHEAD;
  if (wally_ec_public_key_verify(source_pubkey, EC_PUBLIC_KEY_LEN) != WALLY_OK)
    return SHRINCS_MIGRATE_INVALID;

  unsigned char key[CRYPTO_AES_KEY_SIZE];
  uint8_t *state = malloc(state_len);
  if (!state || !aes_key(privkey, source_pubkey, key)) {
    secure_memzero(key, sizeof(key));
    free(state);
    return SHRINCS_MIGRATE_FAILED;
  }
  int rc =
      crypto_aes_gcm_decrypt(key, nonce, CRYPTO_AES_GCM_NONCE_SIZE, ciphertext,
                             state_len, state, ciphertext + state_len, TAG_LEN);
  secure_memzero(key, sizeof(key));
  if (rc != CRYPTO_OK) {
    SECURE_FREE_BUFFER(state, state_len);
    return rc == CRYPTO_ERR_AUTH_FAILED ? SHRINCS_MIGRATE_REJECTED
                                        : SHRINCS_MIGRATE_FAILED;
  }
  *state_out = state;
  *state_len_out = state_len;
  return SHRINCS_MIGRATE_OK;
}

/* Writes a decrypted state for the loaded mnemonic */
static shrincs_migrate_result_t
import_state(const uint8_t *state, size_t state_len, size_t *records_out) {
  unsigned char mnemonic_id[KEY_SHRINCS_ID_LEN];
  uint8_t generated = state[KEY_SHRINCS_ID_LEN];
  size_t count = get_u16(state + KEY_SHRINCS_ID_LEN + 1);
  if (generated > 1 || state_len != STATE_HEADER_LEN + count * RECORD_LEN)
    return SHRINCS_MIGRATE_INVALID;
  if (!key_get_shrincs_mnemonic_id(mnemonic_id))
    return SHRINCS_MIGRATE_FAILED;
  if (memcmp(state, mnemonic_id, KEY_SHRINCS_ID_LEN) != 0)
    return SHRINCS_MIGRATE_REJECTED;

  shrincs_state_counter_t *counters =
      count ? malloc(count * sizeof(*counters)) : NULL;
  if (count && !counters)
    return SHRINCS_MIGRATE_FAILED;
  for (size_t i = 0; i < count; i++) {
    const uint8_t *record = state + STATE_HEADER_LEN + i * RECORD_LEN;
    memcpy(counters[i].id, record, KEY_SHRINCS_ID_LEN);
    counters[i].counter = get_u16(record + KEY_SHRINCS_ID_LEN);
  }
  /* the counters before the generated record: counters alone sign stateless */
  bool ok = shrincs_state_merge(counters, count) &&
            (!generated || shrincs_state_mark_generated());
  free(counters);
  if (!ok)
    return SHRINCS_MIGRATE_FAILED;
  if (records_out)
    *records_out = count;
  return SHRINCS_MIGRATE_OK;
}

shrincs_migrate_result_t
shrincs_migrate_receive(shrincs_migrate_receiver_t **receiver,
                        const uint8_t *package, size_t package_len,
                        size_t *records_out) {
  if (!receiver || !*receiver)
    return SHRINCS_MIGRATE_FAILED;
  uint8_t *state = NULL;
  size_t state_len = 0;
  shrincs_migrate_result_t result = open_package(
      (*receiver)->privkey, package, package_len, &state, &state_len);
  if (result == SHRINCS_MIGRATE_OK) {
    result = import_state(state, state_len, records_out);
    SECURE_FREE_BUFFER(state, state_len);
  }
  /* only a successful import uses up the key: a failed write only raised
   * counters, which a retry merges again */
  if (result == SHRINCS_MIGRATE_OK) {
    shrincs_migrate_receiver_free(*receiver);
    *receiver = NULL;
  }
  return result;
}
