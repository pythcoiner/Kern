#include "shrincs_state.h"
#include "key.h"
#include <esp_log.h>
#include <nvs.h>
#include <shrincs.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wally_core.h>
#include <wally_crypto.h>

static const char *TAG = "shrincs_state";

#define GENERATED_NAMESPACE "shrincs_gen"
#define KEY_ID_TAG "kern/shrincs/key"
/* a prefix character, then the hex of an ID */
#define ID_NAME_LEN (1 + 2 * KEY_SHRINCS_ID_LEN)

static const char HEX_DIGITS[] = "0123456789abcdef";

static void id_name(char prefix, const unsigned char id[KEY_SHRINCS_ID_LEN],
                    char name_out[ID_NAME_LEN + 1]) {
  name_out[0] = prefix;
  for (int i = 0; i < KEY_SHRINCS_ID_LEN; i++)
    sprintf(name_out + 1 + 2 * i, "%02x", id[i]);
}

/* Whether `name` is `prefix` then the hex of an ID, written to `id_out` when
 * set */
static bool parse_id_name(const char *name, char prefix,
                          unsigned char id_out[KEY_SHRINCS_ID_LEN]) {
  if (name[0] != prefix || strlen(name) != ID_NAME_LEN)
    return false;
  for (int i = 0; i < 2 * KEY_SHRINCS_ID_LEN; i++) {
    const char *digit = strchr(HEX_DIGITS, name[1 + i]);
    if (!digit)
      return false;
    unsigned char nibble = (unsigned char)(digit - HEX_DIGITS);
    if (id_out)
      id_out[i / 2] = i % 2 ? id_out[i / 2] | nibble : nibble << 4;
  }
  return true;
}

static bool mnemonic_name(char prefix, char name_out[ID_NAME_LEN + 1]) {
  unsigned char id[KEY_SHRINCS_ID_LEN];
  if (!key_get_shrincs_mnemonic_id(id))
    return false;
  id_name(prefix, id, name_out);
  return true;
}

/* "c" + hex of the first 7 bytes of SHA-256(tag || seed ID || path) */
static bool counter_name(const uint32_t *path, size_t path_depth,
                         char name_out[ID_NAME_LEN + 1]) {
  unsigned char preimage[sizeof(KEY_ID_TAG) - 1 + KEY_SHRINCS_ID_LEN +
                         4 * KEY_MAX_DERIVATION_DEPTH];
  unsigned char hash[SHA256_LEN];
  size_t len = sizeof(KEY_ID_TAG) - 1;
  if ((!path && path_depth > 0) || path_depth > KEY_MAX_DERIVATION_DEPTH)
    return false;
  memcpy(preimage, KEY_ID_TAG, len);
  if (!key_get_shrincs_seed_id(preimage + len))
    return false;
  len += KEY_SHRINCS_ID_LEN;
  for (size_t i = 0; i < path_depth; i++)
    for (int b = 0; b < 4; b++)
      preimage[len++] = (unsigned char)(path[i] >> (24 - 8 * b));
  if (wally_sha256(preimage, len, hash, sizeof(hash)) != WALLY_OK)
    return false;
  id_name('c', hash, name_out);
  return true;
}

bool shrincs_state_is_generated(void) {
  char name[ID_NAME_LEN + 1];
  nvs_handle_t nvs;
  uint8_t generated = 0;
  if (!mnemonic_name('g', name) ||
      nvs_open(GENERATED_NAMESPACE, NVS_READONLY, &nvs) != ESP_OK)
    return false;
  esp_err_t err = nvs_get_u8(nvs, name, &generated);
  nvs_close(nvs);
  return err == ESP_OK && generated == 1;
}

bool shrincs_state_mark_generated(void) {
  char name[ID_NAME_LEN + 1];
  nvs_handle_t nvs;
  if (!mnemonic_name('g', name) ||
      nvs_open(GENERATED_NAMESPACE, NVS_READWRITE, &nvs) != ESP_OK)
    return false;
  bool ok = nvs_set_u8(nvs, name, 1) == ESP_OK && nvs_commit(nvs) == ESP_OK;
  nvs_close(nvs);
  return ok;
}

/* The namespace of the loaded mnemonic and the counter record of the key at
 * `path` in it */
static bool counter_names(const uint32_t *path, size_t path_depth,
                          char ns_out[ID_NAME_LEN + 1],
                          char key_out[ID_NAME_LEN + 1]) {
  return mnemonic_name('s', ns_out) && counter_name(path, path_depth, key_out);
}

bool shrincs_state_issue(const uint32_t *path, size_t path_depth) {
  char ns[ID_NAME_LEN + 1], key[ID_NAME_LEN + 1];
  nvs_handle_t nvs;
  uint16_t counter;
  if (!counter_names(path, path_depth, ns, key) ||
      nvs_open(ns, NVS_READWRITE, &nvs) != ESP_OK)
    return false;
  esp_err_t err = nvs_get_u16(nvs, key, &counter);
  bool ok = err == ESP_OK;
  if (err == ESP_ERR_NVS_NOT_FOUND)
    ok = nvs_set_u16(nvs, key, 0) == ESP_OK && nvs_commit(nvs) == ESP_OK;
  nvs_close(nvs);
  return ok;
}

/* Read only: a namespace that is absent stays absent */
static bool read_counter(const char *ns, const char *key, uint16_t *counter) {
  nvs_handle_t nvs;
  if (nvs_open(ns, NVS_READONLY, &nvs) != ESP_OK)
    return false;
  esp_err_t err = nvs_get_u16(nvs, key, counter);
  nvs_close(nvs);
  return err == ESP_OK;
}

bool shrincs_state_can_reserve(const uint32_t *path, size_t path_depth) {
  char ns[ID_NAME_LEN + 1], key[ID_NAME_LEN + 1];
  uint16_t counter;
  return shrincs_state_is_generated() &&
         counter_names(path, path_depth, ns, key) &&
         read_counter(ns, key, &counter) && counter < SHRINCS_STATEFUL_COUNT;
}

bool shrincs_state_reserve(const uint32_t *path, size_t path_depth,
                           uint16_t *counter_out) {
  char ns[ID_NAME_LEN + 1], key[ID_NAME_LEN + 1];
  nvs_handle_t nvs;
  uint16_t counter;
  if (!counter_out || !shrincs_state_is_generated() ||
      !counter_names(path, path_depth, ns, key) ||
      !read_counter(ns, key, &counter) || counter >= SHRINCS_STATEFUL_COUNT ||
      nvs_open(ns, NVS_READWRITE, &nvs) != ESP_OK)
    return false;
  bool ok =
      nvs_set_u16(nvs, key, counter + 1) == ESP_OK && nvs_commit(nvs) == ESP_OK;
  nvs_close(nvs);
  if (ok)
    *counter_out = counter;
  return ok;
}

/* "shrincs_gen", or "s" + the hex of a mnemonic ID */
static bool is_state_namespace(const char *ns) {
  return strcmp(ns, GENERATED_NAMESPACE) == 0 || parse_id_name(ns, 's', NULL);
}

/* ESP_OK with the first namespace of state left in NVS, ESP_ERR_NVS_NOT_FOUND
 * when none is left */
static esp_err_t find_state_namespace(char ns_out[NVS_NS_NAME_MAX_SIZE]) {
  nvs_iterator_t it = NULL;
  esp_err_t err =
      nvs_entry_find(NVS_DEFAULT_PART_NAME, NULL, NVS_TYPE_ANY, &it);
  while (err == ESP_OK) {
    nvs_entry_info_t info;
    err = nvs_entry_info(it, &info);
    if (err == ESP_OK && is_state_namespace(info.namespace_name)) {
      memcpy(ns_out, info.namespace_name, NVS_NS_NAME_MAX_SIZE);
      break;
    }
    if (err == ESP_OK)
      err = nvs_entry_next(&it);
  }
  nvs_release_iterator(it);
  return err;
}

bool shrincs_state_erase_all(void) {
  char ns[NVS_NS_NAME_MAX_SIZE];
  esp_err_t err;
  while ((err = find_state_namespace(ns)) == ESP_OK) {
    nvs_handle_t nvs;
    if (nvs_open(ns, NVS_READWRITE, &nvs) != ESP_OK)
      return false;
    bool ok = nvs_erase_all(nvs) == ESP_OK && nvs_commit(nvs) == ESP_OK;
    nvs_close(nvs);
    if (!ok) {
      ESP_LOGE(TAG, "Failed to erase namespace %s", ns);
      return false;
    }
  }
  return err == ESP_ERR_NVS_NOT_FOUND;
}

bool shrincs_state_list(shrincs_state_counter_t **counters_out,
                        size_t *count_out) {
  char ns[ID_NAME_LEN + 1];
  nvs_handle_t nvs;
  if (!counters_out || !count_out || !mnemonic_name('s', ns))
    return false;
  *counters_out = NULL;
  *count_out = 0;
  esp_err_t err = nvs_open(ns, NVS_READONLY, &nvs);
  if (err == ESP_ERR_NVS_NOT_FOUND)
    return true;
  if (err != ESP_OK)
    return false;

  shrincs_state_counter_t *counters = NULL;
  size_t count = 0;
  nvs_iterator_t it = NULL;
  bool ok = true;
  err = nvs_entry_find(NVS_DEFAULT_PART_NAME, ns, NVS_TYPE_ANY, &it);
  while (ok && err == ESP_OK) {
    nvs_entry_info_t info;
    shrincs_state_counter_t *grown =
        realloc(counters, (count + 1) * sizeof(*counters));
    if (grown)
      counters = grown;
    ok = grown && nvs_entry_info(it, &info) == ESP_OK &&
         parse_id_name(info.key, 'c', counters[count].id) &&
         nvs_get_u16(nvs, info.key, &counters[count].counter) == ESP_OK;
    if (ok) {
      count++;
      err = nvs_entry_next(&it);
    }
  }
  nvs_release_iterator(it);
  nvs_close(nvs);
  if (!ok || err != ESP_ERR_NVS_NOT_FOUND) {
    free(counters);
    return false;
  }
  *counters_out = counters;
  *count_out = count;
  return true;
}

bool shrincs_state_erase_mnemonic(void) {
  char generated[ID_NAME_LEN + 1], ns[ID_NAME_LEN + 1];
  nvs_handle_t nvs;
  if (!mnemonic_name('g', generated) || !mnemonic_name('s', ns))
    return false;
  /* The generated record first: counters left without it sign stateless,
   * while it left without counters would let a key be issued again at 0 */
  if (nvs_open(GENERATED_NAMESPACE, NVS_READWRITE, &nvs) != ESP_OK)
    return false;
  esp_err_t err = nvs_erase_key(nvs, generated);
  bool ok = (err == ESP_OK || err == ESP_ERR_NVS_NOT_FOUND) &&
            nvs_commit(nvs) == ESP_OK;
  nvs_close(nvs);
  if (!ok || nvs_open(ns, NVS_READWRITE, &nvs) != ESP_OK)
    return false;
  ok = nvs_erase_all(nvs) == ESP_OK && nvs_commit(nvs) == ESP_OK;
  nvs_close(nvs);
  return ok;
}

bool shrincs_state_merge(const shrincs_state_counter_t *counters,
                         size_t count) {
  char ns[ID_NAME_LEN + 1], key[ID_NAME_LEN + 1];
  nvs_handle_t nvs;
  if ((!counters && count > 0) || !mnemonic_name('s', ns) ||
      nvs_open(ns, NVS_READWRITE, &nvs) != ESP_OK)
    return false;
  bool ok = true;
  for (size_t i = 0; ok && i < count; i++) {
    uint16_t stored;
    id_name('c', counters[i].id, key);
    esp_err_t err = nvs_get_u16(nvs, key, &stored);
    if (err == ESP_OK && stored >= counters[i].counter)
      continue;
    ok = (err == ESP_OK || err == ESP_ERR_NVS_NOT_FOUND) &&
         nvs_set_u16(nvs, key, counters[i].counter) == ESP_OK;
  }
  ok = ok && nvs_commit(nvs) == ESP_OK;
  nvs_close(nvs);
  return ok;
}
