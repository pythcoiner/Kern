#include "shrincs_state.h"
#include "key.h"
#include <esp_log.h>
#include <nvs.h>
#include <shrincs.h>
#include <stdio.h>
#include <string.h>
#include <wally_core.h>
#include <wally_crypto.h>

static const char *TAG = "shrincs_state";

#define GENERATED_NAMESPACE "shrincs_gen"
#define KEY_ID_TAG "kern/shrincs/key"
/* a prefix character, then the hex of an ID */
#define ID_NAME_LEN (1 + 2 * KEY_SHRINCS_ID_LEN)

static void id_name(char prefix, const unsigned char id[KEY_SHRINCS_ID_LEN],
                    char name_out[ID_NAME_LEN + 1]) {
  name_out[0] = prefix;
  for (int i = 0; i < KEY_SHRINCS_ID_LEN; i++)
    sprintf(name_out + 1 + 2 * i, "%02x", id[i]);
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

static bool is_generated(void) {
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

bool shrincs_state_reserve(const uint32_t *path, size_t path_depth,
                           uint16_t *counter_out) {
  char ns[ID_NAME_LEN + 1], key[ID_NAME_LEN + 1];
  nvs_handle_t nvs;
  uint16_t counter;
  if (!counter_out || !is_generated() ||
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
  if (strcmp(ns, GENERATED_NAMESPACE) == 0)
    return true;
  if (ns[0] != 's' || strlen(ns) != ID_NAME_LEN)
    return false;
  for (int i = 1; i < ID_NAME_LEN; i++)
    if (!strchr("0123456789abcdef", ns[i]))
      return false;
  return true;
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
