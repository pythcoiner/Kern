#include "bip_flow.h"

#include "../../core/address_match.h"
#include "../../core/bip32_path.h"
#include "../../core/key.h"
#include "../../core/musig_psbt.h"
#include "../../core/nonce_cache.h"
#include "../../core/psbt.h"
#include "../../core/registry.h"
#include "../../core/settings.h"
#include "../../core/shrincs_descriptor.h"
#include "../../core/shrincs_issue.h"
#include "../../core/silent_payments.h"
#include "../../core/sp_psbt.h"
#include "../../core/storage.h"
#include "../../core/wallet.h"
#include "../../qr/parser.h"
#include "../../ui/dialog.h"
#include "../../ui/oneshot.h"
#include "../../ui/qr_widget.h"
#include "../../ui/theme.h"
#include "../../ui/theme_widgets.h"
#include "../../utils/secure_mem.h"
#include "../scan/scan.h"
#include "../shared/address_checker.h"
#include "../shared/descriptor_loader.h"
#include "../shared/qr_viewer.h"
#include "bbqr.h"
#include "bip388.h"
#include <bip377.h>
#include <esp_app_desc.h>
#include <inttypes.h>
#include <sdkconfig.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <wally_address.h>
#include <wally_bip32.h>
#include <wally_core.h>
#include <wally_descriptor.h>
#include <wally_map.h>
#include <wally_psbt.h>
#include <wally_psbt_members.h>

#define UNADVERTISED_MESSAGE "SHRINCS keys need a loaded mnemonic"

// What a decoded request may take: its strings and byte fields are copies
// of the message, so only a request built to exhaust memory goes past it
#define BIP_FLOW_MAX_REQUEST_MEM (2 * QR_PARSER_MAX_STORED_BYTES)
// The Get Keys answer holds one key per path and has to fit a message
#define BIP_FLOW_MAX_KEYS                                                      \
  ((QR_PARSER_MAX_STORED_BYTES - 256) / BIP377_EXTENDED_KEY_LEN)

typedef struct {
  lv_obj_t *parent;
  void (*return_cb)(void);
  bip377_header header;
  const bip377_request *request;
  // The block `request` is decoded into
  void *request_mem;
} bip_flow_ctx_t;

static bip_flow_ctx_t ctx;
// The verified address and its BIP-321 URI, both from malloc()
static char *pending_verified_address = NULL;
static char *pending_verified_uri = NULL;
// What the verified address is, shown under the title
#define COSIGNER_KEYS_NOTE "\nCosigner SHRINCS keys unverified"
static char pending_verify_caption[REGISTRY_ID_MAX_LEN + 32 +
                                   sizeof(COSIGNER_KEYS_NOTE)];
static lv_obj_t *verify_address_detail = NULL;
static lv_obj_t *verify_address_approve_btn = NULL;
static bool signing_response_return_pending = false;

// The SHRINCS Key Issuance answer, one key generated per oneshot so the
// progress dialog shows between them
typedef struct {
  bip377_shrincs_key *keys;
  uint32_t count;
  uint32_t done;
  lv_obj_t *progress;
  ui_oneshot_t next;
} shrincs_issuance_t;

static shrincs_issuance_t issuance;

// An mr() address with SHRINCS keys, resolved in a oneshot behind a progress
// dialog
typedef struct {
  const registry_entry_t *entry;
  uint32_t multi_index;
  uint32_t child_num;
  lv_obj_t *progress;
  ui_oneshot_t next;
} shrincs_address_t;

static shrincs_address_t shrincs_address;

static void destroy_verify_address_detail(void) {
  if (verify_address_detail) {
    lv_obj_del(verify_address_detail);
    verify_address_detail = NULL;
  }
  verify_address_approve_btn = NULL;
}

static void clear_pending_verify(void) {
  destroy_verify_address_detail();
  free(pending_verified_address);
  pending_verified_address = NULL;
  free(pending_verified_uri);
  pending_verified_uri = NULL;
  pending_verify_caption[0] = '\0';
}

bool bip_flow_can_handle(const uint8_t *data, size_t len) {
  return bip377_is_message(data, len);
}

static void end_shrincs_issuance(void) {
  ui_oneshot_cancel(&issuance.next);
  if (issuance.progress)
    lv_obj_del(issuance.progress);
  free(issuance.keys);
  issuance = (shrincs_issuance_t){0};
}

static void end_shrincs_address(void) {
  ui_oneshot_cancel(&shrincs_address.next);
  if (shrincs_address.progress)
    lv_obj_del(shrincs_address.progress);
  shrincs_address = (shrincs_address_t){0};
}

static void cleanup_request(void) {
  end_shrincs_issuance();
  end_shrincs_address();
  registry_clear_preferred();
  registry_sp_clear_named_scan_keys();
  free(ctx.request_mem);
  ctx.request_mem = NULL;
  ctx.request = NULL;
}

static void return_from_response(void) {
  qr_viewer_page_destroy();
  clear_pending_verify();
  cleanup_request();
  if (ctx.return_cb)
    ctx.return_cb();
}

static void signing_response_return_timer_cb(lv_timer_t *timer) {
  (void)timer;
  signing_response_return_pending = false;
  qr_viewer_page_destroy();
  cleanup_request();
  if (ctx.return_cb)
    ctx.return_cb();
}

static void return_from_signing_response(void) {
  if (signing_response_return_pending)
    return;
  signing_response_return_pending = true;
  lv_timer_t *timer =
      lv_timer_create(signing_response_return_timer_cb, 1, NULL);
  if (timer) {
    lv_timer_set_repeat_count(timer, 1);
  } else {
    signing_response_return_pending = false;
    signing_response_return_timer_cb(NULL);
  }
}

static void show_response_sized(bip377_response *response,
                                void (*done_cb)(void), int max_chars) {
  size_t encoded_len = 0;
  uint8_t *encoded = NULL;
  bool ok =
      bip377_response_encode(response, NULL, 0, &encoded_len) == BIP377_OK &&
      (encoded = malloc(encoded_len)) != NULL &&
      bip377_response_encode(response, encoded, encoded_len, &encoded_len) ==
          BIP377_OK;
  if (!ok) {
    free(encoded);
    cleanup_request();
    dialog_show_error_timeout("Failed to encode response", ctx.return_cb, 0);
    return;
  }

  BBQrParts *parts =
      settings_get_response_compression()
          ? bbqr_encode(encoded, encoded_len, BBQR_TYPE_BINARY, max_chars)
          : bbqr_encode_hex(encoded, encoded_len, BBQR_TYPE_BINARY, max_chars);
  free(encoded);
  if (!parts) {
    cleanup_request();
    dialog_show_error_timeout("Failed to encode response QR", ctx.return_cb, 0);
    return;
  }

  if (!qr_viewer_page_create_with_bbqr_parts(ctx.parent, parts, "Response QR",
                                             done_cb)) {
    cleanup_request();
    dialog_show_error_timeout("Failed to display response", ctx.return_cb, 0);
    return;
  }
  qr_viewer_page_show();
}

static void show_response_with_done(bip377_response *response,
                                    void (*done_cb)(void)) {
  show_response_sized(response, done_cb, settings_get_qr_density());
}

static void show_response(bip377_response *response) {
  show_response_with_done(response, return_from_response);
}

static void fill_response_header(bip377_response *response) {
  memset(response, 0, sizeof(*response));
  memcpy(response->id, ctx.header.id, BIP377_REQUEST_ID_LEN);
  response->message_type = ctx.header.message_type;
}

static void fill_error_response(bip377_response *response, uint8_t error,
                                const char *message) {
  fill_response_header(response);
  response->is_error = true;
  response->body.error.error = error;
  response->body.error.message = message ? message : "Error";
}

static void show_error_response(uint8_t error, const char *message) {
  bip377_response response;
  fill_error_response(&response, error, message);
  show_response(&response);
}

// Kern keeps its registrations on the device and issues no proof of
// registration, so a proof it receives is not one of its own
static void show_foreign_proof_error(void) {
  show_error_response(BIP377_RESPONSE_ERROR_INVALID_PROOF,
                      "Kern issues no proof of registration");
}

static bool wallet_is_testnet(void) {
  return wallet_get_network() == WALLET_NETWORK_TESTNET;
}

static void fill_device_fields(const char **vendor, const char **model,
                               bip377_firmware_version *version,
                               uint32_t *capabilities) {
  *vendor = "Kern";
  *model = CONFIG_KERN_BOARD_NAME;
  const esp_app_desc_t *desc = esp_app_get_description();
  unsigned major = 0, minor = 0, patch = 0;
  if (desc)
    sscanf(desc->version, "%u.%u.%u", &major, &minor, &patch);
  version->major = (uint16_t)major;
  version->minor = (uint16_t)minor;
  version->patch = (uint16_t)patch;
  version->channel = BIP377_RELEASE_STABLE;
  version->number = 0;
  *capabilities = bip_flow_capabilities(key_is_loaded());
}

// Ready with a loaded seed, locked while an encrypted one waits on flash
static bool device_state(uint8_t *state_out) {
  if (key_is_loaded()) {
    *state_out = BIP377_STATE_READY;
    return true;
  }
  char **files = NULL;
  int count = 0;
  if (storage_list_mnemonics(STORAGE_FLASH, &files, &count) != ESP_OK)
    return false;
  storage_free_file_list(files, count);
  *state_out = count > 0 ? BIP377_STATE_LOCKED : BIP377_STATE_UNINITIALIZED;
  return true;
}

static void handle_get_info(void) {
  bip377_response response;
  fill_response_header(&response);
  bip377_info *info = &response.body.info;
  fill_device_fields(&info->vendor, &info->model, &info->version,
                     &info->capabilities);
  if (!device_state(&info->state)) {
    show_error_response(BIP377_RESPONSE_ERROR_INTERNAL, "Storage failed");
    return;
  }
  // Coin 1' covers testnet, signet and regtest: on testnet, an address the
  // request gives on regtest is shown on regtest
  info->networks = BIP377_NETWORK_MAINNET | BIP377_NETWORK_TESTNET |
                   BIP377_NETWORK_SIGNET | BIP377_NETWORK_REGTEST;
  info->max_message = QR_PARSER_MAX_STORED_BYTES;
  info->max_alias = REGISTRY_ID_MAX_LEN - 1;
  if (info->state == BIP377_STATE_READY) {
    if (!key_get_fingerprint(info->fingerprint)) {
      show_error_response(BIP377_RESPONSE_ERROR_INTERNAL, "Fingerprint failed");
      return;
    }
    info->has_fingerprint = 1;
  }
  show_response(&response);
}

static bool xpub_base58_to_wire(const char *xpub, bip377_extended_key *out) {
  struct ext_key *key = NULL;
  bool ok = false;
  if (bip32_key_from_base58_alloc(xpub, &key) == WALLY_OK && key) {
    uint8_t serialized[BIP377_EXTENDED_KEY_LEN];
    if (bip32_key_serialize(key, BIP32_FLAG_KEY_PUBLIC, serialized,
                            sizeof(serialized)) == WALLY_OK) {
      memcpy(out->bytes, serialized, sizeof(out->bytes));
      ok = true;
    }
  }
  if (key)
    bip32_key_free(key);
  return ok;
}

static bool public_key_to_wire(const bip377_path *path,
                               bip377_extended_key *out) {
  char *xpub = NULL;
  bool ok = key_get_xpub_components(path->ptr, path->len, &xpub) && xpub &&
            xpub_base58_to_wire(xpub, out);
  if (xpub)
    wally_free_string(xpub);
  return ok;
}

static void free_keys(bip377_extended_key *keys, size_t n) {
  secure_memzero(keys, n * sizeof(*keys));
  free(keys);
}

static void get_keys_confirm_cb(bool confirmed, void *user_data) {
  (void)user_data;
  if (!confirmed) {
    show_error_response(BIP377_RESPONSE_ERROR_USER_DECLINED, "Declined");
    return;
  }

  const bip377_get_keys *req = &ctx.request->body.get_keys;
  size_t n = req->keys.len;
  bip377_extended_key *keys = calloc(n, sizeof(*keys));
  // An empty KEYS vector is valid and gets an empty one back
  if (!keys && n) {
    show_error_response(BIP377_RESPONSE_ERROR_INTERNAL, "Out of memory");
    return;
  }

  for (size_t i = 0; i < n; i++) {
    if (!public_key_to_wire(&req->keys.ptr[i], &keys[i])) {
      free_keys(keys, n);
      show_error_response(BIP377_RESPONSE_ERROR_INTERNAL, "Key failed");
      return;
    }
  }

  bip377_response response;
  fill_response_header(&response);
  response.body.keys.keys.ptr = keys;
  response.body.keys.keys.len = n;
  if (!key_get_fingerprint(response.body.keys.fingerprint)) {
    free_keys(keys, n);
    show_error_response(BIP377_RESPONSE_ERROR_INTERNAL, "Fingerprint failed");
    return;
  }
  fill_device_fields(&response.body.keys.vendor, &response.body.keys.model,
                     &response.body.keys.version,
                     &response.body.keys.capabilities);
  // A quarter of the data per frame: half the modules per side, twice as big
  int max_chars = settings_get_qr_density() / 4;
  show_response_sized(&response, return_from_response,
                      max_chars < QR_DENSITY_MIN ? QR_DENSITY_MIN : max_chars);
  free_keys(keys, n);
}

static bool path_requested_network(const bip377_path *path,
                                   wallet_network_t *network_out) {
  if (!path || !network_out || path->len < 2)
    return false;

  uint32_t coin = bip32_path_unharden(path->ptr[1]);
  if (coin == 0) {
    *network_out = WALLET_NETWORK_MAINNET;
    return true;
  }
  if (coin == 1) {
    *network_out = WALLET_NETWORK_TESTNET;
    return true;
  }
  return false;
}

static bool get_keys_network_matches_wallet(const bip377_path_list *keys,
                                            char *message,
                                            size_t message_size) {
  if (!keys || !keys->ptr)
    return true;

  bool have_network = false;
  wallet_network_t requested = WALLET_NETWORK_MAINNET;
  for (size_t i = 0; i < keys->len; i++) {
    wallet_network_t path_network;
    if (!path_requested_network(&keys->ptr[i], &path_network))
      continue;
    if (!have_network) {
      requested = path_network;
      have_network = true;
      continue;
    }
    if (requested != path_network) {
      snprintf(message, message_size,
               "Request mixes mainnet and testnet paths");
      return false;
    }
  }

  if (!have_network || requested == wallet_get_network())
    return true;

  snprintf(message, message_size,
           "Request is for %s. Switch Kern network first.",
           requested == WALLET_NETWORK_MAINNET ? "Mainnet" : "Testnet");
  return false;
}

static size_t appendf(char *buf, size_t buf_size, size_t off, const char *fmt,
                      ...) {
  if (off >= buf_size)
    return off;

  va_list args;
  va_start(args, fmt);
  int written = vsnprintf(buf + off, buf_size - off, fmt, args);
  va_end(args);
  if (written < 0)
    return off;
  off += (size_t)written;
  return off > buf_size ? buf_size : off;
}

static size_t append_path_component(char *buf, size_t buf_size, size_t off,
                                    uint32_t component) {
  uint32_t child = bip32_path_unharden(component);
  return bip32_path_is_hardened(component)
             ? appendf(buf, buf_size, off, "/%u'", (unsigned)child)
             : appendf(buf, buf_size, off, "/%u", (unsigned)child);
}

static bool format_key_path_range(const bip377_path_list *keys, char *buf,
                                  size_t buf_size) {
  if (!keys || keys->len < 2 || !keys->ptr || !buf || buf_size == 0)
    return false;

  uint8_t depth = keys->ptr[0].len;
  if (depth == 0)
    return false;

  int varying_index = -1;
  for (uint8_t i = 0; i < depth; i++) {
    uint32_t first = keys->ptr[0].ptr[i];
    bool varies = false;
    for (size_t j = 1; j < keys->len; j++) {
      if (!keys->ptr[j].ptr || keys->ptr[j].len != depth)
        return false;
      if (keys->ptr[j].ptr[i] != first)
        varies = true;
    }
    if (!varies)
      continue;
    if (varying_index >= 0)
      return false;
    varying_index = i;
  }
  if (varying_index < 0)
    return false;

  uint32_t first = keys->ptr[0].ptr[varying_index];
  bool hardened = bip32_path_is_hardened(first);
  uint32_t first_child = bip32_path_unharden(first);
  for (size_t i = 1; i < keys->len; i++) {
    uint32_t component = keys->ptr[i].ptr[varying_index];
    if (bip32_path_is_hardened(component) != hardened)
      return false;
    if (bip32_path_unharden(component) != first_child + i)
      return false;
  }

  size_t off = appendf(buf, buf_size, 0, "m");
  for (uint8_t i = 0; i < depth; i++) {
    if (i == (uint8_t)varying_index) {
      uint32_t last_child = first_child + (uint32_t)keys->len - 1;
      off = appendf(buf, buf_size, off, hardened ? "/{%u-%u}'" : "/{%u-%u}",
                    (unsigned)first_child, (unsigned)last_child);
    } else {
      off = append_path_component(buf, buf_size, off, keys->ptr[0].ptr[i]);
    }
  }

  return off < buf_size;
}

static size_t append_key_request_paths(char *msg, size_t msg_size, size_t off,
                                       const bip377_path_list *keys) {
  char range_path[128];
  if (format_key_path_range(keys, range_path, sizeof(range_path)))
    return appendf(msg, msg_size, off, "\n\n%s", range_path);

  size_t shown = keys->len < 6 ? keys->len : 6;
  for (size_t i = 0; i < shown && off < msg_size; i++) {
    char path[96];
    if (!bip32_path_format(keys->ptr[i].ptr, keys->ptr[i].len, path,
                           sizeof(path))) {
      snprintf(path, sizeof(path), "<invalid path>");
    }
    off = appendf(msg, msg_size, off, "\n%s", path);
  }
  if (keys->len > shown)
    off = appendf(msg, msg_size, off, "\n...and %zu more", keys->len - shown);
  return off;
}

static void handle_get_keys(void) {
  const bip377_get_keys *req = &ctx.request->body.get_keys;
  char mismatch[80];
  if (!get_keys_network_matches_wallet(&req->keys, mismatch,
                                       sizeof(mismatch))) {
    show_error_response(BIP377_RESPONSE_ERROR_NETWORK_MISMATCH, mismatch);
    return;
  }
  if (req->keys.len > BIP_FLOW_MAX_KEYS) {
    show_error_response(BIP377_RESPONSE_ERROR_VENDOR,
                        "Too many public keys requested");
    return;
  }

  char msg[512];
  size_t off =
      snprintf(msg, sizeof(msg), "Export %zu public key(s)?\n", req->keys.len);
  append_key_request_paths(msg, sizeof(msg), off, &req->keys);
  dialog_show_confirm(msg, get_keys_confirm_cb, NULL, DIALOG_STYLE_OVERLAY);
}

static char *request_descriptor_alloc(const bip377_descriptor_body *body) {
  if (!body)
    return NULL;
  if (body->tag == BIP377_DESCRIPTOR_BIP380)
    return body->value.bip380 ? strdup(body->value.bip380) : NULL;
  if (body->tag == BIP377_DESCRIPTOR_BIP388)
    return bip388_descriptor_alloc(body->value.bip388.policy,
                                   body->value.bip388.keys.ptr,
                                   body->value.bip388.keys.len);
  return NULL;
}

// The error a body request_descriptor_alloc() gives no descriptor for answers
// with: registration failed when it holds none, such as a wallet policy whose
// @N names no key, internal error when the descriptor could not be allocated
static uint8_t request_descriptor_error(const bip377_descriptor_body *body) {
  bool has_descriptor =
      body && ((body->tag == BIP377_DESCRIPTOR_BIP380 && body->value.bip380) ||
               (body->tag == BIP377_DESCRIPTOR_BIP388 &&
                bip388_policy_is_valid(body->value.bip388.policy,
                                       body->value.bip388.keys.ptr,
                                       body->value.bip388.keys.len)));
  return has_descriptor ? BIP377_RESPONSE_ERROR_INTERNAL
                        : BIP377_RESPONSE_ERROR_DESCRIPTOR_REGISTRATION_FAILED;
}

// A request naming `desc` needs a capability Kern does not advertise now
static bool needs_unadvertised(const struct wally_descriptor *desc) {
  uint32_t features = 0;
  return wally_descriptor_get_features(desc, &features) == WALLY_OK &&
         bip_flow_needs_unadvertised(features,
                                     bip_flow_capabilities(key_is_loaded()));
}

// Same for a descriptor on the wallet network; the request fails on another
// one anyway
static bool descriptor_needs_unadvertised(const char *descriptor) {
  struct wally_descriptor *desc = NULL;
  bool needs = wallet_descriptor_parse(descriptor, NULL, wallet_wally_network(),
                                       &desc) == WALLY_OK &&
               needs_unadvertised(desc);
  wally_descriptor_free(desc);
  return needs;
}

static const char *
register_error_message(descriptor_validation_result_t result) {
  switch (result) {
  case VALIDATION_FINGERPRINT_NOT_FOUND:
    return "Key not found in descriptor";
  case VALIDATION_XPUB_MISMATCH:
    return "A key with your fingerprint is not yours";
  case VALIDATION_PARSE_ERROR:
    return "Invalid descriptor format";
  case VALIDATION_INVALID_HARDENED_NOTATION:
    return "Descriptor uses 'H'. Use ' or h for hardened.";
  case VALIDATION_UNSUPPORTED_MINISCRIPT:
    return "Only wsh(), tr() and mr() miniscript is supported";
  case VALIDATION_UNSUPPORTED_TOP_LEVEL:
    return "Descriptor type not supported (use sh, wsh, tr or mr)";
  case VALIDATION_UNSUPPORTED_SCRIPT:
    return "Script too large (max 15 multisig keys)";
  case VALIDATION_PRIVATE_KEY:
    return "Descriptor contains a private key";
  case VALIDATION_TOO_MANY_KEYS:
    return "Too many keys in descriptor";
  case VALIDATION_UNSUPPORTED_KEY_ORIGIN:
    return "Your key's derivation path is not supported";
  case VALIDATION_SHRINCS_PATH_TOO_DEEP:
    return "SHRINCS key derivation path too deep";
  case VALIDATION_TR_INTERNAL_NOT_UNSPENDABLE:
    return "Taproot internal key not provably unspendable";
  case VALIDATION_NETWORK_MISMATCH:
    return "Descriptor network mismatch";
  case VALIDATION_DUPLICATE:
    return "Descriptor already registered";
  case VALIDATION_STORE_FAILED:
    return "Could not store the descriptor";
  case VALIDATION_INTERNAL_ERROR:
  default:
    return "Registration failed";
  }
}

// The registration status of the request's alias: a descriptor, stored or
// for the session, or our silent payment account, always stored
static void answer_registration(void) {
  const char *alias = ctx.request->body.register_descriptor.descriptor_alias;
  const registry_entry_t *entry = registry_find_by_id(alias);
  bool sp_account = registry_sp_alias_exists(alias);
  bip377_response response;
  fill_response_header(&response);
  response.body.registration.descriptor_alias = alias;
  response.body.registration.registered = entry || sp_account;
  response.body.registration.stored = (entry && entry->persisted) || sp_account;
  show_response(&response);
}

// A refused registration: the answer for the coordinator, under the reason
// for the user
static void show_register_refusal(uint8_t error, const char *message) {
  show_error_response(error, message);
  dialog_show_error_timeout(message, NULL, 3000);
}

static void show_alias_taken_error(void) {
  show_register_refusal(BIP377_RESPONSE_ERROR_ALREADY_REGISTERED,
                        "Alias already registered");
}

static void registered_acknowledged_cb(void *user_data) {
  (void)user_data;
  answer_registration();
}

// Tells the user the request's alias is registered, then answers
static void show_registered(void) {
  char msg[REGISTRY_ID_MAX_LEN + 64];
  snprintf(msg, sizeof(msg),
           "%s registered.\nIt loads automatically with this key.",
           ctx.request->body.register_descriptor.descriptor_alias);
  dialog_show_info("Registered", msg, registered_acknowledged_cb, NULL,
                   DIALOG_STYLE_FULLSCREEN);
}

static void
register_validation_cb(const descriptor_validation_outcome_t *outcome,
                       void *user_data) {
  (void)user_data;
  if (outcome->result != VALIDATION_SUCCESS) {
    show_error_response(bip_flow_register_error(outcome->result),
                        register_error_message(outcome->result));
    descriptor_loader_show_error(outcome);
    return;
  }
  show_registered();
}

// Registers `descriptor` under the request's alias, which `entry` already
// holds when not NULL. An alias holding this descriptor is answered as
// registered, or stored when only this session holds it; an alias holding
// another descriptor or a silent payment account is taken.
static void register_descriptor(const registry_entry_t *entry,
                                const char *descriptor) {
  const char *alias = ctx.request->body.register_descriptor.descriptor_alias;
  if (descriptor_needs_unadvertised(descriptor)) {
    show_register_refusal(BIP377_RESPONSE_ERROR_UNSUPPORTED_OPERATION,
                          UNADVERTISED_MESSAGE);
    return;
  }
  bool sp_account = registry_sp_alias_exists(alias);
  switch (bip_flow_alias_state(
      entry || sp_account, sp_account || (entry && entry->persisted),
      entry && registry_entry_is_descriptor(entry, descriptor))) {
  case BIP_FLOW_ALIAS_TAKEN:
    show_alias_taken_error();
    return;
  case BIP_FLOW_ALIAS_REGISTERED:
    show_registered();
    return;
  case BIP_FLOW_ALIAS_FREE:
  case BIP_FLOW_ALIAS_SESSION:
    break;
  }
  if (strlen(alias) >= REGISTRY_ID_MAX_LEN) {
    show_register_refusal(BIP377_RESPONSE_ERROR_DESCRIPTOR_REGISTRATION_FAILED,
                          "Alias too long");
    return;
  }
  // A registration of this key that the session did not load holds the name
  if (!entry && registry_name_registered(alias)) {
    show_register_refusal(BIP377_RESPONSE_ERROR_ALREADY_REGISTERED,
                          "A stored descriptor already uses this alias");
    return;
  }
  if (!entry && registry_count() >= REGISTRY_MAX_ENTRIES) {
    show_register_refusal(BIP377_RESPONSE_ERROR_DESCRIPTOR_REGISTRATION_FAILED,
                          "Too many descriptors loaded");
    return;
  }
  descriptor_loader_process_string_with_id(descriptor, alias, STORAGE_FLASH,
                                           register_validation_cb, NULL);
}

static void register_sp_account(const bip377_register_descriptor *req);

// Without a descriptor the request only asks whether the alias is registered
static void handle_register(void) {
  const bip377_register_descriptor *req =
      &ctx.request->body.register_descriptor;
  const registry_entry_t *entry = registry_find_by_id(req->descriptor_alias);
  if (!req->descriptor) {
    answer_registration();
    return;
  }
  if (req->descriptor->tag == BIP377_DESCRIPTOR_SP_KEYS) {
    register_sp_account(req);
    return;
  }
  char *descriptor = request_descriptor_alloc(req->descriptor);
  if (!descriptor) {
    uint8_t error = request_descriptor_error(req->descriptor);
    show_register_refusal(error, error == BIP377_RESPONSE_ERROR_INTERNAL
                                     ? "Out of memory"
                                     : "Invalid wallet policy");
    return;
  }
  register_descriptor(entry, descriptor);
  free(descriptor);
}

// The registry entry of `alias`, the session registering `body` under it
// when the alias is unknown. Returns 0 or the error code to answer with.
static uint8_t resolve_descriptor(const char *alias,
                                  const bip377_descriptor_body *body,
                                  const registry_entry_t **entry_out) {
  *entry_out = registry_find_by_id(alias);
  if (*entry_out)
    return needs_unadvertised((*entry_out)->desc)
               ? BIP377_RESPONSE_ERROR_UNSUPPORTED_OPERATION
               : 0;
  if (!body)
    return BIP377_RESPONSE_ERROR_UNKNOWN_DESCRIPTOR_ALIAS;
  char *descriptor = request_descriptor_alloc(body);
  if (!descriptor)
    return request_descriptor_error(body);
  if (descriptor_needs_unadvertised(descriptor)) {
    free(descriptor);
    return BIP377_RESPONSE_ERROR_UNSUPPORTED_OPERATION;
  }
  wallet_network_t network;
  if (descriptor_infer_network(descriptor, &network) &&
      network != wallet_get_network()) {
    free(descriptor);
    return BIP377_RESPONSE_ERROR_NETWORK_MISMATCH;
  }
  bool added =
      registry_add_from_string(alias, descriptor, STORAGE_FLASH, false);
  free(descriptor);
  *entry_out = added ? registry_find_by_id(alias) : NULL;
  return *entry_out ? 0 : BIP377_RESPONSE_ERROR_DESCRIPTOR_REGISTRATION_FAILED;
}

// Whose account the request's silent payment keys are
static sp_account_t request_sp_account(const bip377_sp_keys *sp) {
  bool scan_by_path = sp->scan_kind == BIP377_SCAN_PATH;
  return sp_account_classify(
      sp->fingerprint, sp->spend_path.ptr, sp->spend_path.len,
      scan_by_path ? sp->scan.path.ptr : NULL,
      scan_by_path ? sp->scan.path.len : 0, scan_by_path ? NULL : sp->scan.key,
      wallet_is_testnet());
}

// The scan key of an account whose scan key is not ours, else NULL
static const unsigned char *scan_key_not_ours(const bip377_sp_keys *sp,
                                              sp_account_t account) {
  return account == SP_ACCOUNT_FOREIGN_SCAN ? sp->scan.key : NULL;
}

// The error an account not of our spend key answers with and its reason, 0
// for an account of our spend key
static uint8_t sp_account_error(sp_account_t account, const char **message) {
  switch (account) {
  case SP_ACCOUNT_OURS:
  case SP_ACCOUNT_FOREIGN_SCAN:
    return 0;
  case SP_ACCOUNT_OTHER_NETWORK:
    *message = "Silent payment account is for another network";
    return BIP377_RESPONSE_ERROR_NETWORK_MISMATCH;
  case SP_ACCOUNT_NOT_OURS:
    *message = "Not this device's silent payment account";
    return BIP377_RESPONSE_ERROR_DESCRIPTOR_REGISTRATION_FAILED;
  case SP_ACCOUNT_BAD_SCAN_KEY:
    *message = "Invalid scan key";
    return BIP377_RESPONSE_ERROR_MALFORMED_REQUEST;
  case SP_ACCOUNT_ERR_KEYS:
  default:
    *message = "Key failed";
    return BIP377_RESPONSE_ERROR_INTERNAL;
  }
}

// True when two accounts of our spend key have the same scan key: both ours
// (NULL), or the same key not ours
static bool sp_scan_key_same(const unsigned char *a, const unsigned char *b) {
  return a == b || (a && b && memcmp(a, b, 32) == 0);
}

// True for an account of our spend key, else the error is answered
static bool sp_account_ok(sp_account_t account) {
  const char *message = NULL;
  uint8_t error = sp_account_error(account, &message);
  if (error)
    show_error_response(error, message);
  return !error;
}

static void sp_register_confirm_cb(bool confirmed, void *user_data) {
  (void)user_data;
  if (!confirmed) {
    show_error_response(BIP377_RESPONSE_ERROR_USER_DECLINED, "Declined");
    return;
  }
  const bip377_register_descriptor *req =
      &ctx.request->body.register_descriptor;
  const bip377_sp_keys *sp = &req->descriptor->value.sp_keys;
  if (!registry_add_sp_alias(req->descriptor_alias,
                             scan_key_not_ours(sp, request_sp_account(sp)))) {
    show_register_refusal(BIP377_RESPONSE_ERROR_INTERNAL,
                          "Storing the registration failed");
    return;
  }
  show_registered();
}

// Registers the request's alias for our silent payment spend key with our
// scan key or the one the request gives, so later requests may name the
// account by its alias alone
static void register_sp_account(const bip377_register_descriptor *req) {
  const bip377_sp_keys *sp = &req->descriptor->value.sp_keys;
  const char *alias = req->descriptor_alias;
  sp_account_t account = request_sp_account(sp);
  const char *message = NULL;
  uint8_t error = sp_account_error(account, &message);
  if (error) {
    show_register_refusal(error, message);
    return;
  }
  bool account_held = registry_sp_alias_exists(alias);
  switch (bip_flow_alias_state(
      account_held || registry_find_by_id(alias), true,
      account_held && sp_scan_key_same(registry_sp_alias_scan_key(alias),
                                       scan_key_not_ours(sp, account)))) {
  case BIP_FLOW_ALIAS_TAKEN:
    show_alias_taken_error();
    return;
  case BIP_FLOW_ALIAS_REGISTERED:
    show_registered();
    return;
  case BIP_FLOW_ALIAS_FREE:
  case BIP_FLOW_ALIAS_SESSION:
    break;
  }
  if (strlen(alias) >= REGISTRY_ID_MAX_LEN) {
    show_register_refusal(BIP377_RESPONSE_ERROR_DESCRIPTOR_REGISTRATION_FAILED,
                          "Alias too long");
    return;
  }
  // A registration of this key that the session did not load holds the name
  if (registry_name_registered(alias)) {
    show_register_refusal(BIP377_RESPONSE_ERROR_ALREADY_REGISTERED,
                          "A stored descriptor already uses this alias");
    return;
  }
  if (registry_sp_alias_count() >= REGISTRY_MAX_ENTRIES) {
    show_register_refusal(BIP377_RESPONSE_ERROR_DESCRIPTOR_REGISTRATION_FAILED,
                          "No room for another silent payment account");
    return;
  }
  char msg[128];
  snprintf(
      msg, sizeof(msg), "Register silent payment keys?\n\nAlias: %s%s", alias,
      scan_key_not_ours(sp, account) ? "\nScan key: external, not this device's"
                                     : "");
  dialog_show_confirm(msg, sp_register_confirm_cb, NULL, DIALOG_STYLE_OVERLAY);
}

static void show_descriptor_error(uint8_t error) {
  switch (error) {
  case BIP377_RESPONSE_ERROR_UNKNOWN_DESCRIPTOR_ALIAS:
    show_error_response(error, "Unknown descriptor alias");
    break;
  case BIP377_RESPONSE_ERROR_NETWORK_MISMATCH:
    show_error_response(error, "Descriptor network mismatch");
    break;
  case BIP377_RESPONSE_ERROR_UNSUPPORTED_DESCRIPTOR_FORM:
    show_error_response(error, "Descriptor form not taken here");
    break;
  case BIP377_RESPONSE_ERROR_UNSUPPORTED_OPERATION:
    show_error_response(error, UNADVERTISED_MESSAGE);
    break;
  case BIP377_RESPONSE_ERROR_INTERNAL:
    show_error_response(error, "Out of memory");
    break;
  default:
    show_error_response(error, "Descriptor registration failed");
    break;
  }
}

// The address `path` names, the path under the descriptor: the position in
// its <a;b> tuple when it has several paths, then the index when it is ranged
static bool entry_path_indexes(const registry_entry_t *entry,
                               const bip377_path *path, uint32_t *multi_index,
                               uint32_t *child_num) {
  uint32_t features = 0;
  if (wally_descriptor_get_features(entry->desc, &features) != WALLY_OK)
    return false;
  bool multipath = entry->num_paths > 1;
  bool ranged = features & WALLY_MS_IS_RANGED;
  size_t want = (multipath ? 1 : 0) + (ranged ? 1 : 0);
  if (path->len != want)
    return false;
  for (size_t i = 0; i < want; i++) {
    if (bip32_path_is_hardened(path->ptr[i]))
      return false;
  }
  *multi_index = multipath ? path->ptr[0] : 0;
  *child_num = ranged ? path->ptr[want - 1] : 0;
  return *multi_index < entry->num_paths;
}

// The address at `path`, as entry_path_indexes reads it
static bool address_from_entry_path(const registry_entry_t *entry,
                                    const bip377_path *path, char **out) {
  uint32_t multi_index = 0;
  uint32_t child_num = 0;
  return entry_path_indexes(entry, path, &multi_index, &child_num) &&
         wally_descriptor_to_address(entry->desc, 0, multi_index, child_num, 0,
                                     out) == WALLY_OK;
}

static bool address_to_spk(const char *address, bool is_testnet,
                           unsigned char *script, size_t script_len,
                           size_t *written) {
  return wally_addr_segwit_to_bytes(address, is_testnet ? "tb" : "bc", 0,
                                    script, script_len, written) == WALLY_OK ||
         wally_address_to_scriptpubkey(address,
                                       is_testnet
                                           ? WALLY_NETWORK_BITCOIN_TESTNET
                                           : WALLY_NETWORK_BITCOIN_MAINNET,
                                       script, script_len, written) == WALLY_OK;
}

// 0 when `given` pays the script of `derived` on the wallet network, regtest
// included on testnet, else the error to answer: Kern signs for the other
// network on another setting
static uint8_t address_error(const char *given, const char *derived) {
  bool testnet = wallet_is_testnet();
  unsigned char given_script[128];
  unsigned char derived_script[128];
  size_t given_len = 0;
  size_t derived_len = 0;
  bool readable =
      address_to_spk(given, testnet, given_script, sizeof(given_script),
                     &given_len) ||
      (testnet && address_match_decode_regtest(
                      given, given_script, sizeof(given_script), &given_len));
  if (!readable)
    return address_to_spk(given, !testnet, given_script, sizeof(given_script),
                          &given_len) ||
                   address_match_decode_regtest(
                       given, given_script, sizeof(given_script), &given_len)
               ? BIP377_RESPONSE_ERROR_NETWORK_MISMATCH
               : BIP377_RESPONSE_ERROR_ADDRESS_MISMATCH;
  bool same = address_to_spk(derived, testnet, derived_script,
                             sizeof(derived_script), &derived_len) &&
              given_len == derived_len &&
              memcmp(given_script, derived_script, given_len) == 0;
  return same ? 0 : BIP377_RESPONSE_ERROR_ADDRESS_MISMATCH;
}

static void verify_address_approve_enable_cb(lv_timer_t *timer) {
  (void)timer;
  if (verify_address_approve_btn)
    lv_obj_clear_state(verify_address_approve_btn, LV_STATE_DISABLED);
}

static void verify_address_done_cb(lv_event_t *e) {
  (void)e;
  destroy_verify_address_detail();
  bip377_response response;
  fill_response_header(&response);
  response.body.address_uri.uri = pending_verified_uri;
  show_response(&response);
}

static void show_verify_address_detail(void) {
  destroy_verify_address_detail();

  int32_t pad = theme_default_padding();
  int32_t scr_w = theme_screen_width();
  bool landscape = theme_is_landscape();
  int32_t square_size = theme_min_dim() * 55 / 100;

  verify_address_detail = lv_obj_create(lv_screen_active());
  lv_obj_set_size(verify_address_detail, LV_PCT(100), LV_PCT(100));
  theme_apply_screen(verify_address_detail);
  lv_obj_set_style_pad_all(verify_address_detail, pad, 0);
  lv_obj_set_flex_flow(verify_address_detail, LV_FLEX_FLOW_COLUMN);
  lv_obj_set_flex_align(verify_address_detail, LV_FLEX_ALIGN_CENTER,
                        LV_FLEX_ALIGN_CENTER, LV_FLEX_ALIGN_CENTER);
  lv_obj_set_style_pad_gap(verify_address_detail, pad, 0);

  lv_obj_t *title =
      theme_create_label(verify_address_detail, "Verify Address", false);
  lv_obj_set_style_text_align(title, LV_TEXT_ALIGN_CENTER, 0);

  lv_obj_t *caption =
      theme_create_label(verify_address_detail, pending_verify_caption, true);
  lv_obj_set_width(caption, LV_PCT(95));
  lv_label_set_long_mode(caption, LV_LABEL_LONG_WRAP);
  lv_obj_set_style_text_align(caption, LV_TEXT_ALIGN_CENTER, 0);

  lv_obj_t *content = lv_obj_create(verify_address_detail);
  lv_obj_remove_style_all(content);
  lv_obj_set_size(content, LV_PCT(100), LV_SIZE_CONTENT);
  lv_obj_set_flex_flow(content,
                       landscape ? LV_FLEX_FLOW_ROW : LV_FLEX_FLOW_COLUMN);
  lv_obj_set_flex_align(content, LV_FLEX_ALIGN_CENTER, LV_FLEX_ALIGN_CENTER,
                        LV_FLEX_ALIGN_CENTER);
  lv_obj_set_style_pad_gap(content, pad, 0);
  lv_obj_clear_flag(content, LV_OBJ_FLAG_SCROLLABLE);

  char *upper = qr_bech32_to_upper(pending_verified_address);
  const char *qr_payload = upper ? upper : pending_verified_address;
  lv_obj_t *qr_container = theme_create_qr_container(content, square_size, 15);
  qr_create_optimal(qr_container, square_size - 30, qr_payload);
  qr_viewer_attach_fullscreen(qr_container, qr_payload, "Verify Address");
  free(upper);

  lv_obj_t *addr_label =
      theme_create_label(content, pending_verified_address, false);
  if (landscape)
    lv_obj_set_width(addr_label, scr_w - 2 * pad - square_size - pad);
  else
    lv_obj_set_width(addr_label, LV_PCT(95));
  lv_label_set_long_mode(addr_label, LV_LABEL_LONG_WRAP);
  lv_obj_set_style_text_align(addr_label, LV_TEXT_ALIGN_CENTER, 0);
  lv_obj_set_style_text_font(addr_label, theme_font_medium(), 0);

  verify_address_approve_btn = lv_btn_create(verify_address_detail);
  lv_obj_set_size(verify_address_approve_btn, LV_PCT(60), LV_SIZE_CONTENT);
  theme_apply_touch_button(verify_address_approve_btn, true);
  lv_obj_add_state(verify_address_approve_btn, LV_STATE_DISABLED);
  lv_obj_t *approve_lbl = lv_label_create(verify_address_approve_btn);
  lv_label_set_text(approve_lbl, "Done");
  lv_obj_center(approve_lbl);
  theme_apply_button_label(approve_lbl, true);
  lv_obj_add_event_cb(verify_address_approve_btn, verify_address_done_cb,
                      LV_EVENT_CLICKED, NULL);
  lv_timer_t *enable_timer =
      lv_timer_create(verify_address_approve_enable_cb, 500, NULL);
  lv_timer_set_repeat_count(enable_timer, 1);
}

// Shows `address` (malloc()ed, taken over) under `caption` for the user to
// check, then answers with `uri_prefix` and the address
static void show_verified_address(char *address, const char *uri_prefix,
                                  const char *caption) {
  size_t uri_len = strlen(uri_prefix) + strlen(address) + 1;
  pending_verified_address = address;
  snprintf(pending_verify_caption, sizeof(pending_verify_caption), "%s",
           caption);
  pending_verified_uri = malloc(uri_len);
  if (!pending_verified_uri) {
    show_error_response(BIP377_RESPONSE_ERROR_INTERNAL, "Out of memory");
    return;
  }
  snprintf(pending_verified_uri, uri_len, "%s%s", uri_prefix, address);
  show_verify_address_detail();
}

// "<alias> receive #7", "<alias> change #3", "<alias> path 2/5": the address
// `path` names under the descriptor of `entry`, as address_from_entry_path
// reads it
static void descriptor_address_caption(const char *alias,
                                       const registry_entry_t *entry,
                                       const bip377_path *path, char *out,
                                       size_t out_len) {
  bool multipath = entry->num_paths > 1;
  bool ranged = path->len > (multipath ? 1 : 0);
  uint32_t position = multipath ? path->ptr[0] : 0;
  uint32_t index = ranged ? path->ptr[path->len - 1] : 0;
  const char *branch = NULL;
  if (multipath && position == 0)
    branch = "receive";
  else if (multipath && position == 1)
    branch = "change";

  if (branch && ranged)
    snprintf(out, out_len, "%s %s #%" PRIu32, alias, branch, index);
  else if (branch)
    snprintf(out, out_len, "%s %s", alias, branch);
  else if (multipath && ranged)
    snprintf(out, out_len, "%s path %" PRIu32 "/%" PRIu32, alias, position,
             index);
  else if (multipath)
    snprintf(out, out_len, "%s path %" PRIu32, alias, position);
  else if (ranged)
    snprintf(out, out_len, "%s #%" PRIu32, alias, index);
  else
    snprintf(out, out_len, "%s", alias);
}

// Checks `derived`, the address `req` names under `entry`, against the
// request's address, then shows it. `cosigner_keys`: SHRINCS keys of other
// signers went in as the request gave them.
static void show_descriptor_address(const bip377_verify_address *req,
                                    const registry_entry_t *entry,
                                    const char *derived, bool cosigner_keys) {
  char *address = strdup(derived);
  if (!address) {
    show_error_response(BIP377_RESPONSE_ERROR_INTERNAL, "Out of memory");
    return;
  }
  uint8_t mismatch = req->address ? address_error(req->address, address) : 0;
  if (mismatch) {
    free(address);
    show_error_response(mismatch,
                        mismatch == BIP377_RESPONSE_ERROR_NETWORK_MISMATCH
                            ? "Address is for another network"
                            : "Address mismatch");
    return;
  }
  // A regtest address given on testnet is shown on regtest
  unsigned char script[ADDRESS_MATCH_SPK_MAX];
  size_t script_len = 0;
  if (req->address && address_match_decode_regtest(
                          req->address, script, sizeof(script), &script_len)) {
    char *regtest = NULL;
    bool ok = address_match_regtest_alloc(address, &regtest);
    free(address);
    if (!ok) {
      show_error_response(BIP377_RESPONSE_ERROR_INTERNAL, "Address failed");
      return;
    }
    address = regtest;
  }
  char caption[sizeof(pending_verify_caption)];
  descriptor_address_caption(req->descriptor_alias, entry,
                             &req->derivation_path, caption,
                             sizeof(caption) - sizeof(COSIGNER_KEYS_NOTE) + 1);
  if (cosigner_keys)
    strcat(caption, COSIGNER_KEYS_NOTE);
  show_verified_address(address, "bitcoin:", caption);
}

static void shrincs_resolve_error(shrincs_resolve_result_t result) {
  switch (result) {
  case SHRINCS_RESOLVE_ERR_MISSING_KEY:
    show_error_response(BIP377_RESPONSE_ERROR_MALFORMED_REQUEST,
                        "No SHRINCS key given for a cosigner key");
    break;
  case SHRINCS_RESOLVE_ERR_NOT_OURS:
    show_error_response(BIP377_RESPONSE_ERROR_ADDRESS_MISMATCH,
                        "SHRINCS key is not this device's");
    break;
  case SHRINCS_RESOLVE_ERR_PATH:
    show_error_response(BIP377_RESPONSE_ERROR_MALFORMED_REQUEST,
                        "Path does not fit the descriptor");
    break;
  case SHRINCS_RESOLVE_OK:
  case SHRINCS_RESOLVE_ERR_INTERNAL:
  default:
    show_error_response(BIP377_RESPONSE_ERROR_INTERNAL, "Address failed");
    break;
  }
}

// The request's SHRINCS_KEYS go in as given, ours checked against our keys
static void shrincs_address_cb(lv_timer_t *timer) {
  (void)timer;
  const bip377_verify_address *req = &ctx.request->body.verify_address;
  const bip377_shrincs_key_entry_list *given = &req->shrincs_keys;
  shrincs_descriptor_key_t *keys = calloc(given->len, sizeof(*keys));
  shrincs_descriptor_output_t output = {0};
  shrincs_resolve_result_t result = SHRINCS_RESOLVE_ERR_INTERNAL;
  if (keys || !given->len) {
    for (size_t i = 0; i < given->len; i++) {
      memcpy(keys[i].fingerprint, given->ptr[i].fingerprint,
             sizeof(keys[i].fingerprint));
      keys[i].path = given->ptr[i].derivation_path.ptr;
      keys[i].path_len = given->ptr[i].derivation_path.len;
      keys[i].key = given->ptr[i].key;
    }
    result = shrincs_descriptor_resolve(
        shrincs_address.entry->desc, shrincs_address.multi_index,
        shrincs_address.child_num, keys, given->len, &output);
  }
  free(keys);
  const registry_entry_t *entry = shrincs_address.entry;
  end_shrincs_address();
  if (result == SHRINCS_RESOLVE_OK)
    show_descriptor_address(req, entry, output.address, output.foreign_keys);
  else
    shrincs_resolve_error(result);
  wally_free_string(output.address);
}

static void verify_descriptor_address(const bip377_verify_address *req) {
  const registry_entry_t *entry = NULL;
  uint8_t error =
      resolve_descriptor(req->descriptor_alias, req->descriptor, &entry);
  if (error) {
    show_descriptor_error(error);
    return;
  }
  uint32_t features = 0;
  if (wally_descriptor_get_features(entry->desc, &features) == WALLY_OK &&
      (features & WALLY_MS_IS_SHRINCS)) {
    end_shrincs_address();
    if (!entry_path_indexes(entry, &req->derivation_path,
                            &shrincs_address.multi_index,
                            &shrincs_address.child_num)) {
      show_error_response(BIP377_RESPONSE_ERROR_MALFORMED_REQUEST,
                          "Path does not fit the descriptor");
      return;
    }
    shrincs_address.entry = entry;
    shrincs_address.progress = dialog_show_progress(
        "Verify Address", "Generating SHRINCS keys...", DIALOG_STYLE_OVERLAY);
    ui_oneshot_start(&shrincs_address.next, shrincs_address_cb, 50);
    return;
  }
  char *derived = NULL;
  if (!address_from_entry_path(entry, &req->derivation_path, &derived) ||
      !derived) {
    show_error_response(BIP377_RESPONSE_ERROR_MALFORMED_REQUEST,
                        "Path does not fit the descriptor");
    return;
  }
  show_descriptor_address(req, entry, derived, false);
  wally_free_string(derived);
}

static bool is_sp_regtest_address(const char *address) {
  return strncasecmp(address, SP_HRP_REGTEST "1",
                     sizeof(SP_HRP_REGTEST "1") - 1) == 0;
}

// The silent payment HRP to show: regtest's when the request gives a regtest
// address, which only passes on testnet
static const char *sp_request_hrp(const bip377_verify_address *req) {
  if (req->address && is_sp_regtest_address(req->address))
    return SP_HRP_REGTEST;
  return sp_address_hrp(wallet_is_testnet());
}

static void verify_sp_address_with(const bip377_verify_address *req,
                                   const unsigned char *scan_secret,
                                   const unsigned char *spend_pubkey) {
  char *address = NULL;
  switch (sp_account_address_alloc(
      scan_secret, spend_pubkey, req->derivation_path.ptr,
      req->derivation_path.len, sp_request_hrp(req), &address)) {
  case SP_ADDRESS_OK:
    break;
  case SP_ADDRESS_ERR_LABEL:
    show_error_response(BIP377_RESPONSE_ERROR_MALFORMED_REQUEST,
                        "Label must be one step m >= 1");
    return;
  case SP_ADDRESS_ERR_KEY:
    show_error_response(BIP377_RESPONSE_ERROR_MALFORMED_REQUEST,
                        "Invalid scan key");
    return;
  case SP_ADDRESS_ERR_ALLOC:
  default:
    show_error_response(BIP377_RESPONSE_ERROR_INTERNAL, "Address failed");
    return;
  }
  if (req->address && strcasecmp(req->address, address) != 0) {
    free(address);
    show_error_response(BIP377_RESPONSE_ERROR_ADDRESS_MISMATCH,
                        "Address mismatch");
    return;
  }
  char caption[sizeof(pending_verify_caption)];
  if (req->derivation_path.len == 1)
    snprintf(caption, sizeof(caption), "%s label %" PRIu32,
             req->descriptor_alias, req->derivation_path.ptr[0]);
  else
    snprintf(caption, sizeof(caption), "%s base address",
             req->descriptor_alias);
  show_verified_address(address, "bitcoin:?sp=", caption);
}

// An address with the HRP of the other network, or of regtest on mainnet
static bool sp_address_on_other_network(const char *address) {
  bool testnet = wallet_is_testnet();
  const char *other = testnet ? SP_HRP_MAINNET "1" : SP_HRP_TESTNET "1";
  return strncasecmp(address, other, strlen(other)) == 0 ||
         (!testnet && is_sp_regtest_address(address));
}

// The address of our spend key with our scan key, or with `scan_key` when
// not NULL
static void verify_own_sp_address(const bip377_verify_address *req,
                                  const unsigned char *scan_key) {
  if (req->address && sp_address_on_other_network(req->address)) {
    show_error_response(BIP377_RESPONSE_ERROR_NETWORK_MISMATCH,
                        "Address is for another network");
    return;
  }
  struct sp_keys keys;
  if (!sp_account_keys_derive(wallet_is_testnet(), scan_key, &keys)) {
    show_error_response(BIP377_RESPONSE_ERROR_INTERNAL, "Key failed");
    return;
  }
  verify_sp_address_with(req, keys.scan_secret, keys.spend_pubkey);
  sp_keys_wipe(&keys);
}

// The spend key must be ours, the scan key ours or the one the request gives
static void verify_sp_address(const bip377_verify_address *req) {
  const bip377_sp_keys *sp = &req->descriptor->value.sp_keys;
  sp_account_t account = request_sp_account(sp);
  if (sp_account_ok(account))
    verify_own_sp_address(req, scan_key_not_ours(sp, account));
}

// A registered alias names what it was registered for, whatever the body
static void handle_verify(void) {
  const bip377_verify_address *req = &ctx.request->body.verify_address;
  if (req->proof.ptr) {
    show_foreign_proof_error();
    return;
  }
  bool sp_body =
      req->descriptor && req->descriptor->tag == BIP377_DESCRIPTOR_SP_KEYS;
  if (registry_sp_alias_exists(req->descriptor_alias))
    verify_own_sp_address(req,
                          registry_sp_alias_scan_key(req->descriptor_alias));
  else if (sp_body && !registry_find_by_id(req->descriptor_alias))
    verify_sp_address(req);
  else
    verify_descriptor_address(req);
}

static void free_signature_list(bip377_signature *signatures, size_t len) {
  if (!signatures)
    return;
  for (size_t i = 0; i < len; i++) {
    switch (signatures[i].kind) {
    case BIP377_SIGNATURE_ECDSA:
      free((void *)signatures[i].value.ecdsa.signature.ptr);
      break;
    case BIP377_SIGNATURE_TAP_KEY:
      free((void *)signatures[i].value.tap_key.signature.ptr);
      break;
    case BIP377_SIGNATURE_TAP_SCRIPT:
      free((void *)signatures[i].value.tap_script.signature.ptr);
      break;
    default:
      break;
    }
  }
  free(signatures);
}

static bool copy_signature_bytes(const uint8_t *src, size_t len,
                                 bip377_bytes *out) {
  uint8_t *copy = malloc(len);
  if (!copy)
    return false;
  memcpy(copy, src, len);
  out->ptr = copy;
  out->len = len;
  return true;
}

static bool append_signature(bip377_signature **signatures, size_t *len,
                             size_t *cap, const bip377_signature *sig) {
  if (*len == *cap) {
    size_t new_cap = *cap ? *cap * 2 : 4;
    bip377_signature *new_signatures =
        realloc(*signatures, new_cap * sizeof(*new_signatures));
    if (!new_signatures)
      return false;
    *signatures = new_signatures;
    *cap = new_cap;
  }
  (*signatures)[(*len)++] = *sig;
  return true;
}

#define MUSIG_KEY_LEN (2 * BIP377_PUBLIC_KEY_LEN)
#define MUSIG_LEAF_KEY_LEN (MUSIG_KEY_LEN + BIP377_TAP_LEAF_HASH_LEN)

/* The BIP-373 key participant | aggregate [| leaf_hash] of a MuSig2 entry. */
static void musig_entry_key(const struct wally_map_item *item,
                            uint8_t *participant, uint8_t *aggregate,
                            uint8_t *has_leaf_hash, uint8_t *leaf_hash) {
  memcpy(participant, item->key, BIP377_PUBLIC_KEY_LEN);
  memcpy(aggregate, item->key + BIP377_PUBLIC_KEY_LEN, BIP377_PUBLIC_KEY_LEN);
  *has_leaf_hash = item->key_len == MUSIG_LEAF_KEY_LEN;
  if (*has_leaf_hash)
    memcpy(leaf_hash, item->key + MUSIG_KEY_LEN, BIP377_TAP_LEAF_HASH_LEN);
}

/* A PSBT_IN_MUSIG2_PUB_NONCE entry. */
static bool musig_pub_nonce_entry(const struct wally_map_item *item,
                                  bip377_signature *sig) {
  bip377_musig_pub_nonce *nonce = &sig->value.musig_pub_nonce;
  if (item->value_len != sizeof(nonce->nonce))
    return false;
  musig_entry_key(item, nonce->participant, nonce->aggregate,
                  &nonce->has_leaf_hash, nonce->leaf_hash);
  memcpy(nonce->nonce, item->value, sizeof(nonce->nonce));
  return true;
}

/* A PSBT_IN_MUSIG2_PARTIAL_SIG entry. */
static bool musig_partial_sig_entry(const struct wally_map_item *item,
                                    bip377_signature *sig) {
  bip377_musig_partial_sig *partial_sig = &sig->value.musig_partial_sig;
  if (item->value_len != sizeof(partial_sig->signature))
    return false;
  musig_entry_key(item, partial_sig->participant, partial_sig->aggregate,
                  &partial_sig->has_leaf_hash, partial_sig->leaf_hash);
  memcpy(partial_sig->signature, item->value, sizeof(partial_sig->signature));
  return true;
}

/* The entries of `map` whose participant is ours, as `kind` signatures. */
static bool append_musig_entries(const struct wally_psbt *psbt,
                                 size_t input_index,
                                 const struct wally_map *map, uint8_t kind,
                                 bip377_signature **signatures, size_t *len,
                                 size_t *cap) {
  for (size_t j = 0; j < map->num_items; j++) {
    const struct wally_map_item *item = &map->items[j];
    if ((item->key_len != MUSIG_KEY_LEN &&
         item->key_len != MUSIG_LEAF_KEY_LEN) ||
        !musig_psbt_is_own_participant(psbt, input_index, item->key))
      continue;
    bip377_signature sig = {.input_index = (uint32_t)input_index, .kind = kind};
    bool filled = kind == BIP377_SIGNATURE_MUSIG_PUB_NONCE
                      ? musig_pub_nonce_entry(item, &sig)
                      : musig_partial_sig_entry(item, &sig);
    if (!filled || !append_signature(signatures, len, cap, &sig))
      return false;
  }
  return true;
}

static bool collect_signatures(const struct wally_psbt *psbt,
                               bip377_signature **signatures_out,
                               size_t *len_out) {
  bip377_signature *signatures = NULL;
  size_t len = 0, cap = 0;

  for (size_t input_index = 0; input_index < psbt->num_inputs; input_index++) {
    const struct wally_psbt_input *input = &psbt->inputs[input_index];
    for (size_t j = 0; j < input->signatures.num_items; j++) {
      const struct wally_map_item *item = &input->signatures.items[j];
      if (item->key_len != BIP377_PUBLIC_KEY_LEN || !item->key || !item->value)
        continue;
      bip377_signature sig = {.input_index = (uint32_t)input_index,
                              .kind = BIP377_SIGNATURE_ECDSA};
      memcpy(sig.value.ecdsa.public_key, item->key, BIP377_PUBLIC_KEY_LEN);
      if (!copy_signature_bytes(item->value, item->value_len,
                                &sig.value.ecdsa.signature) ||
          !append_signature(&signatures, &len, &cap, &sig)) {
        free((void *)sig.value.ecdsa.signature.ptr);
        free_signature_list(signatures, len);
        return false;
      }
    }

    size_t tap_key_sig_len = 0;
    if (wally_psbt_get_input_taproot_signature_len(
            psbt, input_index, &tap_key_sig_len) == WALLY_OK &&
        tap_key_sig_len > 0) {
      uint8_t *tap_key_sig = malloc(tap_key_sig_len);
      size_t written = 0;
      if (!tap_key_sig ||
          wally_psbt_get_input_taproot_signature(psbt, input_index, tap_key_sig,
                                                 tap_key_sig_len,
                                                 &written) != WALLY_OK ||
          written != tap_key_sig_len) {
        free(tap_key_sig);
        free_signature_list(signatures, len);
        return false;
      }
      bip377_signature sig = {.input_index = (uint32_t)input_index,
                              .kind = BIP377_SIGNATURE_TAP_KEY};
      sig.value.tap_key.signature.ptr = tap_key_sig;
      sig.value.tap_key.signature.len = tap_key_sig_len;
      if (!append_signature(&signatures, &len, &cap, &sig)) {
        free(tap_key_sig);
        free_signature_list(signatures, len);
        return false;
      }
    }

    for (size_t j = 0; j < input->taproot_leaf_signatures.num_items; j++) {
      const struct wally_map_item *item =
          &input->taproot_leaf_signatures.items[j];
      if (item->key_len != 64 || !item->key || !item->value)
        continue;
      bip377_signature sig = {.input_index = (uint32_t)input_index,
                              .kind = BIP377_SIGNATURE_TAP_SCRIPT};
      memcpy(sig.value.tap_script.xonly_public_key, item->key, 32);
      memcpy(sig.value.tap_script.tap_leaf_hash, item->key + 32, 32);
      if (!copy_signature_bytes(item->value, item->value_len,
                                &sig.value.tap_script.signature) ||
          !append_signature(&signatures, &len, &cap, &sig)) {
        free((void *)sig.value.tap_script.signature.ptr);
        free_signature_list(signatures, len);
        return false;
      }
    }

    for (size_t j = 0; j < input->unknowns.num_items; j++) {
      bip377_signature sig;
      if (bip_flow_shrincs_entry((uint32_t)input_index,
                                 &input->unknowns.items[j], &sig) &&
          !append_signature(&signatures, &len, &cap, &sig)) {
        free_signature_list(signatures, len);
        return false;
      }
    }

    if (!append_musig_entries(psbt, input_index, &input->musig2_pubnonces,
                              BIP377_SIGNATURE_MUSIG_PUB_NONCE, &signatures,
                              &len, &cap) ||
        !append_musig_entries(psbt, input_index, &input->musig2_partial_sigs,
                              BIP377_SIGNATURE_MUSIG_PARTIAL_SIG, &signatures,
                              &len, &cap)) {
      free_signature_list(signatures, len);
      return false;
    }
  }

  *signatures_out = signatures;
  *len_out = len;
  return true;
}

// The ECDH shares and DLEQ proofs Kern contributed: global when it holds
// every eligible input, else one per eligible input it holds
static bool append_sp_shares(const struct wally_psbt *psbt,
                             bip377_signature **signatures, size_t *len,
                             size_t *cap) {
  sp_share_t *shares = NULL;
  size_t count = 0;
  if (!sp_psbt_shares_alloc(psbt, wallet_is_testnet(), &shares, &count))
    return false;
  bool ok = true;
  for (size_t i = 0; ok && i < count; i++) {
    uint32_t input_index = (uint32_t)shares[i].input_index;
    bip377_signature share = {.input_index = input_index,
                              .kind = BIP377_SIGNATURE_SP_ECDH_SHARE};
    share.value.sp_ecdh_share.global = shares[i].global;
    memcpy(share.value.sp_ecdh_share.scan_key, shares[i].scan, SP_PUBKEY_LEN);
    memcpy(share.value.sp_ecdh_share.share, shares[i].share, SP_PUBKEY_LEN);
    bip377_signature proof = {.input_index = input_index,
                              .kind = BIP377_SIGNATURE_SP_DLEQ_PROOF};
    proof.value.sp_dleq_proof.global = shares[i].global;
    memcpy(proof.value.sp_dleq_proof.scan_key, shares[i].scan, SP_PUBKEY_LEN);
    memcpy(proof.value.sp_dleq_proof.proof, shares[i].proof,
           BIP377_DLEQ_PROOF_LEN);
    ok = append_signature(signatures, len, cap, &share) &&
         append_signature(signatures, len, cap, &proof);
  }
  free(shares);
  return ok;
}

static void answer_signatures(const struct wally_psbt *psbt) {
  bip377_signature *signatures = NULL;
  size_t len = 0;
  if (!collect_signatures(psbt, &signatures, &len)) {
    show_error_response(BIP377_RESPONSE_ERROR_INTERNAL,
                        "Signature extraction failed");
    return;
  }
  // While another signer owes a share there is no signature, only shares
  size_t cap = len;
  if (sp_psbt_has_outputs(psbt) &&
      !append_sp_shares(psbt, &signatures, &len, &cap)) {
    free_signature_list(signatures, len);
    show_error_response(BIP377_RESPONSE_ERROR_INTERNAL,
                        "Silent payment share extraction failed");
    return;
  }
  if (len == 0) {
    free_signature_list(signatures, len);
    show_error_response(BIP377_RESPONSE_ERROR_NOTHING_TO_SIGN,
                        "Nothing to sign");
    return;
  }
  bip377_response response;
  fill_response_header(&response);
  response.body.signed_body.kind = BIP377_SIGN_RESPONSE_SIGNATURES;
  response.body.signed_body.value.signatures.ptr = signatures;
  response.body.signed_body.value.signatures.len = len;
  show_response_with_done(&response, return_from_signing_response);
  free_signature_list(signatures, len);
}

static void answer_psbt(struct wally_psbt *psbt) {
  if (ctx.request->body.sign.accept_trimmed && !psbt_trim(psbt)) {
    show_error_response(BIP377_RESPONSE_ERROR_INTERNAL, "PSBT trim failed");
    return;
  }
  size_t signed_len = 0;
  uint8_t *signed_bytes = NULL;
  if (!sp_psbt_serialize_alloc(psbt, &signed_bytes, &signed_len)) {
    show_error_response(BIP377_RESPONSE_ERROR_INTERNAL, "PSBT encode failed");
    return;
  }
  bip377_response response;
  fill_response_header(&response);
  response.body.signed_body.kind = BIP377_SIGN_RESPONSE_PSBT;
  response.body.signed_body.value.psbt.ptr = signed_bytes;
  response.body.signed_body.value.psbt.len = signed_len;
  show_response_with_done(&response, return_from_signing_response);
  free(signed_bytes);
}

// An unknown WANT_KIND decodes as absent, so it gets the PSBT
static void signed_psbt_cb(struct wally_psbt *psbt, void *user_data) {
  (void)user_data;
  if (ctx.request->body.sign.want_kind == BIP377_SIGN_RESPONSE_SIGNATURES)
    answer_signatures(psbt);
  else
    answer_psbt(psbt);
}

static uint8_t sign_failure_error(scan_psbt_failure_t failure) {
  switch (failure) {
  case SCAN_PSBT_DECLINED:
    return BIP377_RESPONSE_ERROR_USER_DECLINED;
  case SCAN_PSBT_INVALID:
    return BIP377_RESPONSE_ERROR_INVALID_PSBT;
  case SCAN_PSBT_NOTHING_TO_SIGN:
    return BIP377_RESPONSE_ERROR_NOTHING_TO_SIGN;
  case SCAN_PSBT_REFUSED:
    return BIP377_RESPONSE_ERROR_VENDOR;
  case SCAN_PSBT_NETWORK_MISMATCH:
    return BIP377_RESPONSE_ERROR_NETWORK_MISMATCH;
  case SCAN_PSBT_INTERNAL:
  default:
    return BIP377_RESPONSE_ERROR_INTERNAL;
  }
}

static void sign_failed_cb(scan_psbt_failure_t failure, const char *message,
                           void *user_data) {
  (void)user_data;
  bip377_response response;
  fill_error_response(&response, sign_failure_error(failure), message);
  show_response_with_done(&response, return_from_signing_response);
}

// Whose account an sp() descriptor is: ours, on our network or the other one,
// or not ours
static sp_account_t sp_descriptor_account(const char *descriptor) {
  bool testnet = wallet_is_testnet();
  if (sp_descriptor_is_ours(descriptor, testnet))
    return SP_ACCOUNT_OURS;
  if (sp_descriptor_is_ours(descriptor, !testnet))
    return SP_ACCOUNT_OTHER_NETWORK;
  return SP_ACCOUNT_NOT_OURS;
}

// True for an account of our spend key, whose scan key, when not ours, the
// review then pairs with our spend key, else the error is answered
static bool sign_sp_account_ok(const bip377_sp_keys *sp) {
  sp_account_t account = request_sp_account(sp);
  if (!sp_account_ok(account))
    return false;
  const unsigned char *scan_key = scan_key_not_ours(sp, account);
  if (scan_key && !registry_sp_name_scan_key(scan_key)) {
    show_error_response(BIP377_RESPONSE_ERROR_DESCRIPTOR_REGISTRATION_FAILED,
                        "Too many silent payment accounts");
    return false;
  }
  return true;
}

// True when the inputs spending from `descriptor` can be signed, else the
// error is answered
static bool sign_descriptor_ok(const bip377_descriptor *descriptor) {
  if (descriptor->proof.ptr) {
    show_foreign_proof_error();
    return false;
  }
  const bip377_descriptor_body *body = descriptor->body;
  // A registered alias names what it was registered for, whatever the body
  if (registry_sp_alias_exists(descriptor->alias))
    return true;
  if (body && body->tag == BIP377_DESCRIPTOR_SP_KEYS &&
      !registry_find_by_id(descriptor->alias))
    return sign_sp_account_ok(&body->value.sp_keys);
  char *descriptor_str = request_descriptor_alloc(body);
  // An sp() descriptor carries our scan secret and is never registered
  if (sp_descriptor_is_sp(descriptor_str)) {
    sp_account_t account = sp_descriptor_account(descriptor_str);
    SECURE_FREE_STRING(descriptor_str);
    return sp_account_ok(account);
  }
  free(descriptor_str);
  const registry_entry_t *entry = NULL;
  uint8_t error = resolve_descriptor(descriptor->alias, body, &entry);
  if (error)
    show_descriptor_error(error);
  return !error;
}

/* A MuSig2 session or step refused before the user is asked. */
static bool refuse_musig_request(const bip377_sign *req) {
  switch (musig_psbt_check_request(req->psbt.ptr, req->psbt.len,
                                   wallet_is_testnet())) {
  case MUSIG_PSBT_OK:
    return false;
  case MUSIG_PSBT_ERR_SESSION:
    show_error_response(BIP377_RESPONSE_ERROR_MUSIG_SESSION,
                        "MuSig2 session missing, consumed or mismatched");
    return true;
  case MUSIG_PSBT_ERR_NOTHING:
    show_error_response(BIP377_RESPONSE_ERROR_NOTHING_TO_SIGN,
                        "Waiting for another participant's MuSig2 nonce");
    return true;
  case MUSIG_PSBT_ERR_INVALID:
    show_error_response(BIP377_RESPONSE_ERROR_INVALID_PSBT,
                        "Invalid MuSig2 fields");
    return true;
  case MUSIG_PSBT_ERR_INTERNAL:
  default:
    show_error_response(BIP377_RESPONSE_ERROR_INTERNAL, "MuSig2 check failed");
    return true;
  }
}

static void handle_sign(void) {
  const bip377_sign *req = &ctx.request->body.sign;
  for (size_t i = 0; i < req->descriptors.len; i++) {
    if (!sign_descriptor_ok(&req->descriptors.ptr[i]))
      return;
    // A script several entries generate is reviewed under the named alias
    registry_prefer(req->descriptors.ptr[i].alias);
  }
  if (refuse_musig_request(req))
    return;
  scan_review_psbt(ctx.parent, req->psbt.ptr, req->psbt.len, ctx.return_cb,
                   return_from_signing_response, signed_psbt_cb, sign_failed_cb,
                   NULL);
}

/* The optional DESCRIPTOR names a descriptor whose musig() has our key at the
 * request's path as a participant. */
static bool prepare_descriptor_ok(const bip377_prepare_nonces *req) {
  const bip377_descriptor_body *body = req->descriptor->body;
  if (body && body->tag == BIP377_DESCRIPTOR_SP_KEYS) {
    show_descriptor_error(BIP377_RESPONSE_ERROR_UNSUPPORTED_DESCRIPTOR_FORM);
    return false;
  }
  // Our silent payment account holds no MuSig2 key
  if (registry_sp_alias_exists(req->descriptor->alias)) {
    show_error_response(BIP377_RESPONSE_ERROR_MALFORMED_REQUEST,
                        "Not a MuSig2 participant key of the descriptor");
    return false;
  }
  const registry_entry_t *entry = NULL;
  uint8_t error =
      resolve_descriptor(req->descriptor->alias, req->descriptor->body, &entry);
  if (error) {
    show_descriptor_error(error);
    return false;
  }
  if (!musig_psbt_is_participant_path(entry->desc, req->derivation_path.ptr,
                                      req->derivation_path.len)) {
    show_error_response(BIP377_RESPONSE_ERROR_MALFORMED_REQUEST,
                        "Not a MuSig2 participant key of the descriptor");
    return false;
  }
  return true;
}

static void show_issue_error(nonce_cache_result_t result) {
  switch (result) {
  case NONCE_CACHE_ERR_SESSION:
    show_error_response(BIP377_RESPONSE_ERROR_MUSIG_SESSION,
                        "Nonce session missing or mismatched");
    break;
  case NONCE_CACHE_ERR_INVALID:
    show_error_response(BIP377_RESPONSE_ERROR_MALFORMED_REQUEST,
                        "Invalid nonce request");
    break;
  case NONCE_CACHE_OK:
  case NONCE_CACHE_ERR_INTERNAL:
  default:
    show_error_response(BIP377_RESPONSE_ERROR_INTERNAL,
                        "Nonce issuance failed");
    break;
  }
}

static void handle_prepare_nonces(void) {
  const bip377_prepare_nonces *req = &ctx.request->body.prepare_nonces;
  if (req->descriptor && !prepare_descriptor_ok(req))
    return;
  bnc_issuance issuance = {
      .has_session_ref = req->has_session_ref,
      .inputs = req->max_inputs,
      .start = req->start,
      .end = req->has_end ? req->end : req->start,
  };
  memcpy(issuance.session_id, req->session_id, sizeof(issuance.session_id));
  memcpy(issuance.session_ref, req->session_ref, sizeof(issuance.session_ref));

  /* The codec rejects an empty input count and a reversed range */
  size_t count = (size_t)(issuance.end - issuance.start) + 1;
  if (count > SIZE_MAX / sizeof(bip377_pub_nonce) / issuance.inputs) {
    show_error_response(BIP377_RESPONSE_ERROR_MALFORMED_REQUEST,
                        "Too many nonces");
    return;
  }
  count *= issuance.inputs;
  bip377_pub_nonce *nonces = calloc(count, sizeof(*nonces));
  if (!nonces) {
    show_error_response(BIP377_RESPONSE_ERROR_INTERNAL, "Out of memory");
    return;
  }
  nonce_cache_issued_t issued;
  nonce_cache_result_t result =
      nonce_cache_issue(&issuance, !req->has_session_id,
                        req->derivation_path.ptr, req->derivation_path.len,
                        (uint8_t *)nonces, count * sizeof(*nonces), &issued);
  if (result != NONCE_CACHE_OK) {
    free(nonces);
    show_issue_error(result);
    return;
  }

  bip377_response response;
  fill_response_header(&response);
  bip377_nonces_prepared *prepared = &response.body.nonces_prepared;
  prepared->has_session = issued.new_session;
  memcpy(prepared->session_id, issued.session_id, sizeof(prepared->session_id));
  memcpy(prepared->session_ref, issued.session_ref,
         sizeof(prepared->session_ref));
  prepared->nonces.ptr = nonces;
  prepared->nonces.len = count;
  show_response(&response);
  free(nonces);
}

static void unregister_confirm_cb(bool confirmed, void *user_data) {
  (void)user_data;
  if (!confirmed) {
    show_error_response(BIP377_RESPONSE_ERROR_USER_DECLINED, "Declined");
    return;
  }
  const char *alias = ctx.request->body.unregister_descriptor.descriptor_alias;
  if (!registry_unregister(alias)) {
    show_error_response(BIP377_RESPONSE_ERROR_INTERNAL,
                        "Removing the registration failed");
    return;
  }
  bip377_response response;
  fill_response_header(&response);
  response.body.unregistered.descriptor_alias = alias;
  show_response(&response);
}

// Our silent payment account under `alias`: our fingerprint, our spend key
// and whether its scan key is not ours
static void confirm_sp_unregister(const char *alias) {
  char fingerprint[9];
  uint32_t spend_path[SP_PATH_DEPTH];
  char spend[64];
  sp_account_key_path(wallet_is_testnet(), SP_SPEND_BRANCH, spend_path);
  if (!key_get_fingerprint_hex(fingerprint) ||
      !bip32_path_format(spend_path, SP_PATH_DEPTH, spend, sizeof(spend))) {
    show_error_response(BIP377_RESPONSE_ERROR_INTERNAL, "Key failed");
    return;
  }
  char msg[192];
  snprintf(msg, sizeof(msg),
           "Unregister silent payment keys?\n\nAlias: %s\nFingerprint: "
           "%s\nSpend key: %s%s",
           alias, fingerprint, spend,
           registry_sp_alias_scan_key(alias)
               ? "\nScan key: external, not this device's"
               : "");
  dialog_show_danger_confirm(msg, unregister_confirm_cb, NULL,
                             DIALOG_STYLE_OVERLAY);
}

// The user confirms the alias and what it names before it is removed
static void handle_unregister(void) {
  const char *alias = ctx.request->body.unregister_descriptor.descriptor_alias;
  const registry_entry_t *entry = registry_find_by_id(alias);
  if (entry) {
    if (!descriptor_loader_confirm_unregister(entry, unregister_confirm_cb))
      show_error_response(BIP377_RESPONSE_ERROR_INTERNAL,
                          "Descriptor review failed");
  } else if (registry_sp_alias_exists(alias)) {
    confirm_sp_unregister(alias);
  } else {
    show_descriptor_error(BIP377_RESPONSE_ERROR_UNKNOWN_DESCRIPTOR_ALIAS);
  }
}

static void show_shrincs_issue_progress(void) {
  char msg[48];
  snprintf(msg, sizeof(msg), "Generating key %" PRIu32 " of %" PRIu32 "...",
           issuance.done + 1, issuance.count);
  if (issuance.progress)
    lv_obj_del(issuance.progress);
  issuance.progress =
      dialog_show_progress("SHRINCS keys", msg, DIALOG_STYLE_OVERLAY);
}

static void shrincs_issue_step_cb(lv_timer_t *timer) {
  (void)timer;
  const bip377_issue_shrincs_keys *req = &ctx.request->body.issue_shrincs_keys;
  if (!shrincs_issue_key(req->derivation_path.ptr, req->derivation_path.len,
                         req->leg, req->start + issuance.done,
                         issuance.keys[issuance.done].bytes)) {
    end_shrincs_issuance();
    show_error_response(BIP377_RESPONSE_ERROR_INTERNAL,
                        "SHRINCS key generation failed");
    return;
  }
  if (++issuance.done < issuance.count) {
    show_shrincs_issue_progress();
    ui_oneshot_start(&issuance.next, shrincs_issue_step_cb, 50);
    return;
  }
  bip377_response response;
  fill_response_header(&response);
  response.body.shrincs_keys_issued.keys.ptr = issuance.keys;
  response.body.shrincs_keys_issued.keys.len = issuance.count;
  lv_obj_del(issuance.progress);
  issuance.progress = NULL;
  show_response(&response);
  end_shrincs_issuance();
}

static void shrincs_issue_confirm_cb(bool confirmed, void *user_data) {
  (void)user_data;
  if (!confirmed) {
    show_error_response(BIP377_RESPONSE_ERROR_USER_DECLINED, "Declined");
    return;
  }
  const bip377_issue_shrincs_keys *req = &ctx.request->body.issue_shrincs_keys;
  end_shrincs_issuance();
  issuance.count = shrincs_issue_count(req->start, req->has_end, req->end);
  issuance.keys = calloc(issuance.count, sizeof(*issuance.keys));
  if (!issuance.keys) {
    show_error_response(BIP377_RESPONSE_ERROR_INTERNAL, "Out of memory");
    return;
  }
  show_shrincs_issue_progress();
  ui_oneshot_start(&issuance.next, shrincs_issue_step_cb, 50);
}

#define NOT_SHRINCS_KEY_MESSAGE "Not a SHRINCS key of the descriptor"

/* The alias of the descriptor that holds the request's key origin and leg: the
 * request's DESCRIPTOR, else a registered one. NULL once refused. */
static const char *
shrincs_issue_descriptor(const bip377_issue_shrincs_keys *req) {
  const bip377_path *path = &req->derivation_path;
  if (!req->descriptor) {
    for (size_t i = 0; i < registry_count(); i++) {
      const registry_entry_t *entry = registry_get(i);
      if (shrincs_issue_names_leg(entry->desc, path->ptr, path->len, req->leg))
        return entry->id;
    }
    show_error_response(BIP377_RESPONSE_ERROR_MALFORMED_REQUEST,
                        "No registered descriptor holds this SHRINCS key");
    return NULL;
  }
  const bip377_descriptor_body *body = req->descriptor->body;
  if (body && body->tag == BIP377_DESCRIPTOR_SP_KEYS) {
    show_descriptor_error(BIP377_RESPONSE_ERROR_UNSUPPORTED_DESCRIPTOR_FORM);
    return NULL;
  }
  // Our silent payment account holds no SHRINCS key
  if (registry_sp_alias_exists(req->descriptor->alias)) {
    show_error_response(BIP377_RESPONSE_ERROR_MALFORMED_REQUEST,
                        NOT_SHRINCS_KEY_MESSAGE);
    return NULL;
  }
  const registry_entry_t *entry = NULL;
  uint8_t error = resolve_descriptor(req->descriptor->alias, body, &entry);
  if (error) {
    show_descriptor_error(error);
    return NULL;
  }
  if (!shrincs_issue_names_leg(entry->desc, path->ptr, path->len, req->leg)) {
    show_error_response(BIP377_RESPONSE_ERROR_MALFORMED_REQUEST,
                        NOT_SHRINCS_KEY_MESSAGE);
    return NULL;
  }
  return entry->id;
}

static void handle_issue_shrincs_keys(void) {
  const bip377_issue_shrincs_keys *req = &ctx.request->body.issue_shrincs_keys;
  const bip377_path *path = &req->derivation_path;
  char path_text[96];
  if (!shrincs_issue_path_ok(path->ptr, path->len, wallet_is_testnet()) ||
      !bip32_path_format(path->ptr, path->len, path_text, sizeof(path_text))) {
    show_error_response(BIP377_RESPONSE_ERROR_UNSUPPORTED_OPERATION,
                        "SHRINCS key path not supported");
    return;
  }
  const char *alias = shrincs_issue_descriptor(req);
  if (!alias)
    return;
  uint32_t count = shrincs_issue_count(req->start, req->has_end, req->end);
  if (count == 0) {
    show_error_response(BIP377_RESPONSE_ERROR_MALFORMED_REQUEST,
                        "Hardened child index");
    return;
  }
  char msg[256];
  snprintf(msg, sizeof(msg),
           "Export %" PRIu32 " SHRINCS public key(s)?\n\nDescriptor: %s\n"
           "Path: %s\nLeg: %" PRIu32 "\nIndexes: %" PRIu32 "-%" PRIu32,
           count, alias, path_text, req->leg, req->start,
           req->start + count - 1);
  dialog_show_confirm(msg, shrincs_issue_confirm_cb, NULL,
                      DIALOG_STYLE_OVERLAY);
}

static void dispatch_request(void) {
  switch (ctx.request->message_type) {
  case BIP377_MESSAGE_GET_INFO:
    handle_get_info();
    break;
  case BIP377_MESSAGE_GET_KEYS:
    handle_get_keys();
    break;
  case BIP377_MESSAGE_REGISTER_DESCRIPTOR:
    handle_register();
    break;
  case BIP377_MESSAGE_ADDRESS_VERIFICATION:
    handle_verify();
    break;
  case BIP377_MESSAGE_SIGNING:
    handle_sign();
    break;
  case BIP377_MESSAGE_NONCE_PREPARATION:
    handle_prepare_nonces();
    break;
  case BIP377_MESSAGE_UNREGISTER_DESCRIPTOR:
    handle_unregister();
    break;
  case BIP377_MESSAGE_SHRINCS_KEY_ISSUANCE:
    if (bip_flow_takes_request(BIP377_MESSAGE_SHRINCS_KEY_ISSUANCE,
                               bip_flow_capabilities(key_is_loaded())))
      handle_issue_shrincs_keys();
    else
      show_error_response(BIP377_RESPONSE_ERROR_UNSUPPORTED_OPERATION,
                          UNADVERTISED_MESSAGE);
    break;
  default:
    show_error_response(BIP377_RESPONSE_ERROR_UNSUPPORTED_OPERATION,
                        "Unsupported request");
    break;
  }
}

void bip_flow_start(lv_obj_t *parent, const uint8_t *data, size_t len,
                    void (*return_cb)(void)) {
  ctx.parent = parent;
  ctx.return_cb = return_cb;
  cleanup_request();
  clear_pending_verify();
  if (!bip377_request_header(data, len, &ctx.header)) {
    show_error_response(BIP377_RESPONSE_ERROR_MALFORMED_REQUEST,
                        "Unreadable request");
    return;
  }
  size_t mem_len = 0;
  int rc = bip377_request_decode(data, len, NULL, 0, &mem_len, NULL);
  if (rc != BIP377_OK) {
    show_error_response(bip_flow_decode_error(&ctx.header, rc),
                        bip377_strerror(rc));
    return;
  }
  if (mem_len > BIP_FLOW_MAX_REQUEST_MEM ||
      !(ctx.request_mem = malloc(mem_len)) ||
      bip377_request_decode(data, len, ctx.request_mem, mem_len, NULL,
                            &ctx.request) != BIP377_OK) {
    cleanup_request();
    show_error_response(BIP377_RESPONSE_ERROR_INTERNAL, "Request too large");
    return;
  }
  dispatch_request();
}
