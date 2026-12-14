#ifndef BIP_FLOW_H
#define BIP_FLOW_H

#include <lvgl.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "../../core/descriptor_validator.h"
#include <bip377.h>
#include <wally_core.h>
#include <wally_descriptor.h>
#include <wally_map.h>

// What Kern advertises: P2MR always, SHRINCS while a mnemonic is loaded, its
// BIP-39 seed holding the SHRINCS keys
static inline uint32_t bip_flow_capabilities(bool mnemonic_loaded) {
  uint32_t capabilities =
      BIP377_CAPABILITY_BIP380_DESCRIPTORS |
      BIP377_CAPABILITY_BIP388_WALLET_POLICIES |
      BIP377_CAPABILITY_MINISCRIPT_SEGWIT_V0 |
      BIP377_CAPABILITY_MINISCRIPT_TAPROOT |
      BIP377_CAPABILITY_SILENT_PAYMENT_SENDS |
      BIP377_CAPABILITY_SILENT_PAYMENT_ACCOUNTS |
      BIP377_CAPABILITY_UNREGISTER_DESCRIPTOR | BIP377_CAPABILITY_MUSIG2 |
      BIP377_CAPABILITY_NONCE_CACHE | BIP377_CAPABILITY_P2MR;
  return mnemonic_loaded ? capabilities | BIP377_CAPABILITY_SHRINCS
                         : capabilities;
}

// Whether a descriptor of libwally `features` needs a capability missing from
// `capabilities`, and gets ERROR 0x0E: P2MR for an mr() descriptor, SHRINCS
// too for a SHRINCS key
static inline bool bip_flow_needs_unadvertised(uint32_t features,
                                               uint32_t capabilities) {
  uint32_t needed = 0;
  if (features & WALLY_MS_IS_P2MR)
    needed |= BIP377_CAPABILITY_P2MR;
  if (features & WALLY_MS_IS_SHRINCS)
    needed |= BIP377_CAPABILITY_P2MR | BIP377_CAPABILITY_SHRINCS;
  return (needed & ~capabilities) != 0;
}

// Whether a request of `message_type` is taken under `capabilities`: SHRINCS
// Key Issuance needs P2MR and SHRINCS
static inline bool bip_flow_takes_request(uint8_t message_type,
                                          uint32_t capabilities) {
  return message_type != BIP377_MESSAGE_SHRINCS_KEY_ISSUANCE ||
         !bip_flow_needs_unadvertised(WALLY_MS_IS_SHRINCS, capabilities);
}

// A PSBT_IN_SHRINCS_SIG item of input `input_index`, key 0x26 || SHRINCS key
// || leaf hash, as a SIG_KIND 0x08 entry whose signature points into the
// item's value
static inline bool bip_flow_shrincs_entry(uint32_t input_index,
                                          const struct wally_map_item *item,
                                          bip377_signature *sig_out) {
  if (!item->key ||
      item->key_len != 1 + BIP377_SHRINCS_KEY_LEN + BIP377_TAP_LEAF_HASH_LEN ||
      item->key[0] != 0x26 || !item->value || !item->value_len)
    return false;
  memset(sig_out, 0, sizeof(*sig_out));
  sig_out->input_index = input_index;
  sig_out->kind = BIP377_SIGNATURE_SHRINCS;
  memcpy(sig_out->value.shrincs.key, item->key + 1, BIP377_SHRINCS_KEY_LEN);
  memcpy(sig_out->value.shrincs.tap_leaf_hash,
         item->key + 1 + BIP377_SHRINCS_KEY_LEN, BIP377_TAP_LEAF_HASH_LEN);
  sig_out->value.shrincs.signature.ptr = item->value;
  sig_out->value.shrincs.signature.len = item->value_len;
  return true;
}

// The error a request that fails to decode with `status` answers with:
// version 0 is reserved, any other one parses as the version Kern knows, where
// a FORM the codec does not know is one Kern cannot take
static inline uint8_t bip_flow_decode_error(const bip377_header *header,
                                            int status) {
  if (header->version == 0)
    return BIP377_RESPONSE_ERROR_UNSUPPORTED_VERSION;
  return status == BIP377_ERR_UNKNOWN_DESCRIPTOR_FORM
             ? BIP377_RESPONSE_ERROR_UNSUPPORTED_DESCRIPTOR_FORM
             : BIP377_RESPONSE_ERROR_MALFORMED_REQUEST;
}

// What a registration request finds under its alias
typedef enum {
  BIP_FLOW_ALIAS_FREE,       // nothing: register
  BIP_FLOW_ALIAS_SESSION,    // this session's entry for the same descriptor:
                             // register it again, which stores it
  BIP_FLOW_ALIAS_REGISTERED, // a stored registration of the same descriptor or
                             // account: answer that it is registered
  BIP_FLOW_ALIAS_TAKEN,      // another descriptor or account: already
                             // registered
} bip_flow_alias_state_t;

// The state of an alias holding a registration, stored or this session's,
// when the request registers the descriptor or account it holds (`same`)
// or another one. BIP-377 refuses an alias only when it holds another.
static inline bip_flow_alias_state_t
bip_flow_alias_state(bool held, bool stored, bool same) {
  if (!held)
    return BIP_FLOW_ALIAS_FREE;
  if (!same)
    return BIP_FLOW_ALIAS_TAKEN;
  return stored ? BIP_FLOW_ALIAS_REGISTERED : BIP_FLOW_ALIAS_SESSION;
}

bool bip_flow_can_handle(const uint8_t *data, size_t len);
// The error a failed registration answers with
static inline uint8_t
bip_flow_register_error(descriptor_validation_result_t result) {
  switch (result) {
  case VALIDATION_USER_DECLINED:
    return BIP377_RESPONSE_ERROR_USER_DECLINED;
  case VALIDATION_NETWORK_MISMATCH:
    return BIP377_RESPONSE_ERROR_NETWORK_MISMATCH;
  case VALIDATION_INTERNAL_ERROR:
  case VALIDATION_STORE_FAILED:
    return BIP377_RESPONSE_ERROR_INTERNAL;
  default:
    return BIP377_RESPONSE_ERROR_DESCRIPTOR_REGISTRATION_FAILED;
  }
}

void bip_flow_start(lv_obj_t *parent, const uint8_t *data, size_t len,
                    void (*return_cb)(void));

#endif /* BIP_FLOW_H */
