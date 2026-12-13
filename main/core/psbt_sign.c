#include "bip32_path.h"
#include "key.h"
#include "musig_psbt.h"
#include "p2mr_psbt.h"
#include "psbt.h"
#include "sp_psbt.h"
#include <esp_log.h>
#include <stdlib.h>
#include <string.h>
#include <wally_bip32.h>
#include <wally_core.h>
#include <wally_crypto.h>
#include <wally_map.h>
#include <wally_psbt_members.h>
#include <wally_script.h>

static const char *TAG = "PSBT";

/* PSBT_IN_MUSIG2_PUB_NONCE and PSBT_IN_MUSIG2_PARTIAL_SIG entries of input
 * `i`. */
static size_t input_musig_count(const struct wally_psbt *psbt, size_t i) {
  return psbt->inputs[i].musig2_pubnonces.num_items +
         psbt->inputs[i].musig2_partial_sigs.num_items;
}

/* Every place libwally can park a signature for one input: the ECDSA map, the
 * taproot key-path field, the taproot script-path leaf map, and the MuSig2
 * public nonce and partial signature maps. Counted before and after each
 * signing call so `signed_ok` reflects signatures that actually landed, not
 * calls that merely returned WALLY_OK. */
static bool tap_key_sig_present(const struct wally_psbt *psbt, size_t i) {
  size_t n = 0;
  return wally_psbt_get_input_taproot_signature_len(psbt, i, &n) == WALLY_OK &&
         n;
}

static size_t input_signature_count(const struct wally_psbt *psbt, size_t i) {
  size_t count = 0;
  size_t n = 0;

  if (wally_psbt_get_input_signatures_size(psbt, i, &n) == WALLY_OK)
    count += n;
  if (tap_key_sig_present(psbt, i))
    count++;
  count += psbt->inputs[i].taproot_leaf_signatures.num_items;
  count += input_musig_count(psbt, i);
  count += p2mr_psbt_shrincs_sig_count(psbt, i);

  return count;
}

/* How one input classified, whether the policy refused it, and -- for a
 * refused input -- the signature state to hand back exactly as it arrived.
 *
 * wally_psbt_sign() walks every input in the PSBT and signs any whose keypath
 * map names the public key it was handed, so classifying an input per-loop
 * does not by itself decide what gets signed. An input we refused -- including
 * one classified EXTERNAL because its fingerprint is wrong -- still picks up a
 * signature if it lists a key used elsewhere in the same transaction. Signing
 * a whole PSBT cannot enforce a per-input gate, so snapshot before and restore
 * after. */
typedef struct {
  input_ownership_t owner;
  bool denied;      /* policy refused this input */
  bool tracked;     /* a snapshot was taken (denied and it names some key) */
  bool attempted;   /* policy cleared it and a signing key was derived */
  bool sighash_set; /* set_sighash_all gave it SIGHASH_ALL for the pass */
  /* Signature count before the pass began. One wally_psbt_sign() call signs
   * every input naming the key it was given, so an input can already be
   * signed by the time its own turn comes round -- two inputs on one address
   * are the common case. Only a baseline taken before any signing can tell
   * "already signed by us" from "never signed". */
  size_t sig_baseline;
  /* input_musig_count before the pass */
  size_t musig_baseline;
  size_t sig_count;
  struct wally_map signatures;
  struct wally_map leaf_signatures;
  struct wally_map fields;
  /* A P2MR input signed here: libwally never signs it, its ECDSA map as it
   * arrived is put back after libwally's pass */
  bool p2mr;
  bool p2mr_tracked;
  struct wally_map p2mr_ecdsa;
  /* a SHRINCS signature of this input failed */
  bool p2mr_failed;
  /* Every key this input was signed with, for the completeness check. */
  unsigned char signing_pubkeys[REGISTRY_MAX_OWN_KEYS][EC_PUBLIC_KEY_LEN];
  size_t num_signing_pubkeys;
} input_plan_t;

/* BIP375: beside silent payment outputs an input naming no sighash type is
 * signed with SIGHASH_ALL, not taproot's SIGHASH_DEFAULT. Only the inputs we
 * sign get the field, for the signing pass only: psbt_sign removes it after,
 * but from inputs given a MuSig2 nonce or partial signature. */
static bool set_sighash_all(struct wally_psbt *psbt, input_plan_t *plan,
                            size_t num_inputs) {
  for (size_t i = 0; i < num_inputs; i++) {
    if (plan[i].denied || psbt->inputs[i].sighash)
      continue;
    if (wally_psbt_set_input_sighash(psbt, i, WALLY_SIGHASH_ALL) != WALLY_OK)
      return false;
    plan[i].sighash_set = true;
  }
  return true;
}

/* Safe on an untouched plan, and safe twice, so every exit can run it over
 * the whole array without tracking how far the classify loop got. */
static void release_input_state(input_plan_t *plan) {
  wally_map_clear(&plan->signatures);
  wally_map_clear(&plan->leaf_signatures);
  wally_map_clear(&plan->fields);
  wally_map_clear(&plan->p2mr_ecdsa);
  plan->tracked = false;
  plan->p2mr_tracked = false;
}

static bool capture_input_state(const struct wally_psbt *psbt, size_t i,
                                input_plan_t *plan) {
  const struct wally_psbt_input *inp = &psbt->inputs[i];

  /* With no derivation info there is no public key for libwally to match on,
   * so the input cannot pick up a signature and needs no snapshot. */
  if (!inp->keypaths.num_items && !inp->taproot_leaf_paths.num_items)
    return true;

  if (wally_map_assign(&plan->signatures, &inp->signatures) != WALLY_OK ||
      wally_map_assign(&plan->leaf_signatures, &inp->taproot_leaf_signatures) !=
          WALLY_OK ||
      wally_map_assign(&plan->fields, &inp->psbt_fields) != WALLY_OK) {
    release_input_state(plan);
    return false;
  }

  plan->sig_count = input_signature_count(psbt, i);
  plan->tracked = true;
  return true;
}

/* Puts the snapshot back by exchanging the maps, which allocates nothing: a
 * copy back could fail for want of memory and leave our signature in place.
 * The snapshot was copied without the live map's verifier, so it takes it. */
static void swap_back(struct wally_map *live, struct wally_map *saved) {
  saved->verify_fn = live->verify_fn;
  struct wally_map tmp = *live;
  *live = *saved;
  *saved = tmp;
}

static bool capture_p2mr_ecdsa(const struct wally_psbt *psbt, size_t i,
                               input_plan_t *plan) {
  plan->p2mr_tracked =
      wally_map_assign(&plan->p2mr_ecdsa, &psbt->inputs[i].signatures) ==
      WALLY_OK;
  return plan->p2mr_tracked;
}

/* What libwally's pass added to a P2MR input, from a key it lists in
 * PSBT_IN_BIP32_DERIVATION, is no signature of P2MR: dropped. */
static void restore_p2mr_ecdsa(struct wally_psbt *psbt, size_t i,
                               input_plan_t *plan, size_t *blocked) {
  if (!plan->p2mr_tracked)
    return;
  struct wally_psbt_input *inp = &psbt->inputs[i];
  if (inp->signatures.num_items != plan->p2mr_ecdsa.num_items) {
    ESP_LOGW(TAG, "Discarding ECDSA signature added to P2MR input %zu", i);
    (*blocked)++;
  }
  swap_back(&inp->signatures, &plan->p2mr_ecdsa);
  wally_map_clear(&plan->p2mr_ecdsa);
  plan->p2mr_tracked = false;
}

static void restore_input_state(struct wally_psbt *psbt, size_t i,
                                input_plan_t *plan,
                                psbt_sign_result_t *result) {
  if (!plan->tracked)
    return;

  if (input_signature_count(psbt, i) != plan->sig_count) {
    ESP_LOGW(TAG, "Discarding signature added to policy-denied input %zu", i);
    if (result)
      result->blocked++;
  }

  struct wally_psbt_input *inp = &psbt->inputs[i];
  swap_back(&inp->signatures, &plan->signatures);
  swap_back(&inp->taproot_leaf_signatures, &plan->leaf_signatures);
  swap_back(&inp->psbt_fields, &plan->fields);
  release_input_state(plan); /* frees what signing added */
}

typedef struct {
  uint32_t path[MAX_KEYPATH_TOTAL_DEPTH];
  size_t len;
} signing_path_t;

static bool add_signing_path(signing_path_t *paths, size_t *count,
                             const uint32_t *path, size_t len) {
  if (*count >= REGISTRY_MAX_OWN_KEYS || len > MAX_KEYPATH_TOTAL_DEPTH)
    return false;
  for (size_t i = 0; i < *count; i++)
    if (paths[i].len == len &&
        memcmp(paths[i].path, path, len * sizeof(uint32_t)) == 0)
      return false;
  memcpy(paths[*count].path, path, len * sizeof(uint32_t));
  paths[*count].len = len;
  (*count)++;
  return true;
}

/* The keys to sign an input with. A registry claim proves every own key of
 * its descriptor at the claim's (multi_index, child_num), not only the one
 * whose keypath matched: when one seed holds keys in two multipath groups
 * (a primary <0;1> and a recovery <2;3> path), both are in the script. Keys
 * the PSBT merely lists are never signed with. */
static size_t input_signing_paths(const input_ownership_t *own,
                                  signing_path_t *paths) {
  size_t count = 0;
  if (own->ownership != PSBT_OWNERSHIP_OWNED_SAFE) {
    /* OWNED_UNSAFE / EXPECTED_OWNED: the policy already vetted the raw path
     * supplied in the PSBT. */
    uint32_t raw[MAX_KEYPATH_TOTAL_DEPTH];
    size_t len = 0;
    if (bip32_path_from_keypath(own->raw_keypath, own->raw_keypath_len, raw,
                                &len, MAX_KEYPATH_TOTAL_DEPTH))
      add_signing_path(paths, &count, raw, len);
    return count;
  }

  /* A CLAIM_MUSIG names no key of its own: its participant keys are signed
   * by musig_psbt.c, and only the descriptor's other own keys here. */
  if (own->claim.kind != CLAIM_MUSIG)
    add_signing_path(paths, &count, own->claim.derived_path,
                     own->claim.derived_path_len);
  if ((own->claim.kind != CLAIM_REGISTRY && own->claim.kind != CLAIM_MUSIG) ||
      !own->claim.registry.entry)
    return count;
  const registry_entry_t *e = own->claim.registry.entry;
  for (size_t k = 0; k < e->num_own_keys; k++) {
    uint32_t path[MAX_KEYPATH_TOTAL_DEPTH];
    size_t len = 0;
    if (registry_own_key_path(&e->own_keys[k], own->claim.registry.multi_index,
                              own->claim.registry.child_num, path, &len))
      add_signing_path(paths, &count, path, len);
  }
  return count;
}

static bool map_has_key(const struct wally_map *map, const unsigned char *key,
                        size_t key_len) {
  size_t idx = 0;
  return wally_map_find(map, key, key_len, &idx) == WALLY_OK && idx != 0;
}

static bool leaf_signed_by(const struct wally_psbt_input *inp,
                           const unsigned char *xonly) {
  const struct wally_map *sigs = &inp->taproot_leaf_signatures;
  for (size_t i = 0; i < sigs->num_items; i++)
    if (sigs->items[i].key_len > EC_XONLY_PUBLIC_KEY_LEN &&
        memcmp(sigs->items[i].key, xonly, EC_XONLY_PUBLIC_KEY_LEN) == 0)
      return true;
  return false;
}

/* Whether every key this input was signed with that the PSBT also lists for
 * it now has a signature there. A listed key left unsigned means part of the
 * policy, a second multipath group say, could not be signed. */
static bool input_signed_by_listed_keys(const struct wally_psbt *psbt, size_t i,
                                        const input_plan_t *plan) {
  const struct wally_psbt_input *inp = &psbt->inputs[i];
  unsigned char internal[EC_XONLY_PUBLIC_KEY_LEN];
  size_t internal_len = 0;
  bool has_internal =
      wally_psbt_get_input_taproot_internal_key(
          psbt, i, internal, sizeof(internal), &internal_len) == WALLY_OK &&
      internal_len == sizeof(internal);
  for (size_t k = 0; k < plan->num_signing_pubkeys; k++) {
    const unsigned char *pub = plan->signing_pubkeys[k];
    const unsigned char *xonly = pub + 1;
    if (map_has_key(&inp->keypaths, pub, EC_PUBLIC_KEY_LEN) &&
        !map_has_key(&inp->signatures, pub, EC_PUBLIC_KEY_LEN))
      return false;
    if (map_has_key(&inp->taproot_leaf_paths, xonly, EC_XONLY_PUBLIC_KEY_LEN) &&
        !leaf_signed_by(inp, xonly) &&
        !(has_internal && memcmp(internal, xonly, sizeof(internal)) == 0 &&
          tap_key_sig_present(psbt, i)))
      return false;
  }
  return true;
}

/* True when `policy` clears this input for signing. */
static bool input_is_signable(const struct wally_psbt *psbt, size_t i,
                              psbt_ownership_t ownership,
                              psbt_sign_policy_t policy) {
  if (ownership == PSBT_OWNERSHIP_EXTERNAL)
    return false;

  /* libwally honours whatever sighash byte the PSBT declares. Under anything
   * but ALL/DEFAULT the signature outlives the transaction that was reviewed,
   * so refuse here as well as in the UI gate. */
  size_t sighash = 0;
  if (wally_psbt_get_input_sighash(psbt, i, &sighash) != WALLY_OK)
    sighash = 0;
  if (!psbt_sighash_is_supported((uint32_t)sighash)) {
    ESP_LOGW(TAG, "Skipping input %zu: unsupported sighash 0x%02x", i,
             (unsigned)sighash);
    return false;
  }

  /* A witness_utxo that contradicts the verified previous transaction beside
   * it carries an amount the review never showed. libwally refuses it only by
   * aborting the signing pass there, and signs a taproot script path from it
   * regardless, so it is refused here as well as in the UI gate. */
  if (psbt_get_input_amount(psbt, i).status == PSBT_AMOUNT_INVALID) {
    ESP_LOGW(TAG, "Skipping input %zu: utxo data contradicts the prevout", i);
    return false;
  }

  /* A P2MR input is signed only once its descriptor resolves to it */
  if (p2mr_input_is_p2mr(psbt, i) && ownership != PSBT_OWNERSHIP_OWNED_SAFE) {
    ESP_LOGW(TAG, "Skipping P2MR input %zu: not proven ours", i);
    return false;
  }
  if (ownership == PSBT_OWNERSHIP_OWNED_UNSAFE && !policy.allow_unsafe) {
    ESP_LOGW(TAG, "Skipping input %zu: OWNED_UNSAFE without permissive policy",
             i);
    return false;
  }
  if (ownership == PSBT_OWNERSHIP_EXPECTED_OWNED &&
      !policy.allow_expected_owned) {
    ESP_LOGW(TAG,
             "Skipping input %zu: EXPECTED_OWNED without expected-owned policy",
             i);
    return false;
  }
  return true;
}

/* A path derives exactly one key, so two PSBT_IN_TAP_BIP32_DERIVATION entries
 * naming it under our fingerprint name two different keys for one private
 * key. Signing either would be picking for an attacker, so such an input
 * refuses the whole PSBT before anything is signed. */
static bool input_lists_path_twice(const struct wally_psbt *psbt, size_t i,
                                   const unsigned char *our_fp) {
  const struct wally_map *paths = &psbt->inputs[i].taproot_leaf_paths;
  for (size_t j = 0; j < paths->num_items; j++) {
    const struct wally_map_item *item = &paths->items[j];
    if (item->value_len < BIP32_KEY_FINGERPRINT_LEN ||
        memcmp(item->value, our_fp, BIP32_KEY_FINGERPRINT_LEN) != 0)
      continue;
    for (size_t k = j + 1; k < paths->num_items; k++)
      if (paths->items[k].value_len == item->value_len &&
          memcmp(paths->items[k].value, item->value, item->value_len) == 0)
        return true;
  }
  return false;
}

/* BIP-370 signer rules: a signature under ALL, the only sighash signed, pins
 * the input and output sets. libwally's signer clears both tx-modifiable flags
 * for each signature it stores, but a MuSig2 partial signature is stored
 * beside it, so they are cleared here. */
static void pin_after_partial_sigs(struct wally_psbt *psbt) {
  size_t version = 0, flags = 0;
  if (wally_psbt_get_version(psbt, &version) != WALLY_OK ||
      version != WALLY_PSBT_VERSION_2 ||
      wally_psbt_get_tx_modifiable_flags(psbt, &flags) != WALLY_OK)
    return;
  uint32_t pinned = (uint32_t)flags & ~(uint32_t)(WALLY_PSBT_TXMOD_INPUTS |
                                                  WALLY_PSBT_TXMOD_OUTPUTS);
  if (pinned != (uint32_t)flags &&
      wally_psbt_set_tx_modifiable_flags(psbt, pinned) != WALLY_OK)
    ESP_LOGW(TAG, "Failed to clear tx-modifiable flags after signing");
}

/* Our MuSig2 signatures on the inputs the policy cleared (musig_psbt.c). */
static bool plan_musig(const struct wally_psbt *psbt, const input_plan_t *plan,
                       size_t num_inputs, musig_plan_t *musig) {
  bool *signable = calloc(num_inputs, sizeof(*signable));
  if (!signable)
    return false;
  for (size_t i = 0; i < num_inputs; i++)
    signable[i] = !plan[i].denied;
  bool ok = musig_psbt_plan(psbt, signable, musig) == MUSIG_PSBT_OK;
  free(signable);
  return ok;
}

static size_t sign_musig_inputs(struct wally_psbt *psbt, input_plan_t *plan,
                                const musig_plan_t *musig) {
  size_t added = 0;
  for (size_t s = 0; s < musig->num_slots; s++)
    plan[musig->slots[s].input_index].attempted = true;
  if (musig_psbt_sign(psbt, musig, &added) != MUSIG_PSBT_OK)
    ESP_LOGE(TAG, "MuSig2 signing failed");
  return added;
}

struct psbt_sign_session {
  struct wally_psbt *psbt;
  input_plan_t *plan;
  size_t num_inputs;
  musig_plan_t musig;
  /* the transaction P2MR sighashes commit to */
  struct wally_tx *tx;
  p2mr_shrincs_job_t *jobs;
  size_t num_jobs;
  size_t next_job;
  size_t signatures_added;
  size_t musig_added;
  size_t p2mr_added;
  size_t blocked;
  bool round_one;
  /* refused or nothing to sign: finish adds nothing */
  bool idle;
};

/* A SHRINCS key under our fingerprint that is not ours names a key we would
 * sign with on a coordinator's word: the whole PSBT is refused. */
static bool p2mr_keys_are_ours(const struct wally_psbt *psbt, size_t i,
                               input_plan_t *plan) {
  if (!p2mr_input_is_p2mr(psbt, i))
    return true;
  plan->p2mr = true;
  p2mr_shrincs_job_t *jobs = NULL;
  size_t num_jobs = 0;
  bool ours = p2mr_psbt_plan_shrincs(psbt, i, &jobs, &num_jobs) !=
              P2MR_PSBT_ERR_NOT_OURS;
  free(jobs);
  return ours;
}

/* Classifies every input, then freezes the inputs we will not sign. False
 * refuses the PSBT, with nothing signed. */
static bool plan_inputs(psbt_sign_session_t *s, bool is_testnet,
                        psbt_sign_policy_t policy, bool *signable_any) {
  unsigned char our_fp[BIP32_KEY_FINGERPRINT_LEN];
  if (!key_get_fingerprint(our_fp)) {
    ESP_LOGE(TAG, "No key loaded");
    return false;
  }
  *signable_any = false;
  for (size_t i = 0; i < s->num_inputs; i++) {
    input_plan_t *plan = &s->plan[i];
    plan->owner = psbt_classify_input(s->psbt, i, is_testnet);
    if (input_is_signable(s->psbt, i, plan->owner.ownership, policy)) {
      /* Rejected here rather than in the signing loop, so a refusal hands
       * the PSBT back with nothing signed. */
      if (input_lists_path_twice(s->psbt, i, our_fp)) {
        ESP_LOGE(TAG, "Input %zu names two keys on one derivation path", i);
        return false;
      }
      *signable_any = true;
      plan->sig_baseline = input_signature_count(s->psbt, i);
      plan->musig_baseline = input_musig_count(s->psbt, i);
    } else {
      plan->denied = true;
      if (!capture_input_state(s->psbt, i, plan)) {
        ESP_LOGE(TAG, "Failed to snapshot denied input %zu; refusing to sign",
                 i);
        return false;
      }
    }
    if (!p2mr_keys_are_ours(s->psbt, i, plan)) {
      ESP_LOGE(TAG, "Input %zu names a SHRINCS key of ours that is not", i);
      return false;
    }
  }
  return true;
}

/* libwally's pass over the input's own keys. A P2MR input is left to
 * sign_p2mr_inputs. */
static void sign_input(psbt_sign_session_t *s, size_t i, bool is_testnet) {
  input_plan_t *plan = &s->plan[i];
  input_ownership_t ownership = plan->owner;

  /* A silent payment input signs with its tweaked key (sp_psbt.c) */
  if (ownership.claim.kind == CLAIM_SILENT_PAYMENT) {
    plan->attempted = true;
    if (sp_psbt_sign_input(s->psbt, i, is_testnet))
      s->signatures_added++;
    else
      ESP_LOGE(TAG, "Failed to sign silent payment input %zu", i);
    return;
  }
  if (plan->p2mr)
    return;

  signing_path_t paths[REGISTRY_MAX_OWN_KEYS];
  size_t num_paths = input_signing_paths(&ownership, paths);
  /* A musig() key of ours is signed by musig_psbt.c, so a MuSig2 input may
   * hold no other key of ours. */
  if (!num_paths && ownership.claim.kind != CLAIM_MUSIG)
    ESP_LOGE(TAG, "Invalid signing path for input %zu", i);

  struct ext_key *keys[REGISTRY_MAX_OWN_KEYS] = {0};
  for (size_t p = 0; p < num_paths; p++) {
    if (!key_get_signing_key(paths[p].path, paths[p].len, &keys[p])) {
      ESP_LOGE(TAG, "Failed to derive key %zu for input %zu", p, i);
      continue;
    }
    plan->attempted = true;
    memcpy(plan->signing_pubkeys[plan->num_signing_pubkeys++], keys[p]->pub_key,
           EC_PUBLIC_KEY_LEN);
  }

  for (size_t p = 0; p < num_paths; p++) {
    if (!keys[p])
      continue;
    /* With no chain code libwally matches the key by its public key, as
     * wally_psbt_sign does, without recomputing that public key. */
    memset(keys[p]->chain_code, 0, sizeof(keys[p]->chain_code));
    int ret = wally_psbt_sign_bip32(s->psbt, keys[p], EC_FLAG_GRIND_R);
    if (ret == WALLY_OK)
      s->signatures_added++;
    else
      ESP_LOGE(TAG, "Failed to sign input %zu: %d", i, ret);
  }
  for (size_t p = 0; p < num_paths; p++)
    bip32_key_free(keys[p]);
}

/* The secp256k1 leaf signatures of each P2MR input we sign, and the SHRINCS
 * signatures left to the steps. */
static void sign_p2mr_inputs(psbt_sign_session_t *s) {
  for (size_t i = 0; i < s->num_inputs; i++) {
    input_plan_t *plan = &s->plan[i];
    restore_p2mr_ecdsa(s->psbt, i, plan, &s->blocked);
    if (!plan->p2mr || plan->denied)
      continue;
    size_t added = 0;
    plan->attempted = true;
    if (!s->tx ||
        !p2mr_psbt_sign_keys(s->psbt, s->tx, i, &plan->owner.claim, &added) ||
        p2mr_psbt_plan_shrincs(s->psbt, i, &s->jobs, &s->num_jobs) !=
            P2MR_PSBT_OK) {
      ESP_LOGE(TAG, "Failed to sign P2MR input %zu", i);
      plan->p2mr_failed = true;
    }
    s->p2mr_added += added;
    s->signatures_added += added;
  }
}

psbt_sign_session_t *psbt_sign_begin(struct wally_psbt *psbt, bool is_testnet,
                                     psbt_sign_policy_t policy) {
  size_t num_inputs = 0;
  if (!psbt || wally_psbt_get_num_inputs(psbt, &num_inputs) != WALLY_OK ||
      !num_inputs) {
    ESP_LOGE(TAG, "Invalid PSBT");
    return NULL;
  }
  psbt_sign_session_t *s = calloc(1, sizeof(*s));
  if (s)
    s->plan = calloc(num_inputs, sizeof(*s->plan));
  if (!s || !s->plan) {
    ESP_LOGE(TAG, "Out of memory classifying %zu inputs", num_inputs);
    free(s);
    return NULL;
  }
  s->psbt = psbt;
  s->num_inputs = num_inputs;
  s->idle = true;

  bool signable_any = false;
  if (!plan_inputs(s, is_testnet, policy, &signable_any) || !signable_any)
    return s;

  if (sp_psbt_has_outputs(psbt) && !set_sighash_all(psbt, s->plan, num_inputs))
    return s;

  if (!plan_musig(psbt, s->plan, num_inputs, &s->musig)) {
    ESP_LOGE(TAG, "Invalid MuSig2 inputs; refusing to sign");
    return s;
  }
  s->idle = false;

  /* Cache shared sighash midstates so per-input signing is O(n), not O(n^2). */
  wally_psbt_signing_cache_enable(psbt, 0);

  /* Round 1 of MuSig2 answers with public nonces and no signature of any
   * kind. */
  s->round_one = s->musig.step == MUSIG_STEP_PUB_NONCES;
  if (!s->round_one) {
    for (size_t i = 0; i < num_inputs; i++)
      if (s->plan[i].p2mr && !s->plan[i].denied &&
          !capture_p2mr_ecdsa(psbt, i, &s->plan[i]))
        s->plan[i].denied = true;
    for (size_t i = 0; i < num_inputs; i++)
      if (!s->plan[i].denied)
        sign_input(s, i, is_testnet);
    s->tx = psbt_tx_alloc(psbt);
    sign_p2mr_inputs(s);
  }
  s->musig_added = sign_musig_inputs(psbt, s->plan, &s->musig);
  s->signatures_added += s->musig_added;
  return s;
}

size_t psbt_sign_pending(const psbt_sign_session_t *session) {
  return session ? session->num_jobs - session->next_job : 0;
}

size_t psbt_sign_shrincs_total(const psbt_sign_session_t *session) {
  return session ? session->num_jobs : 0;
}

void psbt_sign_step(psbt_sign_session_t *session) {
  if (!psbt_sign_pending(session))
    return;
  const p2mr_shrincs_job_t *job = &session->jobs[session->next_job++];
  if (p2mr_psbt_sign_shrincs(session->psbt, session->tx, job)) {
    session->signatures_added++;
    session->p2mr_added++;
  } else {
    ESP_LOGE(TAG, "Failed to sign input %zu with SHRINCS", job->input_index);
    session->plan[job->input_index].p2mr_failed = true;
  }
}

/* Tally against the final PSBT rather than per call: what matters is whether
 * an input we cleared ended the pass holding a new signature, by every key of
 * ours it lists. */
static void tally(const psbt_sign_session_t *s, psbt_sign_result_t *result) {
  for (size_t i = 0; i < s->num_inputs; i++) {
    const input_plan_t *plan = &s->plan[i];
    if (!plan->attempted)
      continue;
    result->attempted++;
    if (input_signature_count(s->psbt, i) <= plan->sig_baseline)
      continue;
    if (!plan->p2mr_failed && input_signed_by_listed_keys(s->psbt, i, plan))
      result->signed_ok++;
    else
      result->missing_keys++;
  }
}

size_t psbt_sign_finish(psbt_sign_session_t *session,
                        psbt_sign_result_t *result) {
  if (result)
    memset(result, 0, sizeof(*result));
  if (!session)
    return 0;
  psbt_sign_session_t *s = session;
  struct wally_psbt *psbt = s->psbt;

  if (!s->idle) {
    wally_psbt_signing_cache_disable(psbt);
    for (size_t i = 0; i < s->num_inputs; i++)
      restore_input_state(psbt, i, &s->plan[i], result);
    if (result) {
      result->blocked += s->blocked;
      tally(s, result);
    }
    /* A public nonce commits to nothing in the transaction, and libwally's
     * PSBT input setters pin nothing */
    if ((s->musig_added || s->p2mr_added) && !s->round_one)
      pin_after_partial_sigs(psbt);
  }

  size_t signatures_added = s->idle ? 0 : s->signatures_added;
  musig_plan_free(&s->musig);
  for (size_t i = 0; i < s->num_inputs; i++) {
    /* A full signature carries its SIGHASH_ALL byte; a MuSig2 nonce or
     * partial signature does not, so the aggregator needs the field. */
    if (s->plan[i].sighash_set &&
        input_musig_count(psbt, i) == s->plan[i].musig_baseline)
      wally_psbt_set_input_sighash(psbt, i, 0);
    release_input_state(&s->plan[i]);
  }
  wally_tx_free(s->tx);
  free(s->jobs);
  free(s->plan);
  free(s);
  return signatures_added;
}

size_t psbt_sign(struct wally_psbt *psbt, bool is_testnet,
                 psbt_sign_policy_t policy, psbt_sign_result_t *result) {
  psbt_sign_session_t *session = psbt_sign_begin(psbt, is_testnet, policy);
  while (psbt_sign_pending(session))
    psbt_sign_step(session);
  return psbt_sign_finish(session, result);
}

/* BIP-174 input field types. */
#define PSBT_IN_REDEEM_SCRIPT 0x04
#define PSBT_IN_WITNESS_SCRIPT 0x05

/* A key hash as miniscript's pk_h compiles it: OP_DUP OP_HASH160 <20 bytes>
 * OP_EQUALVERIFY. A match inside other pushed data only keeps key origins
 * that were not needed. */
static bool script_has_key_hash(const unsigned char *script, size_t len) {
  static const unsigned char prefix[] = {OP_DUP, OP_HASH160, HASH160_LEN};
  const size_t pattern_len = sizeof(prefix) + HASH160_LEN + 1;
  for (size_t i = 0; i + pattern_len <= len; i++)
    if (memcmp(script + i, prefix, sizeof(prefix)) == 0 &&
        script[i + pattern_len - 1] == OP_EQUALVERIFY)
      return true;
  return false;
}

static bool input_has_key_hash(const struct wally_psbt_input *in) {
  static const uint32_t script_fields[] = {PSBT_IN_REDEEM_SCRIPT,
                                           PSBT_IN_WITNESS_SCRIPT};
  for (size_t i = 0; i < sizeof(script_fields) / sizeof(script_fields[0]);
       i++) {
    const struct wally_map_item *script =
        wally_map_get_integer(&in->psbt_fields, script_fields[i]);
    if (script && script_has_key_hash(script->value, script->value_len))
      return true;
  }
  for (size_t i = 0; i < in->taproot_leaf_scripts.num_items; i++) {
    const struct wally_map_item *leaf = &in->taproot_leaf_scripts.items[i];
    if (script_has_key_hash(leaf->value, leaf->value_len))
      return true;
  }
  return false;
}

static bool is_p2mr_input_field(const struct wally_map_item *item) {
  return item->key_len && item->key[0] >= PSBT_IN_P2MR_LEAF_SCRIPT &&
         item->key[0] <= PSBT_IN_SHRINCS_SIG;
}

/* The unknown fields are trimmed but for PSBT_IN_P2MR_LEAF_SCRIPT,
 * PSBT_IN_SHRINCS_DERIVATION and PSBT_IN_SHRINCS_SIG, which finalizing a P2MR
 * input takes */
static bool trim_unknowns(struct wally_psbt *psbt) {
  struct wally_map *kept = calloc(psbt->num_inputs + 1, sizeof(*kept));
  bool ok = kept != NULL;
  for (size_t i = 0; ok && i < psbt->num_inputs; i++) {
    const struct wally_map *unknowns = &psbt->inputs[i].unknowns;
    for (size_t j = 0; ok && j < unknowns->num_items; j++)
      ok = !is_p2mr_input_field(&unknowns->items[j]) ||
           wally_map_add(&kept[i], unknowns->items[j].key,
                         unknowns->items[j].key_len, unknowns->items[j].value,
                         unknowns->items[j].value_len) == WALLY_OK;
  }
  ok = ok && sp_psbt_trim_unknowns(psbt);
  for (size_t i = 0; kept && i < psbt->num_inputs; i++) {
    for (size_t j = 0; ok && j < kept[i].num_items; j++)
      ok = wally_map_replace(&psbt->inputs[i].unknowns, kept[i].items[j].key,
                             kept[i].items[j].key_len, kept[i].items[j].value,
                             kept[i].items[j].value_len) == WALLY_OK;
    wally_map_clear(&kept[i]);
  }
  free(kept);
  return ok;
}

/* Trimmed in place of what only a signer needs and the coordinator still
 * holds: previous transactions, key origins, taproot internal keys, output
 * scripts and unknown fields but a P2MR input's leaves and SHRINCS fields. What
 * a finalizer needs stays, so the result finalizes on its own as well as
 * combined with the PSBT that was sent: a previous transaction that is the only
 * record of the script and amount an input spends, leaf scripts under a
 * script-path signature, and key origins beside a key hash, where a finalizer
 * finds the public key it stands for. The transaction stays in the version the
 * PSBT came in: a v2 PSBT carries it in its inputs and outputs, sequences and
 * required locktimes included, and its tx-modifiable flags as the signer rules
 * left them. A silent payment PSBT keeps its BIP375 fields among the unknown
 * ones (sp_psbt.c). */
bool psbt_trim(struct wally_psbt *psbt) {
  if (!psbt)
    return false;

  wally_map_clear(&psbt->global_xpubs);

  for (size_t i = 0; i < psbt->num_inputs; i++) {
    struct wally_psbt_input *in = &psbt->inputs[i];
    if (in->witness_utxo)
      wally_psbt_input_set_utxo(in, NULL);
    wally_psbt_input_set_taproot_internal_key(in, NULL, 0);
    if (!in->taproot_leaf_signatures.num_items)
      wally_map_clear(&in->taproot_leaf_scripts);
    if (!input_has_key_hash(in)) {
      wally_map_clear(&in->keypaths);
      wally_map_clear(&in->taproot_leaf_hashes);
      wally_map_clear(&in->taproot_leaf_paths);
    }
  }

  for (size_t i = 0; i < psbt->num_outputs; i++) {
    struct wally_psbt_output *out = &psbt->outputs[i];
    wally_psbt_output_set_redeem_script(out, NULL, 0);
    wally_psbt_output_set_witness_script(out, NULL, 0);
    wally_psbt_output_set_taproot_internal_key(out, NULL, 0);
    wally_map_clear(&out->keypaths);
    wally_map_clear(&out->taproot_leaf_hashes);
    wally_map_clear(&out->taproot_leaf_paths);
    wally_map_clear(&out->taproot_tree);
  }
  return trim_unknowns(psbt);
}
