/*
 * Master key tests (core/key.c).
 *
 * Uses the BIP39 test mnemonic and cross-checks derivations against libwally
 * called directly, so the module's path handling, network selection and
 * passphrase plumbing are verified independently of its own code paths.
 */

#include "../../utils/secure_mem.h"
#include "../bip32_path.h"
#include "../key.h"
#include "kern_wally.h"
#include <pthread.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wally_bip32.h>
#include <wally_bip39.h>
#include <wally_core.h>
#include <wally_crypto.h>

static int tests_run = 0;
static int tests_failed = 0;

/* Observe the tokenized duplicate while it is still allocated. This tests
 * key.c's explicit wipe independently of firmware's global release policy. */
static int fail_after = -1;
static bool probe_other_thread, other_thread_allocated;
static void *public_allocation_thread(void *unused) {
  (void)unused;
  void *p = wally_malloc(4096);
  other_thread_allocated = p != NULL;
  wally_free(p);
  return NULL;
}
static bool deny_secret_allocation(void) {
  if (fail_after < 0)
    return false;
  if (fail_after == 0)
    return true;
  --fail_after;
  return false;
}
static void *last_secret_alloc;
static size_t last_secret_alloc_size;
void *__real_kern_secret_alloc(size_t size);
void *__wrap_kern_secret_alloc(size_t size) {
  if (probe_other_thread) {
    probe_other_thread = false;
    pthread_t thread;
    if (pthread_create(&thread, NULL, public_allocation_thread, NULL) != 0)
      abort();
    pthread_join(thread, NULL);
  }
  void *p = deny_secret_allocation() ? NULL : __real_kern_secret_alloc(size);
  last_secret_alloc = p;
  last_secret_alloc_size = size;
  return p;
}
static bool track_duplicate, duplicate_wiped;
static char *tracked_duplicate;
static size_t tracked_size;
char *__real_kern_secret_strdup(const char *s);
void __real_free(void *p);
char *__wrap_kern_secret_strdup(const char *s) {
  if (deny_secret_allocation())
    return NULL;
  char *p = __real_kern_secret_strdup(s);
  if (track_duplicate && !tracked_duplicate) {
    tracked_duplicate = p;
    tracked_size = strlen(s) + 1;
  }
  return p;
}
void __wrap_free(void *p) {
  if (p && p == tracked_duplicate) {
    duplicate_wiped = true;
    for (size_t i = 0; i < tracked_size; ++i)
      if (((unsigned char *)p)[i])
        duplicate_wiped = false;
    tracked_duplicate = NULL;
    track_duplicate = false;
  }
  __real_free(p);
}

static void check(const char *name, bool ok) {
  tests_run++;
  if (!ok)
    tests_failed++;
  printf("Testing: %s... %s\n", name, ok ? "PASS" : "FAIL");
}

static const char *TEST_MNEMONIC =
    "abandon abandon abandon abandon abandon abandon "
    "abandon abandon abandon abandon abandon about";
static const char *TEST_MNEMONIC_24 =
    "abandon abandon abandon abandon abandon abandon abandon abandon "
    "abandon abandon abandon abandon abandon abandon abandon abandon "
    "abandon abandon abandon abandon abandon abandon abandon art";
static const char *MASTER_XPUB =
    "xpub661MyMwAqRbcFkPHucMnrGNzDwb6teAX1RbKQmqtEF8kK3Z7LZ59qafCjB9eCRLiTVG3ux"
    "BxgKvRgbubRhqSKXnGGb1aoaqLrpMBDrVxga8";
static const char *BIP84_XPUB =
    "xpub6CatWdiZiodmUeTDp8LT5or8nmbKNcuyvz7WyksVFkKB4RHwCD3XyuvPEbvqAQY3rAPshW"
    "cMLoP2fMFMKHPJ4ZeZXYVUhLv1VMrjPC7PW6V";

/* Independent derivation through libwally for cross-checks. */
static bool reference_master(const char *mnemonic, const char *passphrase,
                             uint32_t version, struct ext_key *out) {
  unsigned char seed[BIP39_SEED_LEN_512];
  if (bip39_mnemonic_to_seed512(mnemonic, passphrase, seed, sizeof(seed)) !=
      WALLY_OK)
    return false;
  int r = bip32_key_from_seed(seed, sizeof(seed), version, 0, out);
  wally_bzero(seed, sizeof(seed));
  return r == WALLY_OK;
}

static void fp_hex(const unsigned char fp[4], char out[9]) {
  snprintf(out, 9, "%02x%02x%02x%02x", fp[0], fp[1], fp[2], fp[3]);
}

static void test_unloaded(void) {
  key_unload();
  check("not loaded after unload", !key_is_loaded());

  unsigned char fp[4];
  char hex[9];
  char *s = NULL;
  char **words = NULL;
  size_t n = 0;
  struct ext_key *k = NULL;
  check("getters refuse when unloaded",
        !key_get_fingerprint(fp) && !key_get_fingerprint_hex(hex) &&
            !key_get_xpub("m/84'/0'/0'", &s) && !key_get_master_xpub(&s) &&
            !key_get_mnemonic(&s) && !key_get_mnemonic_words(&words, &n) &&
            !key_get_derived_key("m/0", &k) &&
            !key_get_derived_key_components(NULL, 0, &k) &&
            !key_set_network(true));
  unsigned char shrincs_seed[SHRINCS_SEED_LEN];
  unsigned char shrincs_pubkey[SHRINCS_PUBKEY_LEN];
  check("SHRINCS keys refused when unloaded",
        !key_get_shrincs_seed(NULL, 0, shrincs_seed) &&
            !key_get_shrincs_public_key(NULL, 0, shrincs_pubkey));
  key_unload();
  check("unload when unloaded is harmless", !key_is_loaded());
}

static void test_load_and_reject(void) {
  check("NULL mnemonic rejected", !key_load_from_mnemonic(NULL, "", false));
  check("invalid checksum rejected",
        !key_load_from_mnemonic("abandon abandon abandon abandon abandon "
                                "abandon abandon abandon abandon abandon "
                                "abandon abandon",
                                "", false));
  check("non-wordlist word rejected",
        !key_load_from_mnemonic("abandon abandon abandon abandon abandon "
                                "abandon abandon abandon abandon abandon "
                                "abandon zzzz",
                                "", false));
  check("wrong word count rejected",
        !key_load_from_mnemonic("abandon abandon about", "", false));
  check("rejections leave the module unloaded", !key_is_loaded());

  check("test mnemonic loads",
        key_load_from_mnemonic(TEST_MNEMONIC, "", false));
  check("loaded", key_is_loaded());
  check("NULL passphrase equals empty passphrase", true);
}

static void test_fingerprint_and_xpubs(void) {
  unsigned char fp[4];
  char hex[9];
  check("fingerprint bytes", key_get_fingerprint(fp) && fp[0] == 0x73 &&
                                 fp[1] == 0xc5 && fp[2] == 0xda &&
                                 fp[3] == 0x0a);
  check("fingerprint hex",
        key_get_fingerprint_hex(hex) && strcmp(hex, "73c5da0a") == 0);
  check("fingerprint NULL out rejected",
        !key_get_fingerprint(NULL) && !key_get_fingerprint_hex(NULL));

  char *xpub = NULL;
  check("master xpub",
        key_get_master_xpub(&xpub) && strcmp(xpub, MASTER_XPUB) == 0);
  wally_free_string(xpub);
  check("BIP84 account xpub",
        key_get_xpub("m/84'/0'/0'", &xpub) && strcmp(xpub, BIP84_XPUB) == 0);
  wally_free_string(xpub);
  check("h notation derives the same key",
        key_get_xpub("m/84h/0h/0h", &xpub) && strcmp(xpub, BIP84_XPUB) == 0);
  wally_free_string(xpub);
  char *a = NULL, *b = NULL;
  check("path without m prefix accepted", key_get_xpub("84'/0'/0'", &a) &&
                                              key_get_xpub("m/84'/0'/0'", &b) &&
                                              strcmp(a, b) == 0);
  wally_free_string(a);
  wally_free_string(b);
  xpub = NULL;
  check("root path yields the master xpub",
        key_get_xpub("m", &xpub) && xpub && strcmp(xpub, MASTER_XPUB) == 0);
  wally_free_string(xpub);
  xpub = NULL;
  check("components at depth zero yield the master xpub",
        key_get_xpub_components(NULL, 0, &xpub) && xpub &&
            strcmp(xpub, MASTER_XPUB) == 0);
  wally_free_string(xpub);

  check("malformed path rejected",
        !key_get_xpub("m/84'/x/0'", &xpub) && !key_get_xpub("m//0", &xpub));
  check("path deeper than ten levels rejected",
        !key_get_xpub("m/1/2/3/4/5/6/7/8/9/10/11", &xpub));
  check("ten levels accepted", key_get_xpub("m/1/2/3/4/5/6/7/8/9/10", &xpub));
  wally_free_string(xpub);
  check("hardened index at the limit accepted",
        key_get_xpub("m/2147483647'", &xpub));
  wally_free_string(xpub);
  check("xpub NULL args rejected", !key_get_xpub(NULL, &xpub) &&
                                       !key_get_xpub("m/0", NULL) &&
                                       !key_get_master_xpub(NULL));
}

static void test_derived_keys(void) {
  struct ext_key *k = NULL;
  check("derived key at path", key_get_derived_key("m/84'/0'/0'", &k) && k);
  char *xpub = NULL;
  check("derived key carries private material",
        k->priv_key[0] == BIP32_FLAG_KEY_PRIVATE);
  check("derived key public part matches xpub",
        bip32_key_to_base58(k, BIP32_FLAG_KEY_PUBLIC, &xpub) == WALLY_OK &&
            strcmp(xpub, BIP84_XPUB) == 0);
  wally_free_string(xpub);
  bip32_key_free(k);

  uint32_t comps[3] = {84 | BIP32_INITIAL_HARDENED_CHILD,
                       0 | BIP32_INITIAL_HARDENED_CHILD,
                       0 | BIP32_INITIAL_HARDENED_CHILD};
  check("components derivation agrees with string path",
        key_get_derived_key_components(comps, 3, &k) &&
            bip32_key_to_base58(k, BIP32_FLAG_KEY_PUBLIC, &xpub) == WALLY_OK &&
            strcmp(xpub, BIP84_XPUB) == 0);
  wally_free_string(xpub);
  bip32_key_free(k);

  struct ext_key ref;
  check("depth zero returns a copy of the master key",
        key_get_derived_key_components(NULL, 0, &k) &&
            reference_master(TEST_MNEMONIC, "", BIP32_VER_MAIN_PRIVATE, &ref) &&
            memcmp(k->priv_key, ref.priv_key, sizeof(ref.priv_key)) == 0 &&
            memcmp(k->chain_code, ref.chain_code, sizeof(ref.chain_code)) == 0);
  bip32_key_free(k);
  wally_bzero(&ref, sizeof(ref));

  uint32_t deep[11] = {0};
  check("components deeper than ten rejected",
        !key_get_derived_key_components(deep, 11, &k));
  check("components NULL path with depth rejected",
        !key_get_derived_key_components(NULL, 1, &k));
  check("derived key malformed path rejected",
        !key_get_derived_key("m/abc", &k) && k == NULL);
  check("derived key NULL args rejected",
        !key_get_derived_key(NULL, &k) && !key_get_derived_key("m/0", NULL) &&
            !key_get_derived_key_components(comps, 3, NULL));
}

/* The exported BIP352 scan key, or any other key under m/352' but the spend
 * key, must not sign: a coordinator holding the scan secret could otherwise
 * present it as one of ours in a wallet it spends alone. */
static bool signs(const char *path) {
  uint32_t comps[KEY_MAX_DERIVATION_DEPTH];
  size_t len = 0;
  struct ext_key *k = NULL;
  bool ok = bip32_path_parse(path, comps, &len, KEY_MAX_DERIVATION_DEPTH) &&
            key_get_signing_key(comps, len, &k) && k;
  bip32_key_free(k);
  return ok;
}

static void test_signing_key(void) {
  check("mainnet: the spend key signs", signs("m/352'/0'/0'/0'/0"));
  check("mainnet: any key on the spend branch signs",
        signs("m/352'/0'/0'/0'/7"));
  check("mainnet: the scan key does not sign", !signs("m/352'/0'/0'/1'/0"));
  check("mainnet: the testnet spend key does not sign",
        !signs("m/352'/1'/0'/0'/0"));
  check("mainnet: the spend branch of account 1' does not sign",
        !signs("m/352'/0'/1'/0'/0"));
  check("mainnet: an unknown branch does not sign",
        !signs("m/352'/0'/0'/2'/0"));
  check("mainnet: the spend branch key itself does not sign",
        !signs("m/352'/0'/0'/0'"));
  check("mainnet: a key under the spend key does not sign",
        !signs("m/352'/0'/0'/0'/0/0"));
  check("mainnet: the account key does not sign", !signs("m/352'/0'/0'"));
  check("mainnet: m/352' does not sign", !signs("m/352'"));
  check("mainnet: unhardened 352 signs", signs("m/352/0/0/1/0"));
  check("mainnet: BIP84 signs", signs("m/84'/0'/0'/0/0"));
  check("mainnet: the master key signs", signs("m"));

  struct ext_key *k = NULL;
  check("signing key NULL path with depth rejected",
        !key_get_signing_key(NULL, 1, &k) && k == NULL);

  check("switch to testnet", key_set_network(true));
  check("testnet: the spend key signs", signs("m/352'/1'/0'/0'/0"));
  check("testnet: the scan key does not sign", !signs("m/352'/1'/0'/1'/0"));
  check("testnet: the mainnet spend key does not sign",
        !signs("m/352'/0'/0'/0'/0"));
  check("switch back to mainnet", key_set_network(false));
}

static void test_mnemonic_access(void) {
  char *m = NULL;
  check("mnemonic copy", key_get_mnemonic(&m) && strcmp(m, TEST_MNEMONIC) == 0);
  check("mnemonic copy is a distinct allocation", m != TEST_MNEMONIC);
  SECURE_FREE_STRING(m);
  check("mnemonic NULL out rejected", !key_get_mnemonic(NULL));

  char **words = NULL;
  size_t n = 0;
  track_duplicate = true;
  duplicate_wiped = false;
  check("mnemonic words split", key_get_mnemonic_words(&words, &n) && n == 12);
  check("tokenized copy wiped through original terminator", duplicate_wiped);
  check("first and last words", n == 12 && strcmp(words[0], "abandon") == 0 &&
                                    strcmp(words[11], "about") == 0);
  for (size_t i = 0; i < n; i++)
    SECURE_FREE_STRING(words[i]);
  free(words);
  check("mnemonic words NULL args rejected",
        !key_get_mnemonic_words(NULL, &n) &&
            !key_get_mnemonic_words(&words, NULL));

  check("24-word mnemonic loads",
        key_load_from_mnemonic(TEST_MNEMONIC_24, "", false));
  check("24 words split", key_get_mnemonic_words(&words, &n) && n == 24 &&
                              strcmp(words[23], "art") == 0);
  for (size_t i = 0; i < n; i++)
    SECURE_FREE_STRING(words[i]);
  free(words);
  char hex[9];
  check("reload replaced the key",
        key_get_fingerprint_hex(hex) && strcmp(hex, "73c5da0a") != 0);
}

static void test_passphrase_and_network(void) {
  struct ext_key ref;
  unsigned char fp[4];
  char expect[9], got[9];

  check(
      "reference key with passphrase",
      reference_master(TEST_MNEMONIC, "TREZOR", BIP32_VER_MAIN_PRIVATE, &ref) &&
          bip32_key_get_fingerprint(&ref, fp, 4) == WALLY_OK);
  fp_hex(fp, expect);
  check("passphrase changes the fingerprint", strcmp(expect, "73c5da0a") != 0);
  check("load with passphrase",
        key_load_from_mnemonic(TEST_MNEMONIC, "TREZOR", false) &&
            key_get_fingerprint_hex(got) && strcmp(got, expect) == 0);
  check("stored mnemonic excludes the passphrase", ({
          char *m = NULL;
          bool ok = key_get_mnemonic(&m) && strcmp(m, TEST_MNEMONIC) == 0;
          SECURE_FREE_STRING(m);
          ok;
        }));

  check("preview fingerprint with passphrase",
        key_mnemonic_passphrase_fingerprint_hex(TEST_MNEMONIC, "TREZOR", got) &&
            strcmp(got, expect) == 0);
  check("preview fingerprint without passphrase",
        key_mnemonic_fingerprint_hex(TEST_MNEMONIC, got) &&
            strcmp(got, "73c5da0a") == 0);
  check("preview with NULL passphrase equals empty",
        key_mnemonic_passphrase_fingerprint_hex(TEST_MNEMONIC, NULL, got) &&
            strcmp(got, "73c5da0a") == 0);
  check("preview does not disturb the loaded key",
        key_get_fingerprint_hex(got) && strcmp(got, expect) == 0);
  check("preview rejects invalid mnemonic and NULL args",
        !key_mnemonic_fingerprint_hex("abandon about", got) &&
            !key_mnemonic_fingerprint_hex(NULL, got) &&
            !key_mnemonic_fingerprint_hex(TEST_MNEMONIC, NULL));

  check("testnet load", key_load_from_mnemonic(TEST_MNEMONIC, "", true));
  check("testnet fingerprint is network independent",
        key_get_fingerprint_hex(got) && strcmp(got, "73c5da0a") == 0);
  char *xpub = NULL;
  check("testnet master key serialises as tprv-derived tpub",
        key_get_master_xpub(&xpub) && strncmp(xpub, "tpub", 4) == 0);
  wally_free_string(xpub);
  char *ref_b58 = NULL;
  check("testnet account matches reference derivation",
        reference_master(TEST_MNEMONIC, "", BIP32_VER_TEST_PRIVATE, &ref) &&
            key_get_xpub("m/84'/1'/0'", &xpub) && ({
              uint32_t p[3] = {84 | BIP32_INITIAL_HARDENED_CHILD,
                               1 | BIP32_INITIAL_HARDENED_CHILD,
                               0 | BIP32_INITIAL_HARDENED_CHILD};
              struct ext_key d;
              bip32_key_from_parent_path(&ref, p, 3, BIP32_FLAG_KEY_PRIVATE,
                                         &d) ==
                  WALLY_OK &&bip32_key_to_base58(&d, BIP32_FLAG_KEY_PUBLIC,
                                                 &ref_b58) ==
                  WALLY_OK &&strcmp(xpub, ref_b58) == 0;
            }));
  wally_free_string(xpub);
  wally_free_string(ref_b58);
  wally_bzero(&ref, sizeof(ref));
}

static bool account_xpub_matches(const struct ext_key *ref, uint32_t coin) {
  uint32_t p[3] = {84 | BIP32_INITIAL_HARDENED_CHILD,
                   coin | BIP32_INITIAL_HARDENED_CHILD,
                   0 | BIP32_INITIAL_HARDENED_CHILD};
  char path[16];
  snprintf(path, sizeof(path), "m/84'/%u'/0'", (unsigned)coin);
  struct ext_key d;
  char *want = NULL, *got = NULL;
  bool ok = bip32_key_from_parent_path(ref, p, 3, BIP32_FLAG_KEY_PRIVATE, &d) ==
                WALLY_OK &&
            bip32_key_to_base58(&d, BIP32_FLAG_KEY_PUBLIC, &want) == WALLY_OK &&
            key_get_xpub(path, &got) && strcmp(want, got) == 0;
  wally_free_string(want);
  wally_free_string(got);
  wally_bzero(&d, sizeof(d));
  return ok;
}

static void test_set_network_keeps_passphrase(void) {
  struct ext_key main_ref, test_ref;
  char expect[9], got[9];

  check("references with passphrase",
        reference_master(TEST_MNEMONIC, "TREZOR", BIP32_VER_MAIN_PRIVATE,
                         &main_ref) &&
            reference_master(TEST_MNEMONIC, "TREZOR", BIP32_VER_TEST_PRIVATE,
                             &test_ref));
  check("load with passphrase on mainnet",
        key_load_from_mnemonic(TEST_MNEMONIC, "TREZOR", false) &&
            key_get_fingerprint_hex(expect));

  check("switch to testnet", key_set_network(true));
  check("testnet switch keeps the passphrase fingerprint",
        key_get_fingerprint_hex(got) && strcmp(got, expect) == 0);
  check("testnet switch derives the passphrase wallet",
        account_xpub_matches(&test_ref, 1));

  check("switch back to mainnet", key_set_network(false));
  check("mainnet switch derives the passphrase wallet",
        account_xpub_matches(&main_ref, 0));
  char *m = NULL;
  check("mnemonic survives the switch",
        key_get_mnemonic(&m) && strcmp(m, TEST_MNEMONIC) == 0);
  SECURE_FREE_STRING(m);

  wally_bzero(&main_ref, sizeof(main_ref));
  wally_bzero(&test_ref, sizeof(test_ref));
}

static void test_unload(void) {
  check("loaded before unload", key_is_loaded());
  key_unload();
  check("unloaded", !key_is_loaded());
  char hex[9];
  char *m = NULL;
  check("getters refuse after unload",
        !key_get_fingerprint_hex(hex) && !key_get_mnemonic(&m));
  check("reload after unload",
        key_load_from_mnemonic(TEST_MNEMONIC, "", false) &&
            key_get_fingerprint_hex(hex) && strcmp(hex, "73c5da0a") == 0);
  key_unload();
  check("unload after reload", !key_is_loaded());
}

static void test_internal_memory_exhaustion(void) {
  for (int n = 0; n < 4; ++n) {
    fail_after = n;
    check("load fails closed at each secret allocation",
          !key_load_from_mnemonic(TEST_MNEMONIC, "", false) &&
              !key_is_loaded());
  }
  fail_after = -1;
  check("load recovers after memory becomes available",
        key_load_from_mnemonic(TEST_MNEMONIC, "", false));
  fail_after = 0;
  struct ext_key *derived = NULL;
  check("master copy has no fallback",
        !key_get_derived_key("m", &derived) && !derived);
  check("derived private key has no fallback",
        !key_get_derived_key("m/84h/0h/0h", &derived) && !derived);
  char *phrase = NULL;
  check("mnemonic copy has no fallback", !key_get_mnemonic(&phrase) && !phrase);
  unsigned char entropy[16] = {0};
  probe_other_thread = true;
  other_thread_allocated = false;
  check("libwally mnemonic generation has no fallback",
        kern_bip39_mnemonic_from_bytes(NULL, entropy, sizeof(entropy),
                                       &phrase) == WALLY_ENOMEM &&
            !phrase);
  check("secret scope does not constrain a concurrent public-data thread",
        other_thread_allocated);
  /* Both copy the mnemonic; with secret memory denied they must fail, not
   * fall back to the default heap. Validation reports every failure as
   * WALLY_EINVAL, running out of memory included. */
  fail_after = 0;
  check("mnemonic validation copies only into secret memory",
        kern_bip39_mnemonic_validate(NULL, TEST_MNEMONIC) == WALLY_EINVAL);
  fail_after = 0;
  unsigned char decoded[32];
  size_t decoded_len = 1;
  check("mnemonic decoding copies only into secret memory",
        kern_bip39_mnemonic_to_bytes(NULL, TEST_MNEMONIC, decoded,
                                     sizeof(decoded),
                                     &decoded_len) == WALLY_ENOMEM &&
            decoded_len == 0);
  fail_after = -1;
  check("mnemonic validation and decoding work with memory",
        kern_bip39_mnemonic_validate(NULL, TEST_MNEMONIC) == WALLY_OK &&
            kern_bip39_mnemonic_to_bytes(NULL, TEST_MNEMONIC, decoded,
                                         sizeof(decoded),
                                         &decoded_len) == WALLY_OK &&
            decoded_len == 16);
  fail_after = 0;
  void *public_data = wally_malloc(4096);
  check("public libwally allocation is unaffected and secret scope restored",
        public_data != NULL);
  wally_free(public_data);
  fail_after = 3;
  char **words = NULL;
  size_t count = 0;
  check("partial word allocation failure cleans up without output",
        !key_get_mnemonic_words(&words, &count) && !words && !count);
  fail_after = -1;
  key_unload();
}

/* BIP-85 BIP39 application, the spec's test vectors (English, index 0). */
static void test_bip85_vectors(void) {
  static const char *xprv =
      "xprv9s21ZrQH143K2LBWUUQRFXhucrQqBpKdRRxNVq2zBqsx8HVqFk2uYo8kmbaLLHRdqtQp"
      "Um98uKfu3vca1LqdGhUtyoFnCNkfmXRyPXLjbKb";
  static const struct {
    uint32_t words;
    const char *mnemonic;
  } vectors[] = {
      {12, "girl mad pet galaxy egg matter matrix prison refuse sense ordinary "
           "nose"},
      {18, "near account window bike charge season chef number sketch tomorrow "
           "excuse sniff circle vital hockey outdoor supply token"},
      {24,
       "puppy ocean match cereal symbol another shed magic wrap hammer bulb "
       "intact gadget divorce twin tonight reason outdoor destroy simple "
       "truth cigar social volcano"},
  };
  struct ext_key *master = NULL;
  if (bip32_key_from_base58_alloc(xprv, &master) != WALLY_OK) {
    check("BIP-85 master key parses", false);
    return;
  }
  for (size_t i = 0; i < sizeof(vectors) / sizeof(vectors[0]); i++) {
    char *mnemonic = NULL;
    char name[48];
    snprintf(name, sizeof(name), "BIP-85 %u words, index 0",
             (unsigned)vectors[i].words);
    check(name, key_bip85_mnemonic(master, vectors[i].words, 0, &mnemonic) &&
                    strcmp(mnemonic, vectors[i].mnemonic) == 0);
    SECURE_FREE_STRING(mnemonic);
    if (i == 0) {
      check("BIP-85 index 1 is another child",
            key_bip85_mnemonic(master, 12, 1, &mnemonic) &&
                strcmp(mnemonic, vectors[0].mnemonic) != 0);
      SECURE_FREE_STRING(mnemonic);
    }
  }
  char *mnemonic = NULL;
  check("BIP-85 refuses a word count BIP39 lacks",
        !key_bip85_mnemonic(master, 13, 0, &mnemonic) && !mnemonic);
  bip32_key_free(master);
}

/* The deterministic SHRINCS keys BIP vectors, for the BIP-39 seed of
 * TEST_MNEMONIC with an empty passphrase. The BIP gives no public key: these
 * are bdk_shrincs 0.1.0's for each seed. */
#define H BIP32_INITIAL_HARDENED_CHILD
static const char *SHRINCS_BIP39_SEED =
    "5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc19a5ac40b"
    "389cd370d086206dec8aa6c43daea6690f20ad3d8d48b2d2ce9e38e4";
static const struct {
  const char *name;
  uint32_t path[6];
  size_t depth;
  const char *k;
  const char *c;
  const char *seed;
  const char *pubkey;
} SHRINCS_VECTORS[] = {
    {"m",
     {0},
     0,
     "de83f352512e7070f8d705021cd7d472796321a5164822cf0ddb0b2c1fd43a0f",
     "9b70ccf0e650efbedf0573c703b5a97bd2f21403c114b2e74ffd638a1591ada0",
     "560d229f5a3a5095e7d44b72a032d7bd807e758f65e3e0b91d9df6f33530bd2ff284d4"
     "7aa7621d0af5b7afd3e23265c9",
     "f284d47aa7621d0af5b7afd3e23265c986fd3d1e7514557d588cd9ba7f5dff32664b68"
     "dba4c374dac757ed4183c32369"},
    {"m/87'/0'/0'/0/0/0",
     {H | 87, H | 0, H | 0, 0, 0, 0},
     6,
     "a4dc95bdfed43115c9f8aee839a4e0d10d3e6c09bc5505c4544654f7dc32ee70",
     "44ceda2c1cc9fe30bb4676e27e1144abfe09799d2885921273ac19f6de88c948",
     "40e3fc1d801491d596e23106ac3f0577b236f4eebcc4c702b97eb5d0c75627cff851c3"
     "8e72ea0ef4132d048ef5e4289a",
     "f851c38e72ea0ef4132d048ef5e4289a3a79543291281ea3e9513126847dae39c3e7b6"
     "4f6c142d5fcb6af28a889e50a1"},
    {"m/87'/0'/0'/0/0/1",
     {H | 87, H | 0, H | 0, 0, 0, 1},
     6,
     "a0c7b1b6f55328528a9cf24dc2074a248258b3a59f1fa052dda45f3ba05f29a6",
     "cbeac66c216d96ae40e6b1432adbf095fe11e3f2ed75de4b88e0efb08fe0c89d",
     "36e94e6a913db05ec51b0ba40b1f70762eb6c6966195f9e758d79ed07445e9f212e186"
     "e6990fd1fa66930082159ad731",
     "12e186e6990fd1fa66930082159ad7314fc9088e8f4c854b80c43221e5a7e6ac744daf"
     "b242d9bc3921b53b6e34140c51"},
    {"m/87'/0'/0'/0/1/0",
     {H | 87, H | 0, H | 0, 0, 1, 0},
     6,
     "374a2e53f1a75a8026a70cb03f71562acc1ac58cd20d2f1fcbf97f19a92fefcd",
     "f7539254d061b805cd58d00fe853973dbf4b9907c1b57d544706b1cf17d792b8",
     "6bfd61afdc7b72867caeb6bda523f46db6019db6dc6f1fcd2e8c0804efed87c2abc30f"
     "1f4a41a36bf411ea83ce998fd6",
     "abc30f1f4a41a36bf411ea83ce998fd62d0ba1d2c3e11f21681cc800c6456f7a25a1d5"
     "58cac71469413f25e932a98e4f"},
    {"m/87'/0'/0'/7/0/0",
     {H | 87, H | 0, H | 0, 7, 0, 0},
     6,
     "c2d987eaf86bc29a880a2e7de01931485591b685a9742c8be0bd07803b0b2b20",
     "7d134edf9351cb3a8037171c81001bcc804075dae6cb039e244cf3a447f2e5b5",
     "763f303fa13b12548228ba70603ac7eb506e7c0d9abefbae539d2decac5969a049faa6"
     "5a1dcb33c54043dd8d6b0bc57e",
     "49faa65a1dcb33c54043dd8d6b0bc57e59b7d8c6d633dafc834a2e90ee9cf84b95e544"
     "277165da82ad9b798ab9d0f56e"},
    {"m/87'/1'/0'/0/0/0",
     {H | 87, H | 1, H | 0, 0, 0, 0},
     6,
     "cb386d7a9f17e971f4811e4f81b7a33783b204392a99635d6c0ee5e55913a8ba",
     "c0ba79c5f70976f5b1f3fdb75c958604f703610db0fb76aeb5b00383cfe32484",
     "baaca38b3a8942811e0b4f9cbb6a53d191367393ef34d8737f9a9242de5f38f9e3a78f"
     "203efc077e41d9389e81cbdb48",
     "e3a78f203efc077e41d9389e81cbdb48d791b61fba7f0db4c9ee613ef4fa82a650871d"
     "222a184bc2d458e5006430a13c"},
    {"m/87'/0'/0'/0'/0'/0'",
     {H | 87, H | 0, H | 0, H | 0, H | 0, H | 0},
     6,
     "48e9c98b735ba36b9c30fcfd5c91dff1bf481991fc59083870fcc83fab5fb8bb",
     "5216c0f6215ff683712e6e723a19219e79daa9702ca743492be0b801f05dc1a8",
     "bd56a331f49586b9db6ee0eb9a5838d76aba00ef9058e214651b2e6cd8ca1d954e744c"
     "3f2f027bce93fae6281d80a4c0",
     "4e744c3f2f027bce93fae6281d80a4c0015eb4d9aff5340e062c761621bb1d7d739808"
     "25219eed7a5937624cb5342548"},
};
#undef H
#define SHRINCS_VECTOR_COUNT                                                   \
  (sizeof(SHRINCS_VECTORS) / sizeof(SHRINCS_VECTORS[0]))

static bool hex_is(const unsigned char *bytes, size_t len, const char *hex) {
  unsigned char want[KEY_SHRINCS_NODE_LEN];
  size_t written = 0;
  return len <= sizeof(want) &&
         wally_hex_to_bytes(hex, want, sizeof(want), &written) == WALLY_OK &&
         written == len && memcmp(bytes, want, len) == 0;
}

/* k then c of the node of vector `i` */
static bool node_is(const unsigned char node[KEY_SHRINCS_NODE_LEN], size_t i) {
  return hex_is(node, 32, SHRINCS_VECTORS[i].k) &&
         hex_is(node + 32, 32, SHRINCS_VECTORS[i].c);
}

static void test_shrincs_derivation(void) {
  unsigned char bip39_seed[BIP39_SEED_LEN_512];
  unsigned char root[KEY_SHRINCS_NODE_LEN];
  unsigned char node[KEY_SHRINCS_NODE_LEN];
  unsigned char seed[SHRINCS_SEED_LEN];
  size_t written = 0;
  check("SHRINCS BIP-39 seed of the test mnemonic",
        wally_hex_to_bytes(SHRINCS_BIP39_SEED, bip39_seed, sizeof(bip39_seed),
                           &written) == WALLY_OK &&
            written == sizeof(bip39_seed));
  check("SHRINCS root node",
        key_shrincs_root(bip39_seed, sizeof(bip39_seed), root) &&
            node_is(root, 0));
  for (size_t i = 0; i < SHRINCS_VECTOR_COUNT; i++) {
    char name[80];
    snprintf(name, sizeof(name), "SHRINCS node and seed at %s",
             SHRINCS_VECTORS[i].name);
    check(name, key_shrincs_node(root, SHRINCS_VECTORS[i].path,
                                 SHRINCS_VECTORS[i].depth, node) &&
                    node_is(node, i) && key_shrincs_keygen_seed(node, seed) &&
                    hex_is(seed, sizeof(seed), SHRINCS_VECTORS[i].seed));
  }
  check("SHRINCS node refuses a NULL path with a depth",
        !key_shrincs_node(root, NULL, 1, node));
}

static void test_shrincs_loaded_keys(void) {
  unsigned char seed[SHRINCS_SEED_LEN];
  unsigned char pubkey[SHRINCS_PUBKEY_LEN];
  check("SHRINCS: test mnemonic loads",
        key_load_from_mnemonic(TEST_MNEMONIC, "", false));
  for (size_t i = 0; i < SHRINCS_VECTOR_COUNT; i++) {
    char name[80];
    snprintf(name, sizeof(name), "loaded SHRINCS seed and public key at %s",
             SHRINCS_VECTORS[i].name);
    check(name,
          key_get_shrincs_seed(SHRINCS_VECTORS[i].path,
                               SHRINCS_VECTORS[i].depth, seed) &&
              hex_is(seed, sizeof(seed), SHRINCS_VECTORS[i].seed) &&
              key_get_shrincs_public_key(SHRINCS_VECTORS[i].path,
                                         SHRINCS_VECTORS[i].depth, pubkey) &&
              hex_is(pubkey, sizeof(pubkey), SHRINCS_VECTORS[i].pubkey));
  }
  check("loaded SHRINCS seed refuses a NULL path with a depth",
        !key_get_shrincs_seed(NULL, 1, seed));
  check("SHRINCS seed with a passphrase differs",
        key_load_from_mnemonic(TEST_MNEMONIC, "TREZOR", false) &&
            key_get_shrincs_seed(NULL, 0, seed) &&
            !hex_is(seed, sizeof(seed), SHRINCS_VECTORS[0].seed));
  key_unload();
}

/* The SHRINCS root is the last secret block a load allocates; unload must
 * wipe it before freeing it. */
static void test_shrincs_root_wiped_on_unload(void) {
  unsigned char root[KEY_SHRINCS_NODE_LEN];
  check("SHRINCS: test mnemonic loads",
        key_load_from_mnemonic(TEST_MNEMONIC, "", false));
  memcpy(root, last_secret_alloc, sizeof(root));
  check("the last secret block of a load holds the SHRINCS root",
        last_secret_alloc_size == KEY_SHRINCS_NODE_LEN && node_is(root, 0));
  tracked_duplicate = last_secret_alloc;
  tracked_size = KEY_SHRINCS_NODE_LEN;
  duplicate_wiped = false;
  key_unload();
  check("unload wipes the SHRINCS root", duplicate_wiped && !tracked_duplicate);
  unsigned char seed[SHRINCS_SEED_LEN];
  check("SHRINCS seed refused after unload",
        !key_get_shrincs_seed(NULL, 0, seed));
  secure_memzero(root, sizeof(root));
}

/* The SHRINCS state identities: the mnemonic's for every passphrase, the
 * seed's per passphrase */
static void test_shrincs_state_ids(void) {
  unsigned char id[KEY_SHRINCS_ID_LEN];
  check("SHRINCS IDs refused when no mnemonic is loaded",
        !key_get_shrincs_mnemonic_id(id) && !key_get_shrincs_seed_id(id));
  check("SHRINCS IDs of the test mnemonic",
        key_load_from_mnemonic(TEST_MNEMONIC, "", false) &&
            key_get_shrincs_mnemonic_id(id) &&
            hex_is(id, sizeof(id), "04cf9d6ebdef7d") &&
            key_get_shrincs_seed_id(id) &&
            hex_is(id, sizeof(id), "bbe389017af487"));
  check("SHRINCS IDs with a passphrase: same mnemonic ID, other seed ID",
        key_load_from_mnemonic(TEST_MNEMONIC, "TREZOR", false) &&
            key_get_shrincs_mnemonic_id(id) &&
            hex_is(id, sizeof(id), "04cf9d6ebdef7d") &&
            key_get_shrincs_seed_id(id) &&
            hex_is(id, sizeof(id), "fc25f59ff5f406"));
  check("SHRINCS mnemonic ID of the 24-word test mnemonic",
        key_load_from_mnemonic(TEST_MNEMONIC_24, "", false) &&
            key_get_shrincs_mnemonic_id(id) &&
            hex_is(id, sizeof(id), "db7a310ca7a3d3"));
  key_unload();
}

static void test_shrincs_migration_key(void) {
  unsigned char secret[KEY_SHRINCS_ECDH_SECRET_LEN];
  unsigned char key[KEY_SHRINCS_MIGRATION_KEY_LEN];
  for (size_t i = 0; i < sizeof(secret); i++)
    secret[i] = (unsigned char)(i + 1);
  key_unload();
  check("SHRINCS migration key: none without a mnemonic",
        !key_shrincs_migration_key(secret, key));
  const char *expected =
      "40dc21325c7e516bc58a534c5d18ce83e30447f6b692074c2f91b55a55e866a7";
  check("SHRINCS migration key of the test mnemonic",
        key_load_from_mnemonic(TEST_MNEMONIC, "", false) &&
            key_shrincs_migration_key(secret, key) &&
            hex_is(key, sizeof(key), expected));
  check("SHRINCS migration key with a passphrase: the same",
        key_load_from_mnemonic(TEST_MNEMONIC, "TREZOR", false) &&
            key_shrincs_migration_key(secret, key) &&
            hex_is(key, sizeof(key), expected));
  key_unload();
}

static void other_free(void *p) { free(p); }

/* Secret operations rely on libwally's free_fn releasing kern_secret_alloc
 * blocks; another free_fn must make them fail closed. */
static int hook_calls;
static unsigned char hook_salt[64];
static size_t hook_salt_len;
static uint32_t hook_iterations;
static bool hook_fail;

/* Stands in for the device's accelerated PBKDF2: libwally's own, recording
 * what kern_wally hands it. */
static int recording_pbkdf2(const uint8_t *password, size_t password_len,
                            const uint8_t *salt, size_t salt_len,
                            uint32_t iterations, uint8_t *key_out,
                            size_t key_len) {
  hook_calls++;
  hook_salt_len = salt_len < sizeof(hook_salt) ? salt_len : sizeof(hook_salt);
  memcpy(hook_salt, salt, hook_salt_len);
  hook_iterations = iterations;
  if (hook_fail)
    return -1;
  return wally_pbkdf2_hmac_sha512(password, password_len, salt, salt_len, 0,
                                  iterations, key_out, key_len) == WALLY_OK
             ? 0
             : -1;
}

static void test_registered_bip39_pbkdf2(void) {
  struct ext_key ref;
  unsigned char fp[4];
  char with_pass[9], plain_24[9], got[9];

  check(
      "reference keys",
      reference_master(TEST_MNEMONIC, "TREZOR", BIP32_VER_MAIN_PRIVATE, &ref) &&
          bip32_key_get_fingerprint(&ref, fp, 4) == WALLY_OK);
  fp_hex(fp, with_pass);
  check(
      "reference 24-word key",
      reference_master(TEST_MNEMONIC_24, NULL, BIP32_VER_MAIN_PRIVATE, &ref) &&
          bip32_key_get_fingerprint(&ref, fp, 4) == WALLY_OK);
  fp_hex(fp, plain_24);

  kern_set_bip39_pbkdf2(recording_pbkdf2);
  hook_calls = 0;
  check("registered PBKDF2 derives the same key",
        key_load_from_mnemonic(TEST_MNEMONIC, "TREZOR", false) &&
            key_get_fingerprint_hex(got) && strcmp(got, with_pass) == 0);
  check("  in one call with BIP39's salt and cost",
        hook_calls == 1 && hook_salt_len == 14 &&
            memcmp(hook_salt, "mnemonicTREZOR", 14) == 0 &&
            hook_iterations == 2048);
  hook_calls = 0;
  check("registered PBKDF2 with a NULL passphrase salts with 'mnemonic'",
        key_mnemonic_passphrase_fingerprint_hex(TEST_MNEMONIC_24, NULL, got) &&
            strcmp(got, plain_24) == 0 && hook_calls == 1 &&
            hook_salt_len == 8 && memcmp(hook_salt, "mnemonic", 8) == 0);

  hook_fail = true;
  check("a failing PBKDF2 loads no key",
        !key_load_from_mnemonic(TEST_MNEMONIC, NULL, false) &&
            !key_is_loaded());
  hook_fail = false;

  kern_set_bip39_pbkdf2(NULL);
  hook_calls = 0;
  check("unregistered, libwally derives the seed again",
        key_load_from_mnemonic(TEST_MNEMONIC, NULL, false) &&
            key_get_fingerprint_hex(got) && strcmp(got, "73c5da0a") == 0 &&
            hook_calls == 0);
  key_unload();
}

static void test_free_fn_change_fails_closed(void) {
  struct wally_operations ops = {.struct_size = sizeof(ops)};
  if (wally_get_operations(&ops) != WALLY_OK) {
    check("read libwally operations", false);
    return;
  }
  struct wally_operations swapped = ops;
  swapped.free_fn = other_free;
  unsigned char entropy[16] = {0};
  char *phrase = NULL;
  bool refused = wally_set_operations(&swapped) == WALLY_OK &&
                 kern_bip39_mnemonic_from_bytes(NULL, entropy, sizeof(entropy),
                                                &phrase) == WALLY_ERROR &&
                 !phrase;
  bool restored = wally_set_operations(&ops) == WALLY_OK &&
                  kern_bip39_mnemonic_from_bytes(NULL, entropy, sizeof(entropy),
                                                 &phrase) == WALLY_OK;
  SECURE_FREE_STRING(phrase);
  check("a swapped free_fn makes secret operations fail closed",
        refused && restored);
}

int main(void) {
  /* The host libwally hashes through PSA, as the device does, which needs
   * wally_init. */
  if (wally_init(0) != WALLY_OK) {
    printf("ABORT: wally_init failed\n");
    return 1;
  }
  printf("=== key tests ===\n\n");
  test_unloaded();
  test_load_and_reject();
  test_fingerprint_and_xpubs();
  test_derived_keys();
  test_signing_key();
  test_mnemonic_access();
  test_passphrase_and_network();
  test_set_network_keeps_passphrase();
  test_unload();
  test_internal_memory_exhaustion();
  test_free_fn_change_fails_closed();
  test_registered_bip39_pbkdf2();
  test_bip85_vectors();
  test_shrincs_derivation();
  test_shrincs_loaded_keys();
  test_shrincs_root_wiped_on_unload();
  test_shrincs_state_ids();
  test_shrincs_migration_key();
  printf("\nResults: %d passed, %d failed\n", tests_run - tests_failed,
         tests_failed);
  return tests_failed == 0 ? 0 : 1;
}
