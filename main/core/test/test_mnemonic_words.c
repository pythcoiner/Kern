#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <wally_core.h>

#include "core/dice_mnemonic.h"
#include "utils/bip39_filter.h"
#include "utils/secure_mem.h"

static int tests_passed = 0;
static int tests_failed = 0;

#define TEST(name) printf("Testing: %s... ", name)
#define PASS()                                                                 \
  do {                                                                         \
    printf("PASS\n");                                                          \
    tests_passed++;                                                            \
  } while (0)
#define FAIL(msg)                                                              \
  do {                                                                         \
    printf("FAIL: %s\n", msg);                                                 \
    tests_failed++;                                                            \
  } while (0)

static void fill_words(char words[24][16], const char *mnemonic) {
  memset(words, 0, 24 * 16);
  char copy[24 * 16];
  snprintf(copy, sizeof(copy), "%s", mnemonic);
  int n = 0;
  for (char *tok = strtok(copy, " "); tok && n < 24; tok = strtok(NULL, " "))
    snprintf(words[n++], 16, "%s", tok);
}

static void repeat(char *out, size_t out_len, const char *word, int count,
                   const char *last) {
  out[0] = '\0';
  for (int i = 0; i < count; i++) {
    strncat(out, word, out_len - strlen(out) - 1);
    strncat(out, " ", out_len - strlen(out) - 1);
  }
  strncat(out, last, out_len - strlen(out) - 1);
}

/* Expected words come from an independent BIP39 encoder over libwally's
 * English list: the last word keeps its top 11 - n/3 bits and gains the
 * checksum. */
static void test_complete_last_word(void) {
  TEST("bip39_filter_complete_last_word: keeps the entropy bits, fixes the "
       "checksum");

  static const struct {
    const char *word;
    int before;
    const char *last;
    const char *want;
  } repeats[] = {
      {"abandon", 11, "abandon", "about"}, {"abandon", 23, "abandon", "art"},
      {"abandon", 11, "zoo", "wrap"},      {"abandon", 14, "zoo", "word"},
      {"zoo", 17, "abandon", "advice"},    {"zoo", 20, "zoo", "veteran"},
      {"abandon", 11, "xyzzy", "about"},
  };
  static const struct {
    const char *mnemonic;
    const char *want;
  } phrases[] = {
      {"legal winner thank year wave sausage worth useful legal winner thank "
       "abandon",
       "about"},
      {"legal winner thank year wave sausage worth useful legal winner thank "
       "yellow",
       "yellow"},
  };

  char words[24][16];
  char mnemonic[24 * 16];
  for (size_t i = 0; i < sizeof(repeats) / sizeof(repeats[0]); i++) {
    repeat(mnemonic, sizeof(mnemonic), repeats[i].word, repeats[i].before,
           repeats[i].last);
    fill_words(words, mnemonic);
    int n = repeats[i].before + 1;
    if (!bip39_filter_complete_last_word(words, n) ||
        strcmp(words[n - 1], repeats[i].want) != 0) {
      printf("(%d x %s + %s) ", repeats[i].before, repeats[i].word,
             repeats[i].last);
      FAIL("wrong last word");
      return;
    }
  }
  for (size_t i = 0; i < sizeof(phrases) / sizeof(phrases[0]); i++) {
    fill_words(words, phrases[i].mnemonic);
    if (!bip39_filter_complete_last_word(words, 12) ||
        strcmp(words[11], phrases[i].want) != 0) {
      FAIL(phrases[i].mnemonic);
      return;
    }
  }
  PASS();
}

static void test_complete_last_word_refuses(void) {
  TEST("bip39_filter_complete_last_word: refuses unknown words and counts");

  char words[24][16];
  char mnemonic[24 * 16];
  repeat(mnemonic, sizeof(mnemonic), "abandon", 11, "abandon");
  fill_words(words, mnemonic);
  snprintf(words[3], sizeof(words[3]), "xyzzy");
  bool unknown = bip39_filter_complete_last_word(words, 12);
  bool kept = strcmp(words[11], "abandon") == 0;
  fill_words(words, mnemonic);
  if (unknown || !kept)
    FAIL("an unknown word before the last should refuse and change nothing");
  else if (bip39_filter_complete_last_word(words, 13) ||
           bip39_filter_complete_last_word(words, 9) ||
           bip39_filter_complete_last_word(words, 27))
    FAIL("word counts BIP39 lacks should refuse");
  else
    PASS();
}

/* Every valid last word is its own completion, so the list and the
 * completion pack the words the same way. */
static void test_valid_last_words_agree(void) {
  TEST("bip39_filter_get_valid_last_words: 2^(11 - n/3) words, each its own "
       "completion");

  static const struct {
    int count;
    int expected;
    const char *known;
  } cases[] = {{12, 128, "about"}, {24, 8, "art"}};
  for (size_t c = 0; c < sizeof(cases) / sizeof(cases[0]); c++) {
    char words[24][16];
    char mnemonic[24 * 16];
    repeat(mnemonic, sizeof(mnemonic), "abandon", cases[c].count - 1,
           "abandon");
    fill_words(words, mnemonic);
    const char *valid[128];
    int n =
        bip39_filter_get_valid_last_words(words, cases[c].count, valid, 128);
    if (n != cases[c].expected) {
      FAIL("wrong number of valid last words");
      return;
    }
    bool known = false;
    for (int i = 0; i < n; i++) {
      known = known || strcmp(valid[i], cases[c].known) == 0;
      snprintf(words[cases[c].count - 1], 16, "%s", valid[i]);
      if (!bip39_filter_complete_last_word(words, cases[c].count) ||
          strcmp(words[cases[c].count - 1], valid[i]) != 0) {
        FAIL("a valid last word did not complete to itself");
        return;
      }
    }
    if (!known) {
      FAIL("the known vector's last word is missing");
      return;
    }
  }
  PASS();
}

/* The keypad offers exactly the letters that lead to a valid last word, and
 * the count is not cut at the menu size. */
static void test_last_word_prefix_filters(void) {
  TEST("last word filters: letters, matches and count agree with the valid "
       "words");

  static const int counts[] = {12, 24};
  bool above_menu_size = false;
  for (size_t c = 0; c < sizeof(counts) / sizeof(counts[0]); c++) {
    char words[24][16];
    char mnemonic[24 * 16];
    repeat(mnemonic, sizeof(mnemonic), "zoo", counts[c] - 1, "zoo");
    fill_words(words, mnemonic);
    bip39_filter_clear_last_word_cache();
    const char *valid[128];
    int n = bip39_filter_get_valid_last_words(words, counts[c], valid, 128);
    if (bip39_filter_count_last_word_matches(words, counts[c], NULL, 0) != n) {
      FAIL("an empty prefix should count every valid last word");
      return;
    }

    uint32_t mask =
        bip39_filter_get_valid_letters_for_last_word(words, counts[c], NULL, 0);
    for (int letter = 0; letter < 26; letter++) {
      char prefix[2] = {(char)('a' + letter), '\0'};
      int want = 0;
      for (int i = 0; i < n; i++)
        want += valid[i][0] == prefix[0];
      const char *matches[BIP39_MAX_FILTERED_WORDS];
      int listed = bip39_filter_last_word_by_prefix(
          words, counts[c], prefix, 1, matches, BIP39_MAX_FILTERED_WORDS);
      above_menu_size = above_menu_size || want > BIP39_MAX_FILTERED_WORDS;
      if (((mask >> letter) & 1) != (want > 0) ||
          bip39_filter_count_last_word_matches(words, counts[c], prefix, 1) !=
              want ||
          listed != (want < BIP39_MAX_FILTERED_WORDS
                         ? want
                         : BIP39_MAX_FILTERED_WORDS)) {
        printf("(%d words, '%s') ", counts[c], prefix);
        FAIL("wrong letter, match list or count");
        return;
      }
    }
  }
  if (!above_menu_size)
    FAIL("no prefix had more matches than the menu holds");
  else
    PASS();
}

/* Expected mnemonics from Python's hashlib and an independent BIP39 encoder,
 * with the device randomness bytes 0x00 to 0x1f. */
static void test_dice_mnemonic(void) {
  TEST("dice_mnemonic_from_rolls: SHA-256 of the digits and the device "
       "randomness as BIP39 entropy");

  unsigned char device_random[DICE_MNEMONIC_RANDOM_LEN];
  for (size_t i = 0; i < sizeof(device_random); i++)
    device_random[i] = (unsigned char)i;
  static const struct {
    const char *rolls;
    int words;
    const char *want;
  } vectors[] = {
      {"11111111111111111111111111111111111111111111111111", 12,
       "mushroom charge sting ceiling idle lunar grant multiply filter sibling "
       "couch coin"},
      {"11111111111111111111111111111111111111111111111111111111111111111111"
       "1111111111111111111111111111111",
       24,
       "cry trick whale gauge hotel upset nuclear expose cheese flower snap "
       "quarter labor unusual lava rude heart naive monster couch rate topple "
       "night pass"},
      {"12345612345612345612345612345612345612345612345612345612", 12,
       "floor eternal slab spring dice room piano alone eagle sail reduce "
       "evil"},
      {"66666666666666666666666666666666666666666666666666666666666666666666"
       "6666666666666666666666666666666",
       24,
       "document visit already best student cave soul cluster wine liar "
       "already silver inside depart include bread rail balance spell abuse "
       "swift liar vapor episode"},
      {"31415326535231332324626433232135622241311633333151652263143445323612"
       "1646622626233262263422534211166",
       24,
       "athlete slender snack alarm arrow equip stay find jealous vapor hub "
       "cool cabin interest tumble sun agent breeze fruit vicious master "
       "volume fluid aunt"},
  };
  for (size_t i = 0; i < sizeof(vectors) / sizeof(vectors[0]); i++) {
    char *mnemonic = NULL;
    bool ok =
        dice_mnemonic_from_rolls(vectors[i].rolls, strlen(vectors[i].rolls),
                                 device_random, vectors[i].words, &mnemonic) &&
        strcmp(mnemonic, vectors[i].want) == 0;
    SECURE_FREE_STRING(mnemonic);
    if (!ok) {
      FAIL(vectors[i].want);
      return;
    }
  }

  unsigned char other_random[DICE_MNEMONIC_RANDOM_LEN];
  memset(other_random, 0xff, sizeof(other_random));
  char *mnemonic = NULL;
  bool ok = dice_mnemonic_from_rolls(vectors[0].rolls, strlen(vectors[0].rolls),
                                     other_random, 12, &mnemonic) &&
            strcmp(mnemonic, "bicycle glimpse helmet dinosaur horse again "
                             "kick magnet shy repair oven salad") == 0;
  SECURE_FREE_STRING(mnemonic);
  if (!ok) {
    FAIL("the same rolls with other device randomness give another mnemonic");
    return;
  }

  char too_many[DICE_MNEMONIC_MAX_ROLLS + 1];
  memset(too_many, '1', sizeof(too_many));
  if (dice_mnemonic_from_rolls("123", 3, device_random, 18, &mnemonic) ||
      mnemonic ||
      dice_mnemonic_from_rolls("", 0, device_random, 12, &mnemonic) ||
      mnemonic || dice_mnemonic_from_rolls("123", 3, NULL, 12, &mnemonic) ||
      mnemonic ||
      dice_mnemonic_from_rolls(too_many, sizeof(too_many), device_random, 12,
                               &mnemonic) ||
      mnemonic)
    FAIL("an unsupported word count, no rolls, no device randomness or too "
         "many rolls should refuse");
  else
    PASS();
}

int main(void) {
  if (wally_init(0) != WALLY_OK || !bip39_filter_init()) {
    printf("ABORT: wally_init or bip39_filter_init failed\n");
    return 1;
  }

  printf("\n=== mnemonic word tests ===\n\n");
  test_complete_last_word();
  test_complete_last_word_refuses();
  test_valid_last_words_agree();
  test_last_word_prefix_filters();
  test_dice_mnemonic();

  printf("\n=== Results: %d passed, %d failed ===\n", tests_passed,
         tests_failed);
  wally_cleanup(0);
  return tests_failed ? 1 : 0;
}
