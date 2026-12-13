#include "../bip_flow.h"

#include <stdio.h>
#include <stdlib.h>

static int tests_failed = 0;

#define TEST(name) printf("Testing: %s... ", name)
#define PASS() printf("PASS\n")
#define FAIL(msg)                                                              \
  do {                                                                         \
    printf("FAIL: %s\n", msg);                                                 \
    tests_failed++;                                                            \
  } while (0)

/* BIP-377's get_keys_request_one_path vector: version 1, Get Keys, request id
 * 0x0001 */
static const uint8_t GET_KEYS_REQUEST[] = {
    0x42, 0x49, 0x50, 0x33, 0x37, 0x37, 0x01, 0x02, 0x00, 0x01,
    0x01, 0x04, 0x80, 0x00, 0x00, 0x30, 0x80, 0x00, 0x00, 0x00,
    0x80, 0x00, 0x00, 0x00, 0x80, 0x00, 0x00, 0x02};

/* Decodes `message` as bip_flow_start does. The caller frees *mem. */
static int decode_request(const uint8_t *message, size_t len, void **mem,
                          const bip377_request **request) {
  size_t mem_len = 0;
  *mem = NULL;
  *request = NULL;
  int status = bip377_request_decode(message, len, NULL, 0, &mem_len, NULL);
  if (status != BIP377_OK)
    return status;
  *mem = malloc(mem_len);
  return bip377_request_decode(message, len, *mem, mem_len, NULL, request);
}

static void expect_rejected(const char *name, size_t offset, uint8_t value,
                            size_t len) {
  uint8_t message[sizeof(GET_KEYS_REQUEST)];
  bip377_header header;
  memcpy(message, GET_KEYS_REQUEST, sizeof(message));
  message[offset] = value;
  TEST(name);
  if (bip377_request_header(message, len, &header))
    FAIL("header accepted");
  else if (header.message_type != 0x00 || header.id[0] != 0x00 ||
           header.id[1] != 0x00)
    FAIL("reply header is not TYPE 0x00 and REQUEST_ID 0x0000");
  else
    PASS();
}

static void test_read_header(void) {
  bip377_header header;
  TEST("a Get Keys request header is read");
  if (bip377_request_header(GET_KEYS_REQUEST, sizeof(GET_KEYS_REQUEST),
                            &header) &&
      header.version == 0x01 && header.message_type == 0x02 &&
      header.id[0] == 0x00 && header.id[1] == 0x01)
    PASS();
  else
    FAIL("header fields differ");

  uint8_t response[sizeof(GET_KEYS_REQUEST)];
  memcpy(response, GET_KEYS_REQUEST, sizeof(response));
  response[7] = 0x82;
  TEST("a response header is read with TYPE 0x02 and id 0x0001");
  if (bip377_request_header(response, sizeof(response), &header) &&
      header.message_type == 0x02 && header.id[0] == 0x00 &&
      header.id[1] == 0x01)
    PASS();
  else
    FAIL("header fields differ");

  expect_rejected("a bad MAGIC is not a request", 3, 0x31,
                  sizeof(GET_KEYS_REQUEST));
  expect_rejected("the error status is not a request", 7, 0x42,
                  sizeof(GET_KEYS_REQUEST));
  expect_rejected("the reserved type 0x00 is not a request", 7, 0x00,
                  sizeof(GET_KEYS_REQUEST));
  expect_rejected("the unknown type 0x09 is not a request", 7, 0x09,
                  sizeof(GET_KEYS_REQUEST));
  expect_rejected("a message without its request id is not a request", 7, 0x02,
                  9);
}

/* BIP-377 test vectors: unregister_descriptor_request and
 * unregister_descriptor_response for the alias "main", request id 0x0001 */
static const uint8_t UNREGISTER_REQUEST[] = {0x42, 0x49, 0x50, 0x33, 0x37,
                                             0x37, 0x01, 0x07, 0x00, 0x01,
                                             0x04, 0x6d, 0x61, 0x69, 0x6e};
static const uint8_t UNREGISTER_RESPONSE[] = {0x42, 0x49, 0x50, 0x33, 0x37,
                                              0x37, 0x01, 0x87, 0x00, 0x01,
                                              0x04, 0x6d, 0x61, 0x69, 0x6e};

static void test_unregister_request(void) {
  bip377_header header;
  const bip377_request *request = NULL;
  void *mem = NULL;
  TEST("an Unregister Descriptor request header is read");
  if (bip377_request_header(UNREGISTER_REQUEST, sizeof(UNREGISTER_REQUEST),
                            &header) &&
      header.version == 0x01 && header.message_type == 0x07 &&
      header.id[0] == 0x00 && header.id[1] == 0x01)
    PASS();
  else
    FAIL("header fields differ");

  TEST("an Unregister Descriptor request decodes to its alias");
  if (decode_request(UNREGISTER_REQUEST, sizeof(UNREGISTER_REQUEST), &mem,
                     &request) == BIP377_OK &&
      request->message_type == 0x07 && request->id[0] == 0x00 &&
      request->id[1] == 0x01 &&
      strcmp(request->body.unregister_descriptor.descriptor_alias, "main") == 0)
    PASS();
  else
    FAIL("request differs");
  free(mem);
}

/* A request whose header reads but whose body does not decode, as
 * bip_flow_start answers it */
static void expect_malformed(const char *name, const uint8_t *message,
                             size_t len) {
  bip377_header header;
  const bip377_request *request = NULL;
  void *mem = NULL;
  TEST(name);
  int status = bip377_request_header(message, len, &header)
                   ? decode_request(message, len, &mem, &request)
                   : BIP377_OK;
  if (status != BIP377_OK && !request &&
      bip_flow_decode_error(&header, status) == 0x03)
    PASS();
  else
    FAIL("not answered with malformed request");
  free(mem);
}

static void test_unregister_malformed(void) {
  uint8_t long_alias[BIP377_HEADER_LEN + 1 + 33];
  memcpy(long_alias, UNREGISTER_REQUEST, BIP377_HEADER_LEN);
  long_alias[BIP377_HEADER_LEN] = 33;
  memset(long_alias + BIP377_HEADER_LEN + 1, 'a', 33);
  expect_malformed("an Unregister Descriptor request without its alias "
                   "answers malformed request",
                   UNREGISTER_REQUEST, BIP377_HEADER_LEN);
  expect_malformed("an Unregister Descriptor request with a 33-byte alias "
                   "answers malformed request",
                   long_alias, sizeof(long_alias));
}

static void test_unregister_response(void) {
  bip377_response response;
  uint8_t encoded[sizeof(UNREGISTER_RESPONSE)];
  size_t encoded_len = 0;
  memset(&response, 0, sizeof(response));
  response.id[1] = 0x01;
  response.message_type = BIP377_MESSAGE_UNREGISTER_DESCRIPTOR;
  response.body.unregistered.descriptor_alias = "main";
  TEST("the Unregister Descriptor ok response echoes the alias");
  if (bip377_response_encode(&response, encoded, sizeof(encoded),
                             &encoded_len) == BIP377_OK &&
      encoded_len == sizeof(UNREGISTER_RESPONSE) &&
      memcmp(encoded, UNREGISTER_RESPONSE, encoded_len) == 0)
    PASS();
  else
    FAIL("encoding differs from the vector");
}

static void expect_decode_error(const char *name, uint8_t version, int status,
                                uint8_t expected) {
  bip377_header header = {.version = version};
  TEST(name);
  if (bip_flow_decode_error(&header, status) == expected)
    PASS();
  else
    FAIL("unexpected error code");
}

static void test_decode_error(void) {
  expect_decode_error("version 0 answers unsupported protocol version", 0x00,
                      BIP377_ERR_TRUNCATED, 0x02);
  expect_decode_error("version 1 answers malformed request", 0x01,
                      BIP377_ERR_TRUNCATED, 0x03);
  expect_decode_error("a newer version answers malformed request", 0x02,
                      BIP377_ERR_TRUNCATED, 0x03);
  expect_decode_error("an unknown FORM answers unsupported descriptor form",
                      0x01, BIP377_ERR_UNKNOWN_DESCRIPTOR_FORM, 0x06);
  expect_decode_error("an unknown FORM of version 0 answers unsupported "
                      "protocol version",
                      0x00, BIP377_ERR_UNKNOWN_DESCRIPTOR_FORM, 0x02);
}

static void expect(const char *name, bool ok) {
  TEST(name);
  if (ok)
    PASS();
  else
    FAIL("unexpected result");
}

/* bits 0 to 8 of the capabilities Kern always had, then P2MR (bit 9) and
 * SHRINCS (bit 10) */
static void test_capabilities(void) {
  expect("capabilities: without a mnemonic, bits 0 to 9",
         bip_flow_capabilities(false) == 0x3ff);
  expect("capabilities: with a mnemonic, bits 0 to 10",
         bip_flow_capabilities(true) == 0x7ff);
}

static void test_dispatch(void) {
  const uint32_t with = bip_flow_capabilities(true);
  const uint32_t without = bip_flow_capabilities(false);
  const uint32_t mr_shrincs = WALLY_MS_IS_P2MR | WALLY_MS_IS_SHRINCS;
  expect("dispatch: SHRINCS Key Issuance taken with a mnemonic",
         bip_flow_takes_request(BIP377_MESSAGE_SHRINCS_KEY_ISSUANCE, with));
  expect("dispatch: SHRINCS Key Issuance refused without a mnemonic",
         !bip_flow_takes_request(BIP377_MESSAGE_SHRINCS_KEY_ISSUANCE, without));
  expect("dispatch: Address Verification taken without a mnemonic",
         bip_flow_takes_request(BIP377_MESSAGE_ADDRESS_VERIFICATION, without));
  expect("dispatch: Address Verification v2 of an mr() with SHRINCS keys "
         "taken with a mnemonic",
         !bip_flow_needs_unadvertised(mr_shrincs, with));
  expect("dispatch: an mr() with SHRINCS keys refused without a mnemonic",
         bip_flow_needs_unadvertised(mr_shrincs, without));
  expect("dispatch: an mr() of secp256k1 keys taken without a mnemonic",
         !bip_flow_needs_unadvertised(WALLY_MS_IS_P2MR, without));
}

/* A PSBT_IN_SHRINCS_SIG of key 01 x 48 and leaf hash 07 x 32: a stateful
 * signature of 548 bytes (first byte fe), then hash type 83 */
static void test_shrincs_entry(void) {
  uint8_t key[1 + 48 + 32], value[1 + 547 + 1];
  key[0] = 0x26;
  memset(key + 1, 0x01, 48);
  memset(key + 49, 0x07, 32);
  value[0] = 0xfe;
  memset(value + 1, 0xab, 547);
  value[548] = 0x83;
  struct wally_map_item item = {.key = key,
                                .key_len = sizeof(key),
                                .value = value,
                                .value_len = sizeof(value)};
  bip377_signature sig;
  expect("SIG_KIND 0x08: a PSBT_IN_SHRINCS_SIG of input 3 is an entry",
         bip_flow_shrincs_entry(3, &item, &sig) && sig.kind == 0x08 &&
             sig.input_index == 3);

  /* KIND 0x02, one entry: INPUT_INDEX 3, SIG_KIND 0x08, 632 bytes of
   * KIND_FIELDS: key, leaf hash, then the 549 bytes of the signature */
  uint8_t expected[2 + 4 + 1 + 3 + 48 + 32 + 3 + 549] = {
      0x02, 0x01, 0x00, 0x00, 0x00, 0x03, 0x08, 0xfd, 0x78, 0x02};
  memcpy(expected + 10, key + 1, 80);
  expected[90] = 0xfd;
  expected[91] = 0x25;
  expected[92] = 0x02;
  memcpy(expected + 93, value, sizeof(value));
  bip377_response response;
  memset(&response, 0, sizeof(response));
  response.message_type = BIP377_MESSAGE_SIGNING;
  response.body.signed_body.kind = BIP377_SIGN_RESPONSE_SIGNATURES;
  response.body.signed_body.value.signatures.ptr = &sig;
  response.body.signed_body.value.signatures.len = 1;
  uint8_t encoded[1024];
  size_t encoded_len = 0;
  expect("SIG_KIND 0x08: the Signing response ends with the entry",
         bip377_response_encode(&response, encoded, sizeof(encoded),
                                &encoded_len) == BIP377_OK &&
             encoded_len >= sizeof(expected) &&
             memcmp(encoded + encoded_len - sizeof(expected), expected,
                    sizeof(expected)) == 0);
  item.key_len--;
  expect("SIG_KIND 0x08: a key of 1 + 79 bytes is no entry",
         !bip_flow_shrincs_entry(3, &item, &sig));
}

int main(void) {
  printf("BIP flow request header tests\n");
  printf("=============================\n\n");

  test_read_header();
  test_decode_error();
  test_unregister_request();
  test_unregister_malformed();
  test_unregister_response();
  test_capabilities();
  test_dispatch();
  test_shrincs_entry();

  printf("\nResults: %d failed\n", tests_failed);
  return tests_failed == 0 ? 0 : 1;
}
