/* Counts the SHA-256 compressions of each operation, times it and measures
 * the stack it uses, on the first vector key. */

#define _POSIX_C_SOURCE 200809L

#include "shrincs_internal.h"
#include "vectors.h"

#include <pthread.h>
#include <time.h>

#define BENCH_STACK_SIZE (256 * 1024)
#define STACK_PAINT 0xa5
/* left unpainted below the measuring frame, for memset's own frame */
#define PAINT_MARGIN 512

typedef enum {
  OP_KEYGEN,
  OP_SIGN_STATEFUL,
  OP_SIGN_STATELESS,
  OP_VERIFY
} op_kind;

typedef struct {
  const char *name;
  op_kind kind;
  uint64_t counter;
  const uint8_t *msg;
  const uint8_t *sig; /* OP_VERIFY */
  size_t sig_len;
} op;

static const key_vector *key;
static const uint8_t CTX[] = "bitcoin/tapscript";
static uint8_t sig_out[SHRINCS_SIG_LEN_MAX];
static uint8_t *stack;
static size_t stack_used;
static double elapsed_ms;

static bool run_op(const op *o) {
  uint8_t pubkey[SHRINCS_PUBKEY_LEN];
  size_t len;
  bool ok = true;
  switch (o->kind) {
  case OP_KEYGEN:
    shrincs_keygen(key->seed, pubkey);
    break;
  case OP_SIGN_STATEFUL:
    ok = shrincs_sign_stateful(key->seed, key->pubkey, o->counter, o->msg, CTX,
                               sizeof(CTX) - 1, sig_out, sizeof(sig_out),
                               &len) == SHRINCS_OK;
    break;
  case OP_SIGN_STATELESS:
    ok = shrincs_sign_stateless(key->seed, key->pubkey, NULL, o->msg, CTX,
                                sizeof(CTX) - 1, sig_out, sizeof(sig_out),
                                &len) == SHRINCS_OK;
    break;
  case OP_VERIFY:
    ok = shrincs_verify(key->pubkey, o->msg, CTX, sizeof(CTX) - 1, o->sig,
                        o->sig_len);
    break;
  }
  return ok;
}

/* Paints the stack below this frame, runs the operation, and measures how far
 * below this frame it wrote */
static void *run_measured(void *arg) {
  const op *o = arg;
  uint8_t *frame = __builtin_frame_address(0);
  size_t painted = (size_t)(frame - stack) - PAINT_MARGIN;
  struct timespec t0, t1;
  memset(stack, STACK_PAINT, painted);
  clock_gettime(CLOCK_MONOTONIC, &t0);
  if (!run_op(o)) {
    fprintf(stderr, "%s failed\n", o->name);
    exit(1);
  }
  clock_gettime(CLOCK_MONOTONIC, &t1);
  elapsed_ms =
      (double)(t1.tv_sec - t0.tv_sec) * 1e3 + (t1.tv_nsec - t0.tv_nsec) / 1e6;
  size_t untouched = 0;
  while (untouched < painted && stack[untouched] == STACK_PAINT)
    untouched++;
  stack_used = (size_t)(frame - (stack + untouched));
  return NULL;
}

/* Runs `o` on its own thread, whose stack is `stack` */
static void run_on_stack(const op *o) {
  pthread_attr_t attr;
  pthread_t thread;
  pthread_attr_init(&attr);
  pthread_attr_setstack(&attr, stack, BENCH_STACK_SIZE);
  if (pthread_create(&thread, &attr, run_measured, (void *)o) != 0) {
    fprintf(stderr, "pthread_create failed\n");
    exit(1);
  }
  pthread_join(thread, NULL);
  pthread_attr_destroy(&attr);
}

int main(void) {
  vector_file *f = vectors_load();
  key = &f->keys[0];
  const sig_vector *first = &key->sigs[0];
  const sig_vector *last = &key->sigs[key->sig_count - 1];
  const sig_vector *stateful_254 = NULL;
  for (size_t i = 0; i < key->sig_count; i++)
    if (key->sigs[i].stateful && key->sigs[i].counter == 254)
      stateful_254 = &key->sigs[i];
  if (!first->stateful || last->stateful || !stateful_254)
    vectors_fail("the first key lacks counter 0, 254 or a stateless signature");
  const uint8_t *msg = first->msg;

  const op ops[] = {
      {"keygen", OP_KEYGEN, 0, NULL, NULL, 0},
      {"sign stateful counter 0", OP_SIGN_STATEFUL, 0, msg, NULL, 0},
      {"sign stateful counter 254", OP_SIGN_STATEFUL, 254, msg, NULL, 0},
      {"sign stateful counter 255", OP_SIGN_STATEFUL, 255, msg, NULL, 0},
      {"sign stateless", OP_SIGN_STATELESS, 0, msg, NULL, 0},
      {"verify stateful counter 0", OP_VERIFY, 0, first->msg, first->sig,
       first->sig_len},
      {"verify stateful counter 254", OP_VERIFY, 0, stateful_254->msg,
       stateful_254->sig, stateful_254->sig_len},
      {"verify stateless", OP_VERIFY, 0, last->msg, last->sig, last->sig_len},
  };
  stack = malloc(BENCH_STACK_SIZE);
  if (!stack)
    vectors_fail("out of memory");

  printf("%-28s %12s %10s %12s\n", "operation", "compressions", "ms",
         "stack bytes");
  for (size_t i = 0; i < sizeof(ops) / sizeof(ops[0]); i++) {
    shrincs_compressions = 0;
    run_on_stack(&ops[i]);
    printf("%-28s %12lu %10.1f %12zu\n", ops[i].name, shrincs_compressions,
           elapsed_ms, stack_used);
  }
  free(stack);
  vectors_free(f);
  return 0;
}
