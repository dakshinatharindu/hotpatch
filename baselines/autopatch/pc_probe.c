/* B1 host probe: call two regenerated hotpatches with hand-built exception stack frames,
 * the same way AutoPatch's PCEvaluation/test.c calls filter_10021. Not a paper experiment:
 * it checks one benign and one malicious frame per filter.
 *   10062 (filter): bytes is bound to r0; the official check is bytes >= MQTT_MAX_LENGTH_BYTES (4).
 *   10023 (replace): str=r0, len=r1, shift=r2, i=r3 (but r3 is loaded from slot 2, see log);
 *         with shift == 0 the original code changes nothing, so a PASS is expected.
 * Linked with LLVM 13 clang/llvm-link/llc as in PCEvaluation/Script.sh. Prints one line per call. */
#include <stdio.h>
#include <stdint.h>

typedef struct { uint32_t r0, r1, r2, r3, r12, lr, pc, xpsr; } __attribute__((packed)) stack_frame;
uint64_t filter_10023(stack_frame *);
uint64_t filter_10062(stack_frame *);

static void show(const char *what, const char *expect, uint64_t v) {
  unsigned op = (unsigned)(v >> 32);
  printf("%s,%s,%u,%d\n", what, expect, op, (int)(uint32_t)v);
}

int main(void) {
  printf("call,expected,op,ret\n");   /* op: 0 PASS, 1 DROP, 2 REDIRECT */
  stack_frame a = {0}; a.r0 = 0; a.r1 = 5; a.r2 = 0;   /* shift = 0: nothing to fix, no deref */
  show("10023 benign shift=0", "PASS", filter_10023(&a));
  stack_frame b = {0}; b.r0 = 2;
  show("10062 benign bytes=2", "PASS", filter_10062(&b));
  stack_frame c = {0}; c.r0 = 4;
  show("10062 malicious bytes=4", "DROP", filter_10062(&c));
  return 0;
}
