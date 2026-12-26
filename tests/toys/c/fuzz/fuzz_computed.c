#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* As in much C++ code, calls with two pointers are slow in the CmpLog build
 * only: CmpLog makes a system call for each pointer to the stack or heap. */
__attribute__((noinline)) int same(const char *a, const char *b) { return *a == *b; }

/* A harness for AFL++'s CmpLog: it compares input bytes with a value computed
 * from other input bytes, which is in no dictionary. No other 8-byte input
 * adds coverage, so only CmpLog on the seed gets past the comparison. */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  static volatile int calls;
  char text[64] = "";
  uint32_t value = 2166136261u;
  if (size != 8) return 0;
  for (int i = 0; i < 100000; i++) calls += same(text + i % 8, text);
  for (size_t i = 0; i < 4; i++) value = (value ^ data[i]) * 16777619u;
  if (memcmp(data + 4, &value, 4) == 0) abort();
  return 0;
}
