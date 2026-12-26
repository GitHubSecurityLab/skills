#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* A harness for AFL++'s CmpLog: it compares input bytes with a value computed
 * from other input bytes, which is in no dictionary. No other 8-byte input
 * adds coverage, so only CmpLog on the seed gets past the comparison. */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  uint32_t value = 2166136261u;
  if (size != 8) return 0;
  for (size_t i = 0; i < 4; i++) value = (value ^ data[i]) * 16777619u;
  if (memcmp(data + 4, &value, 4) == 0) abort();
  return 0;
}
