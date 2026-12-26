#include <stddef.h>
#include <stdint.h>

/* A failed check that ends in a trap. */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 4 && data[0] == '1') __builtin_trap();
  return 0;
}
