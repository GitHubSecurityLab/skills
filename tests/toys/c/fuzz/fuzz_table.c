#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* An allocation whose size comes from the input, for the allocation limit. */
void *volatile table;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  uint32_t entries;
  if (size < sizeof entries) return 0;
  memcpy(&entries, data, sizeof entries);
  table = malloc((size_t)entries * 16);
  free(table);
  return 0;
}
