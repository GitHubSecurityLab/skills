#include <stddef.h>
#include <stdint.h>
#include <unistd.h>

/* A harness for AFL++'s timeouts. Every input takes the same path: most sleep
 * for 50 ms, and one in 16 hangs. An AFL++ instance that stops the short
 * sleeps too loses the hang. */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  static volatile unsigned ms[16] = {0, 60000, [2 ... 15] = 50};
  if (size) usleep(1000 * ms[data[0] % 16]);
  return 0;
}
