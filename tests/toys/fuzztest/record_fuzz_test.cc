#include <cstdlib>
#include <cstring>
#include <string>

#include "fuzztest/fuzztest.h"
#include "gtest/gtest.h"
#include "src/record.h"

// Recursion as in many parsers. 3,000 levels need a few hundred KiB of stack:
// harmless, but over FuzzTest's own limit on Linux, 128 KiB.
__attribute__((noinline)) static int Recurse(const std::string& data, int levels) {
  char frame[128] = {data.empty() ? 'x' : data[levels % data.size()]};
  if (levels == 0) return frame[0];
  return Recurse(data, levels - 1) + frame[levels % 128];
}
static volatile int sum;

void ParsesWithoutCrashing(const std::string& data) {
  sum = Recurse(data, 3000);
  std::string name;
  ParseRecord(data, &name);
}
FUZZ_TEST(RecordTest, ParsesWithoutCrashing)
    .WithDomains(fuzztest::Arbitrary<std::string>())
    .WithSeeds({std::string("REC1\x03" "abc", 8)});

// A fuzz test with state leaking between inputs, for the gate's leak check:
// only inputs after the first in a process take this path.
static int calls;

static int StalePath() { return calls * 2; }

void ParsesLeaky(const std::string& data) {
  if (calls++ > 0) StalePath();
  std::string name;
  ParseRecord(data, &name);
}
FUZZ_TEST(RecordTest, ParsesLeaky).WithDomains(fuzztest::Arbitrary<std::string>());

// A write to a wild address, which must not look like a null dereference.
void WritesWild(const std::string&) { *reinterpret_cast<volatile int*>(0x41414140) = 1; }
FUZZ_TEST(RecordTest, WritesWild).WithDomains(fuzztest::Arbitrary<std::string>());

// A real stack overflow.
void OverflowsStack(const std::string& data) { sum = Recurse(data, 1 << 30); }
FUZZ_TEST(RecordTest, OverflowsStack).WithDomains(fuzztest::Arbitrary<std::string>());

// A fuzz test that leaks on inputs starting with "LK", its seed included, for
// the leak triage: FuzzTest checks for leaks only at exit.
__attribute__((noinline)) static char* CopyPrefix(const std::string& data) {
  char* prefix = static_cast<char*>(malloc(3));
  memcpy(prefix, data.data(), 2);
  prefix[2] = 0;
  return prefix;
}

void LeaksMemory(const std::string& data) {
  sum = Recurse(data, 3000);
  if (data.size() < 2) return;
  char* prefix = CopyPrefix(data);
  if (data[0] == 'L' && data[1] == 'K') return;
  free(prefix);
}
FUZZ_TEST(RecordTest, LeaksMemory)
    .WithDomains(fuzztest::Arbitrary<std::string>())
    .WithSeeds({std::string("LK")});
