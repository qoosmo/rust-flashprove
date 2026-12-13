// Test vectors from pinned upstream Send::fresh_mask and Goldilocks admission.
#include <cstdio>
#include <cstdlib>
#include "iop/send.h"

using namespace blk;

struct VectorCoins : Coins {
  void fill(F *out, size_t n) override {
    for (size_t i = 0; i < n; ++i)
      if (!F_from_word(i + 1, out[i])) std::abort();
  }
  void bytes(u8 *, size_t) override { std::abort(); }
};

int main() {
  const char *separator = "";
  for (u64 word : {0ULL, 0xffffffff00000000ULL, 0xffffffff00000001ULL, 0xffffffffffffffffULL, 9ULL}) {
    F value;
    if (F_from_word(word, value)) {
      std::printf("%s%llu", separator, (unsigned long long)value.v);
      separator = " ";
    }
  }
  std::puts("");
  Codes codes;
  codes.mask.push_back(Code{3, 4, 2});
  VectorCoins coins;
  OracleShape shape;
  shape.mask_rows = 3;
  shape.answers = 2;
  const auto table = Send::fresh_mask(codes, shape, coins);
  for (size_t i = 0; i < table.a.size(); ++i) {
    if (i) std::printf(" ");
    std::printf("%llu", (unsigned long long)table.a[i].v);
  }
  std::puts("");
}
