// Test vectors from the pinned FlashProve CPU row encoder.
#include <cstdio>
#include <cstdlib>
#include <vector>
#include "code/code.h"
#include "iop/message.h"

int main() {
  using namespace blk;
  for (const Code code : {Code{2, 1, 0}, Code{4, 5, 2}, Code{4, 8, 8}, Code{6, 11, 3}}) {
    const u64 p = UINT64_C(0xffffffff00000001);
    std::vector<F> message(code.ell), tail(code.r), word(code.n());
    for (size_t j = 0; j < message.size(); ++j)
      if (!F_from_word(p - 1 - j * 3, message[j])) std::abort();
    for (size_t j = 0; j < tail.size(); ++j)
      if (!F_from_word(1000 + j * 17, tail[j])) std::abort();
    encode(code, message.data(), tail.data(), word.data());
    Writer writer;
    for (F value : word) writer.put(value);
    std::printf("%u %zu %zu ", code.log_n, code.ell, code.r);
    for (size_t j = 0; j < writer.size(); ++j)
      std::printf("%02x", static_cast<unsigned>(writer.data()[j]));
    std::puts("");
  }
}
