// Test-only H821 wire vector. Build against the pinned upstream blocks headers.
#include <algorithm>

#include <cstdio>
#include <cstdlib>
#include <iterator>

#include "tree/opening.h"

using namespace blk;

struct VectorCoins : Coins {
  void fill(F *, size_t) override { std::abort(); }
  void bytes(u8 *out, size_t n) override {
    for (size_t i = 0; i < n; ++i)
      out[i] = static_cast<u8>((i / 40) * 31 + i % 40);
  }
};

int main() {
  OracleTreeShape shape;
  shape.log_n = 3;
  shape.main_symbols = {11};
  shape.mask_symbols = {0};
  shape.tree_number = 3;
  u8 start[DIGEST_BYTES];
  std::fill(std::begin(start), std::end(start), 7);
  digest_from_bytes(start, shape.run);
  std::fill(std::begin(start), std::end(start), 9);
  digest_from_bytes(start, shape.parameters);

  VectorCoins coins;
  OracleTree tree(shape, coins);
  auto fetch = [&](u64 x, std::vector<F> &column) {
    column.resize(shape.width());
    for (size_t j = 0; j < column.size(); ++j) {
      if (!F_from_word(x * 1000 + j, column[j])) std::abort();
    }
  };

  std::vector<F> column;
  for (u64 x = 0; x < (1ull << shape.log_n); ++x) {
    fetch(x, column);
    tree.set_leaf(x, column.data(), column.size());
  }
  const auto root = tree.finish();
  u8 digest[DIGEST_BYTES];
  digest_to_bytes(root, digest);
  for (u8 b : digest) std::printf("%02x", static_cast<unsigned>(b));
  std::puts("");

  const auto list = PositionList::from_draws({7, 0, 5, 5}, shape.log_n);
  Opening opening;
  tree.open(list, opening, fetch);
  if (!check_opening(root, shape, list, opening)) return 1;
  Writer writer;
  write_opening(writer, shape, list, opening);
  for (size_t i = 0; i < writer.size(); ++i)
    std::printf("%02x", static_cast<unsigned>(writer.data()[i]));
  std::puts("");
}
