// Test vectors from pinned upstream EngineCpu::commit and EngineCpu::open.
#include <cstdio>
#include <cstdlib>
#include "engine/engine_cpu.h"

using namespace blk;

struct VectorCoins : Coins {
  u64 next = 9000;
  void fill(F *out, size_t n) override {
    for (size_t i = 0; i < n; ++i)
      if (!F_from_word(next++, out[i])) std::abort();
  }
  void bytes(u8 *out, size_t n) override {
    for (size_t i = 0; i < n; ++i) out[i] = static_cast<u8>(i / 40 * 31 + i % 40);
  }
};

static Table table(unsigned degree, size_t rows, size_t coefficients, u64 base) {
  Table result(degree, rows, coefficients);
  for (size_t i = 0; i < result.a.size(); ++i)
    if (!F_from_word(base + 13 * i, result.a[i])) std::abort();
  return result;
}

static void test_case(bool mixed) {
  OracleTreeShape shape;
  shape.log_n = mixed ? 3 : 2;
  shape.log_n_zk = 2;
  shape.main_symbols = mixed ? std::vector<size_t>{2, 3} : std::vector<size_t>{0};
  shape.mask_symbols = mixed ? std::vector<size_t>{3, 0} : std::vector<size_t>{3};
  shape.tree_number = 3;
  u8 start[DIGEST_BYTES];
  std::fill(start, start + DIGEST_BYTES, 7);
  digest_from_bytes(start, shape.run);
  std::fill(start, start + DIGEST_BYTES, 9);
  digest_from_bytes(start, shape.parameters);

  EngineCpu cpu;
  std::vector<OraclePart> parts(shape.main_symbols.size());
  if (mixed) {
    parts[0].code = Code{3, 3, 1};
    parts[0].main = cpu.put(table(1, 2, 3, 30));
    parts[1].code = Code{3, 2, 2};
    parts[1].main = cpu.put(table(3, 1, 2, 300));
  }
  parts[0].mask_code = Code{2, 2, 1};
  parts[0].mask = table(3, 1, 2, 3000);
  parts[0].mask_tail = table(3, 1, 1, 4000);

  VectorCoins coins;
  Digest root;
  CommitId id = cpu.commit(parts, shape, coins, root);
  const auto draws = mixed ? std::vector<u64>{7, 4, 0, 4} : std::vector<u64>{3, 1, 1};
  const auto list = PositionList::from_draws(draws, shape.log_n);
  Opening opening;
  cpu.open(id, list, opening);
  if (!check_opening(root, shape, list, opening)) std::abort();
  Writer writer;
  write_opening(writer, shape, list, opening);

  u8 digest[DIGEST_BYTES];
  digest_to_bytes(root, digest);
  for (u8 byte : digest) std::printf("%02x", static_cast<unsigned>(byte));
  std::puts("");
  for (size_t i = 0; i < writer.size(); ++i)
    std::printf("%02x", static_cast<unsigned>(writer.data()[i]));
  std::puts("");
  cpu.close(id);
}

int main() {
  test_case(true);
  test_case(false);
}
