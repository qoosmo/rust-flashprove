// Fresh FOLD mask from pinned fold_mask_table, EngineCpu::commit and EngineCpu::open.
#include <cstdio>
#include <cstdlib>
#include "engine/engine_cpu.h"
#include "iop/fold_rounds.h"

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

static E ext(u64 a, u64 b, u64 c) {
  E value;
  if (!F_from_word(a, value.c[0]) || !F_from_word(b, value.c[1]) || !F_from_word(c, value.c[2])) std::abort();
  return value;
}

int main() {
  const unsigned k = 3, h = 1;
  const Code code{5, 7, 2};
  OracleTreeShape shape;
  shape.log_n = shape.log_n_zk = code.log_n;
  shape.main_symbols = {0};
  shape.mask_symbols = {6};
  shape.tree_number = 3;
  u8 start[DIGEST_BYTES];
  std::fill(start, start + DIGEST_BYTES, 7);
  digest_from_bytes(start, shape.run);
  std::fill(start, start + DIGEST_BYTES, 9);
  digest_from_bytes(start, shape.parameters);

  std::vector<E> w;
  for (u64 i = 0; i < 2 * k + 1; ++i) w.push_back(ext(i + 3, i * i, 2 * i + 1));
  OraclePart part;
  part.mask_code = code;
  part.mask = Table(3, 1 << h, code.ell);
  const auto table = fold_mask_table(k, h, code.ell, w);
  for (size_t i = 0; i < table.size(); ++i) part.mask.set_entry(i, table[i]);
  part.mask_tail = Table(3, 1 << h, code.r);
  for (u64 i = 0; i < 4; ++i) part.mask_tail.set_entry(i, ext(i + 50, 3 * i, 7 + i));
  EngineCpu cpu;
  VectorCoins coins;
  Digest root;
  CommitId id = cpu.commit({part}, shape, coins, root);
  const auto draws = std::vector<u64>{31, 0, 31};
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
