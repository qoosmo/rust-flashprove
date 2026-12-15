// Numbered standalone FOLD private draws, commitment and opening from pinned C++.
#include <cstdio>
#include <cstdlib>
#include "engine/engine_cpu.h"
#include "coins/coins.h"
#include "iop/fold.h"

using namespace blk;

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

  u8 process[32]{};
  for (unsigned i = 0; i < sizeof process; ++i) process[i] = i;
  StreamCoins coins(coin_key_from_bytes(process), CoinContext{5, 0x81902, 1, 3});
  FoldShape fold;
  fold.layout.k = k;
  fold.layout.h = h;
  const FoldMask fresh = fold_mask_make(fold, coins);
  const auto& w = fresh.coefficients();
  OraclePart part;
  part.mask_code = code;
  part.mask = Table(3, 1 << h, code.ell);
  const auto table = fold_mask_table(k, h, code.ell, w);
  for (size_t i = 0; i < table.size(); ++i) part.mask.set_entry(i, table[i]);
  part.mask_tail = Table(3, 1 << h, code.r);
  coins.fill(part.mask_tail.a.data(), part.mask_tail.a.size());
  EngineCpu cpu;
  Digest root;
  CommitId id = cpu.commit({part}, shape, coins, root);
  const auto draws = std::vector<u64>{31, 0, 31};
  const auto list = PositionList::from_draws(draws, shape.log_n);
  Opening opening;
  cpu.open(id, list, opening);
  if (!check_opening(root, shape, list, opening)) std::abort();
  Writer writer;
  write_opening(writer, shape, list, opening);

  for (const CoinDraw& draw : coins.ledger())
    std::printf("%u %d %llu\n", draw.stream, draw.elements,
                static_cast<unsigned long long>(draw.count));
  for (const E& value : w)
    for (const F& limb : value.c) std::printf("%llu ", static_cast<unsigned long long>(limb.v));
  std::puts("");
  for (const F& limb : part.mask_tail.a) std::printf("%llu ", static_cast<unsigned long long>(limb.v));
  std::puts("");

  u8 digest[DIGEST_BYTES];
  digest_to_bytes(root, digest);
  for (u8 byte : digest) std::printf("%02x", static_cast<unsigned>(byte));
  std::puts("");
  for (size_t i = 0; i < writer.size(); ++i)
    std::printf("%02x", static_cast<unsigned>(writer.data()[i]));
  std::puts("");
  cpu.close(id);
}
