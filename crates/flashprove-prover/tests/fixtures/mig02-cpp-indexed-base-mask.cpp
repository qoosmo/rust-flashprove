// Pinned BASE mask draw order, CPU commitment, and opening.
#include <cstdio>
#include "coins/coins.h"
#include "engine/engine_cpu.h"
#include "iop/base_case.h"

using namespace blk;
static void emit(const u8 *bytes, size_t len) {
  for (size_t i = 0; i < len; ++i) std::printf("%02x", unsigned(bytes[i]));
  std::puts("");
}

int main() {
  const Codes codes{{{4, 2, 2}}, {{3, 2, 2}}};
  OracleTreeShape shape;
  shape.log_n = 4;
  shape.log_n_zk = 3;
  shape.main_symbols = {3};
  shape.mask_symbols = {6};
  shape.tree_number = 3;
  u8 digest[DIGEST_BYTES];
  std::fill(digest, digest + DIGEST_BYTES, 7);
  digest_from_bytes(digest, shape.run);
  std::fill(digest, digest + DIGEST_BYTES, 9);
  digest_from_bytes(digest, shape.parameters);
  u8 key[32];
  for (size_t i = 0; i < sizeof key; ++i) key[i] = static_cast<u8>(i);
  StreamCoins coins(coin_key_from_bytes(key), CoinContext{5, 0x81902, 1, 3});
  EngineCpu cpu;
  const auto mask = base_mask_make(codes, 0, 0, 2, cpu, coins);
  const auto draft = base_mask_draft(0, 0, 2, 0, mask);
  OraclePart part;
  part.code = codes.base[0];
  part.main = draft.main;
  part.mask_code = codes.mask[0];
  part.mask = draft.mask;
  part.mask_tail = Table(3, 2, part.mask_code.r);
  coins.fill(part.mask_tail.a.data(), part.mask_tail.a.size());
  Digest root;
  const CommitId id = cpu.commit({part}, shape, coins, root);
  const auto at = PositionList::from_draws({15, 0, 15}, 4);
  Opening opening;
  cpu.open(id, at, opening);
  if (!check_opening(root, shape, at, opening)) std::abort();
  Writer bytes;
  write_opening(bytes, shape, at, opening);
  for (const auto &draw : coins.ledger())
    std::printf("%u %d %llu\n", draw.stream, draw.elements, (unsigned long long)draw.count);
  digest_to_bytes(root, digest);
  emit(digest, DIGEST_BYTES);
  emit(bytes.data(), bytes.size());
  cpu.close(id);
}
