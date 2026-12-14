// Generate the SEND mask fixture against pinned FlashProve 9e2bdd8f.
// The fixed process key is for this test only.
#include "coins/coins.h"
#include "iop/send.h"
#include <cstdio>
#include <vector>

int main() {
  using namespace blk;
  u8 process[32]{};
  for (unsigned i = 0; i < sizeof process; ++i) process[i] = i;
  StreamCoins coins(coin_key_from_bytes(process), CoinContext{5, 0x81902, 1, 3});
  const Codes codes{{}, {{4, 8, 2}}};
  const OracleShape shape{"mask", NONE_ID, 0, 1, 3, 0, 2};

  Table mask = Send::fresh_mask(codes, shape, coins);
  const u32 mask_draw = coins.last_draw();
  std::vector<u64> excluded;
  const auto pads = Send::pad(codes, shape);
  std::vector<u32> pad_draws;
  for (const PadPlace &pad : pads) {
    const E value = coins.e();
    pad_draws.push_back(coins.last_draw());
    mask.set_entry(pad.index, value);
    const u64 row = pad.index & ((u64(1) << mask.log_rows) - 1);
    const u64 column = pad.index >> mask.log_rows;
    for (unsigned limb = 0; limb < E_DEGREE; ++limb)
      excluded.push_back((row * mask.len + column) * E_DEGREE + limb);
  }
  Table tail(E_DEGREE, shape.mask_rows, codes.mask[0].r);
  coins.fill(tail.a.data(), tail.a.size());
  const u32 tail_draw = coins.last_draw();

  for (const CoinDraw &draw : coins.ledger())
    std::printf("%u %d %llu\n", draw.stream, draw.elements,
                static_cast<unsigned long long>(draw.count));
  for (const auto &table : {mask, tail}) {
    for (const F &word : table.a)
      std::printf("%llu ", static_cast<unsigned long long>(word.v));
    std::printf("\n");
  }
  if (coins.not_the_coins(mask_draw, mask.a.data(), mask.a.size(), excluded) != 0 ||
      coins.not_the_coins(tail_draw, tail.a.data(), tail.a.size(), {}) != 0)
    return 1;
  for (size_t i = 0; i < pads.size(); ++i) {
    const E value = mask.entry(pads[i].index);
    if (coins.not_the_coins(pad_draws[i], value.c, E_DEGREE, {}) != 0) return 1;
  }
  return 0;
}
