// Generate the mask-only compound SEND fixture with pinned FlashProve 9e2bdd8f.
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
  const std::vector<OracleShape> shapes{
      {"first", NONE_ID, 0, 1, 3, 0, 2}, {"second", NONE_ID, 0, 1, 2, 0, 1}};

  std::vector<Table> masks;
  for (const OracleShape &shape : shapes)
    masks.push_back(Send::fresh_mask(codes, shape, coins));

  for (size_t i = 0; i < shapes.size(); ++i)
    for (const PadPlace &pad : Send::pad(codes, shapes[i]))
      masks[i].set_entry(pad.index, coins.e());

  std::vector<Table> tails;
  for (const OracleShape &shape : shapes) {
    Table &tail = tails.emplace_back(E_DEGREE, shape.mask_rows, codes.mask[shape.mask_code].r);
    coins.fill(tail.a.data(), tail.a.size());
  }

  for (const CoinDraw &draw : coins.ledger())
    std::printf("%u %d %llu\n", draw.stream, draw.elements,
                static_cast<unsigned long long>(draw.count));
  auto print_table = [](const Table &table) {
    for (size_t j = 0; j < table.a.size(); ++j)
      std::printf("%s%llu", j == 0 ? "" : " ", static_cast<unsigned long long>(table.a[j].v));
    std::printf("\n");
  };
  for (size_t i = 0; i < shapes.size(); ++i) {
    print_table(masks[i]);
    print_table(tails[i]);
  }
}
