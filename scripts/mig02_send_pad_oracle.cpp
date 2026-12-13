// Test vectors from the pinned upstream SEND pad geometry and CPU table placement.
#include <cstdio>
#include "iop/send.h"

using namespace blk;

static void print_table(const Codes &codes, unsigned degree, bool mask) {
  OracleShape shape;
  shape.main_rows = mask ? 0 : 3;
  shape.main_deg = mask ? 1 : degree;
  shape.code = mask ? NONE_ID : 0;
  shape.mask_rows = mask ? 3 : 0;
  shape.answers = 2;
  Table table(degree, 3, 8);
  for (F &value : table.a) value = F{42};
  u64 word = 100;
  for (const PadPlace &place : Send::pad(codes, shape)) {
    E value = E::zero();
    for (unsigned limb = 0; limb < degree; ++limb) value.c[limb] = F{word++};
    table.set_entry(place.index, value);
  }
  for (size_t i = 0; i < table.a.size(); ++i)
    std::printf("%s%llu", i ? " " : "", (unsigned long long)table.a[i].v);
  std::puts("");
}

int main() {
  Codes codes;
  codes.base.push_back(Code{4, 8, 2});
  codes.mask.push_back(Code{4, 8, 2});
  print_table(codes, 1, false);
  print_table(codes, E_DEGREE, false);
  print_table(codes, E_DEGREE, true);
}
