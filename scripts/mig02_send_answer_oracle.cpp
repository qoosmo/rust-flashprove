// Derive CPU SEND answers from the pinned verifier's claim and table indexing.
#include <cstdio>
#include "iop/send.h"

using namespace blk;

static void print_answers(const Codes &codes, unsigned main_degree, unsigned main_rows,
                          unsigned mask_rows, unsigned answers) {
  OracleShape shape;
  shape.main_rows = main_rows;
  shape.main_deg = main_degree;
  shape.code = main_rows ? 0 : NONE_ID;
  shape.mask_rows = mask_rows;
  shape.mask_code = mask_rows ? 0 : NONE_ID;
  shape.answers = answers;
  Table main(main_degree, main_rows, 8);
  Table mask(E_DEGREE, mask_rows, 4);
  for (size_t i = 0; i < main.a.size(); ++i) main.a[i] = F{20 + i};
  for (size_t i = 0; i < mask.a.size(); ++i) mask.a[i] = F{60 + i};
  u64 word = 100;
  for (const PadPlace &place : Send::pad(codes, shape)) {
    Table &table = place.part == Part::MAIN ? main : mask;
    E value = E::zero();
    for (unsigned limb = 0; limb < table.deg; ++limb) value.c[limb] = F{word++};
    table.set_entry(place.index, value);
  }
  Statement statement(codes);
  const auto oracle = statement.sent(shape);
  for (unsigned i = 0; i < answers; ++i) {
    SampleSeed seed;
    // All oracles use the first coordinates of the same six-coordinate draw.
    for (unsigned j = 0; j < 6; ++j)
      seed.z.push_back(E{F{2 + i + j}, F{3 + j}, F{7 + i}});
    seed.beta = E{F{11 + i}, F{2}, F{3}};
    const Row row = Send::form(statement, oracle, seed, i);
    E value = E::zero();
    for (Part part : {Part::MAIN, Part::MASK}) {
      const Table &table = part == Part::MAIN ? main : mask;
      for (size_t r = 0; r < table.rows; ++r)
        for (size_t c = 0; c < table.len; ++c)
          value = value + row.coefficient(oracle, part, r + (c << table.log_rows)) * table.at(r, c);
    }
    std::printf("%llu %llu %llu\n", (unsigned long long)value.c[0].v,
                (unsigned long long)value.c[1].v, (unsigned long long)value.c[2].v);
  }
}

int main() {
  Codes codes;
  codes.base.push_back(Code{4, 8, 2});
  codes.mask.push_back(Code{3, 4, 2});
  print_answers(codes, 1, 3, 0, 2);
  print_answers(codes, E_DEGREE, 3, 0, 1);
  print_answers(codes, 1, 0, 3, 1);
  print_answers(codes, 1, 3, 2, 2);
}
