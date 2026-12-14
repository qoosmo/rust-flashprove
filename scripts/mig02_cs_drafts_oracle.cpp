// Pinned switch_drafts and switch_rows vectors for the no-kept CPU carry.
#define BLK_PLANS_BY_HAND_FOR_A_TEST
#include <cstdio>
#include "engine/engine_cpu.h"
#include "iop/cs.h"
#include "toy/toy_coins.h"

using namespace blk;

static E word(u64 x) { return E::from(F{x}); }
static void emit(const E &x) {
  std::printf("%llu %llu %llu\n", (unsigned long long)x.c[0].v,
              (unsigned long long)x.c[1].v, (unsigned long long)x.c[2].v);
}

int main() {
  Codes codes{{{4, 2, 6}, {6, 32, 4}}, {{3, 2, 4}, {6, 32, 4}}};
  Setting setting = setting_goldilocks();
  Plan plan(setting);
  Binder binder(9, plan);
  binder.configuration(Digest{});
  const Public<Codes> bound = binder.parameter("codes", codes);
  ToyCoins coins(37);
  Writer file;
  ProverRounds rounds(binder, random_digest(coins), file);
  EngineCpu engine;
  ProverContext prover(bound, rounds, engine, coins);
  SingleRows input;
  input.code = 0;
  input.mask_code = 0;
  input.masks = 2;
  input.target = word(90);
  input.c.add_entry(0, word(2));
  input.d = {{word(5), word(6)}, {word(7), word(8)}};
  SingleRowsWitness witness;
  Table m(3, 1, 2);
  for (size_t i = 0; i < 2; ++i) m.set(0, i, word(10 + i));
  witness.main = engine.put(m);
  witness.main_tail = Table(3, 1, 6);
  for (size_t i = 0; i < 6; ++i) witness.main_tail.set(0, i, word(20 + i));
  witness.mask = {{word(30), word(31)}, {word(40), word(41)}};
  witness.mask_tail = {{word(50), word(51), word(52), word(53)}, {word(60), word(61), word(62), word(63)}};
  const PositionList at = PositionList::from_draws({15, 8, 0, 8}, 4);
  std::vector<E> symbols;
  for (u64 x : at.all()) {
    symbols.push_back(word(10 + x) * E::from(F{1} - F{3}));
    symbols.push_back(E{{F{20 + (x & 7)}, F{30}, F{40}}});
    symbols.push_back(E{{F{120 + (x & 7)}, F{130}, F{140}}});
  }
  for (bool mask : {false, true}) {
    SwitchTarget target;
    target.shape.code = 1;
    target.shape.main_rows = mask ? 1 : 2;
    target.shape.main_deg = 3;
    target.shape.mask_rows = mask ? 1 : 0;
    target.shape.mask_code = mask ? 1 : NONE_ID;
    target.shape.answers = 1;
    target.main = Cut{Part::MAIN, 0, 0};
    target.rest = Cut{mask ? Part::MASK : Part::MAIN, 0, mask ? 0u : 1u};
    switch_target_check(prover.st, input, target);
    const auto drafts = switch_drafts(prover, input, witness, target, false);
    Table main = engine.get(drafts[0].main);
    for (size_t r = 0; r < main.rows; ++r)
      for (size_t j = 0; j < main.len; ++j) emit(main.at(r, j));
    for (size_t r = 0; r < drafts[0].mask.rows; ++r)
      for (size_t j = 0; j < drafts[0].mask.len; ++j) emit(drafts[0].mask.at(r, j));
    const auto oracle = prover.st.sent(target.shape);
    const auto rows = switch_rows(prover.st, input, target, oracle, {}, at, symbols);
    for (const Row &row : rows) {
      emit(row.target);
      for (u64 j = 0; j < main.entries(); ++j) emit(row.coefficient(oracle, Part::MAIN, j));
      for (u64 j = 0; j < drafts[0].mask.entries(); ++j) emit(row.coefficient(oracle, Part::MASK, j));
    }
  }
}
