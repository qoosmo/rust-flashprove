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

int main(int argc, char **) {
  Codes codes{{{4, 2, 6}, {6, 32, 4}, {6, 2, 4}}, {{3, 2, 4}, {6, 32, 4}}};
  Setting setting = setting_goldilocks();
  Plan plan(setting);
  if (argc == 2) {
    plan.send_root("kept");
    auto &positions = plan.close("kept positions", RoundKind::POSITIONS, ErrorKind::QUERY,
                                 Bound((u64)0), Priced::ON_THE_CALLERS_WORD);
    positions.draw_positions = 2;
    positions.log_n = 4;
  }
  Binder binder(9, plan);
  Digest configuration{};
  configuration.w[0] = 77;
  binder.configuration(configuration);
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
  if (argc == 2) {
    OracleDraft prior;
    prior.shape.code = 0;
    prior.shape.main_rows = 2;
    prior.shape.main_deg = 3;
    prior.shape.answers = 1;
    Table table(3, 2, 2);
    for (size_t i = 0; i < 4; ++i)
      table.set(i / 2, i % 2, E{{F{100 + i}, F{110 + i}, F{120 + i}}});
    prior.main = engine.put(table);
    const auto old = send_oracles(prover, {prior})[0];
    const auto place = prover.book.place(old);
    const Table tail = engine.tail(prover.commit[place.tree], place.part);
    for (size_t row = 0; row < tail.rows; ++row)
      for (size_t j = 0; j < tail.len; ++j) emit(tail.at(row, j));
    input.layout.members = {old};
    input.layout.kept = {true};
    input.kept_rows = 2;
    SwitchTarget target;
    target.shape.code = 2;
    target.shape.main_rows = 1;
    target.shape.main_deg = 3;
    target.shape.mask_rows = 1;
    target.shape.mask_code = 1;
    target.shape.answers = 1;
    target.main = Cut{Part::MAIN, 0, 0};
    target.rest = Cut{Part::MASK, 0, 0};
    OracleShape replacement = prior.shape;
    replacement.code = 2;
    target.kept.push_back({replacement, 0, true});
    switch_target_check(prover.st, input, target);
    const auto drafts = switch_drafts(prover, input, witness, target, false);
    const Table main = engine.get(drafts[0].main);
    const Table &mask = drafts[0].mask;
    const Table kept = engine.get(drafts[1].main);
    for (const Table *t : {&main, &mask, &kept})
      for (size_t row = 0; row < t->rows; ++row)
        for (size_t j = 0; j < t->len; ++j) emit(t->at(row, j));
    return 0;
  }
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
