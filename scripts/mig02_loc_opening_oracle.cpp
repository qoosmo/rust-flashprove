// File-only LOC opening vector from pinned C++ EngineCpu and write_opening.
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include "engine/engine_cpu.h"
#include "iop/single_rows.h"

using namespace blk;

struct VectorCoins : Coins {
  void fill(F *out, size_t count) override {
    for (size_t i = 0; i < count; ++i) out[i] = F{500 + i};
  }
  void bytes(u8 *out, size_t count) override {
    for (size_t i = 0; i < count; ++i) out[i] = static_cast<u8>(i * 17 + 3);
  }
};

static Table table(unsigned degree, size_t length, u64 first) {
  Table values(degree, 1, length);
  for (size_t i = 0; i < values.a.size(); ++i) values.a[i] = F{first + i};
  return values;
}

int main(int argc, char **argv) {
  const bool adopt = argc == 2 && std::strcmp(argv[1], "adopt") == 0;
  const PositionList original = PositionList::from_draws({15, 8, 0, 8}, 4);
  Digest run, configuration;
  u8 digest[DIGEST_BYTES];
  std::fill(digest, digest + DIGEST_BYTES, 7);
  digest_from_bytes(digest, run);
  std::fill(digest, digest + DIGEST_BYTES, 9);
  digest_from_bytes(digest, configuration);
  const Codes codes{{Code{4, 2, 6}}, {Code{3, 2, 4}}};
  Statement statement(codes);
  TreeBook book(40, run, configuration);
  OracleShape main, mask;
  main.code = 0;
  main.main_rows = 1;
  mask.mask_rows = 1;
  mask.answers = adopt ? 1 : 0;
  std::vector<OracleId> ids;
  book.enter(statement, {{main, 0}, {mask, 0}, {mask, 1}}, ids);

  Writer proof;
  std::vector<Opening> openings;
  for (u32 tree = 0; tree < 2; ++tree) {
    const OracleTreeShape &shape = book.tree(tree).shape;
    VectorCoins coins;
    EngineCpu cpu;
    std::vector<OraclePart> parts(shape.main_symbols.size());
    if (tree == 0) {
      parts[0].code = Code{4, 2, 6};
      parts[0].main = cpu.put(table(1, 2, 10));
    }
    OraclePart &mask = parts.back();
    mask.mask_code = Code{3, 2, 4};
    mask.mask = table(3, 2, 20 + 100 * tree);
    mask.mask_tail = table(3, 4, 30 + 100 * tree);
    Digest root;
    const CommitId id = cpu.commit(parts, shape, coins, root);
    book.set_root(tree, root);
    const PositionList own = tree == 0 ? original : original.short_list(3);
    Opening opening;
    cpu.open(id, own, opening);
    if (!check_opening(root, shape, own, opening)) std::abort();
    write_opening(proof, shape, own, opening);
    cpu.close(id);
    openings.push_back(std::move(opening));
  }
  if (adopt) {
    Statement continued(codes);
    TreeBook target(40, configuration, configuration);
    std::vector<OracleId> target_ids;
    target.enter(continued, {{mask, 0}}, target_ids);
    target.adopt(0, book.tree(1));
    book.count_opening(statement, 1);
    *book.tree(1).positions += book.list_for(1, original).size();
    target.count_opening(continued, 0);
    *target.tree(0).positions += target.list_for(0, original).size();
    if (target.tree(0).shape.tree_number != 1 ||
        *book.tree(1).lists != 2 || *book.tree(1).positions != 4 ||
        *target.tree(0).lists != 2 || *target.tree(0).positions != 4)
      std::abort();
    Writer adopted;
    write_opening(adopted, target.tree(0).shape, target.list_for(0, original), openings[1]);
    for (size_t i = 0; i < adopted.size(); ++i)
      std::printf("%02x", static_cast<unsigned>(adopted.data()[i]));
    std::puts("");
    return 0;
  }
  if (argc == 2) {
    Opened opened;
    book.sort_out(statement, ids, original, {0, 1}, openings, opened);
    auto print_symbol = [](const E &value) {
      std::printf("%llu %llu %llu\n", (unsigned long long)value.c[0].v,
                  (unsigned long long)value.c[1].v, (unsigned long long)value.c[2].v);
    };
    for (const auto &oracle : opened.of)
      for (const auto &column : oracle) {
        for (const E &value : column.main) print_symbol(value);
        for (const E &value : column.mask) print_symbol(value);
      }
    for (bool kept : {false, true}) {
      SingleRows input;
      input.layout.k = 1;
      input.layout.h = 0;
      input.layout.members = {ids[0], ids[1]};
      input.layout.kept = {kept, false};
      input.layout.main_first = {0, 0};
      input.layout.mask_first = {0, 0};
      input.gamma = {E::from(F{3})};
      input.fresh = ids[2];
      input.masks = 2;
      input.kept_rows = kept ? 1 : 0;
      for (const E &value : single_rows_symbols(input, opened, original.size())) print_symbol(value);
    }
    return 0;
  }
  for (size_t i = 0; i < proof.size(); ++i)
    std::printf("%02x", static_cast<unsigned>(proof.data()[i]));
  std::puts("");
}
