// File-only LOC opening vector from pinned C++ EngineCpu and write_opening.
#include <cstdio>
#include <cstdlib>
#include "engine/engine_cpu.h"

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

int main() {
  const PositionList original = PositionList::from_draws({15, 8, 0, 8}, 4);
  Writer proof;
  for (u32 tree = 0; tree < 2; ++tree) {
    OracleTreeShape shape;
    shape.tree_number = tree;
    shape.log_n = tree == 0 ? 4 : 3;
    shape.log_n_zk = 3;
    shape.main_symbols = tree == 0 ? std::vector<size_t>{1, 0} : std::vector<size_t>{0};
    shape.mask_symbols = tree == 0 ? std::vector<size_t>{0, 3} : std::vector<size_t>{3};
    u8 digest[DIGEST_BYTES];
    std::fill(digest, digest + DIGEST_BYTES, 7);
    digest_from_bytes(digest, shape.run);
    std::fill(digest, digest + DIGEST_BYTES, 9);
    digest_from_bytes(digest, shape.parameters);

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
    const PositionList own = tree == 0 ? original : original.short_list(3);
    Opening opening;
    cpu.open(id, own, opening);
    if (!check_opening(root, shape, own, opening)) std::abort();
    write_opening(proof, shape, own, opening);
    cpu.close(id);
  }
  for (size_t i = 0; i < proof.size(); ++i)
    std::printf("%02x", static_cast<unsigned>(proof.data()[i]));
  std::puts("");
}
