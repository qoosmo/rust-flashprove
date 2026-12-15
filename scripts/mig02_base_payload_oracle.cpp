// Pinned transcript and field arithmetic for the BASE masked-row payload.
#include <cstdio>
#include <string>
#include "chain/chain.h"
using namespace blk;

static E word(u64 value) { return E::from(F{value}); }

static void emit(E value) {
  u8 bytes[24];
  E_to_bytes(value, bytes);
  for (u8 byte : bytes) std::printf("%02x", unsigned(byte));
}

int main(int argc, char **) {
  FirstQuery query;
  query.label = 9;
  u8 bytes[32];
  std::fill(bytes, bytes + 32, 7);
  digest_from_bytes(bytes, query.parameters);
  std::fill(bytes, bytes + 32, 8);
  digest_from_bytes(bytes, query.salt);
  const std::string statement = "CPU BASE";
  query.statement.assign(statement.begin(), statement.end());
  Chain chain(query);
  const E target = word(3) * word(13) + word(4) * word(17) + word(6) * word(19);
  u8 target_bytes[24];
  E_to_bytes(target, target_bytes);
  auto message = chain.message();
  if (argc == 2) {
    u8 root[32];
    std::fill(root, root + 32, 6);
    message.push(root, sizeof(root));
    for (u8 byte : root) std::printf("%02x", unsigned(byte));
  }
  message.push(target_bytes, sizeof(target_bytes));
  chain.close(message, ChainKind::ALGEBRAIC);
  const E lambda = chain.draw_E();
  emit(target);
  for (const auto &term : {std::pair<u64, u64>{13, 2}, {17, 3}, {19, 5}, {23, 7}, {29, 11}})
    emit(word(term.first) + lambda * word(term.second));
  std::puts("");
}
