// Reference for two standalone SEND rounds with a fixed committed root.
#include <cstdio>
#include "chain/chain.h"
#include "iop/send.h"

using namespace blk;

static void print_hex(const u8 *bytes, size_t length) {
  for (size_t i = 0; i < length; ++i) std::printf("%02x", unsigned(bytes[i]));
  std::puts("");
}

int main(int argc, char **) {
  const bool positions = argc == 2;
  FirstQuery query;
  query.label = 7;
  u8 config[32];
  for (auto &byte : config) byte = 7;
  digest_from_bytes(config, query.parameters);
  u8 salt[32];
  for (auto &byte : salt) byte = 8;
  digest_from_bytes(salt, query.salt);
  const std::string statement_bytes = "CPU SEND rounds";
  query.statement.assign(statement_bytes.begin(), statement_bytes.end());
  Chain chain(query);

  // Root from the fixed CPU oracle assembly fixture in writes_standalone_send_rounds.
  const char *root_hex = "16603738ca69fe723069efec192489e694db014f54ad2dd4b2ee74a8a625f1ae";
  u8 root[32];
  for (size_t i = 0; i < 32; ++i) {
    unsigned byte = 0;
    if (std::sscanf(root_hex + 2*i, "%2x", &byte) != 1) return 1;
    root[i] = u8(byte);
  }
  auto roots = chain.message();
  roots.push(root, sizeof(root));
  chain.close(roots, ChainKind::SEED);

  Codes codes;
  codes.base.push_back(Code{4, 8, 2});
  OracleShape shape;
  shape.code = 0;
  shape.main_rows = 3;
  shape.main_deg = 1;
  shape.answers = 2;
  Table table(1, 3, 8);
  for (size_t i = 0; i < 18; ++i) table.a[i] = F{20 + i};
  u64 pad = 100;
  for (const PadPlace &place : Send::pad(codes, shape))
    table.set_entry(place.index, E::from(F{pad++}));
  Statement statement(codes);
  OracleId oracle = statement.sent(shape);
  u8 payload[48];
  for (unsigned i = 0; i < 2; ++i) {
    SampleSeed seed;
    for (unsigned j = 0; j < 5; ++j) seed.z.push_back(chain.draw_E());
    seed.beta = chain.draw_E_nonzero();
    const Row row = Send::form(statement, oracle, seed, i);
    E answer = E::zero();
    for (size_t r = 0; r < table.rows; ++r)
      for (size_t c = 0; c < table.len; ++c)
        answer = answer + row.coefficient(oracle, Part::MAIN, r + (c << table.log_rows)) * table.at(r, c);
    E_to_bytes(answer, payload + 24*i);
  }
  auto answers = chain.message();
  answers.push(payload, sizeof(payload));
  u64 nonce = 0;
  if (positions) {
    const auto prefix = Chain::prefix(answers, ChainKind::POSITIONS, 8);
    while (!chain.step(prefix, nonce, 8)) ++nonce;
    if (nonce > 65535) return 1;
  } else {
    chain.close(answers, ChainKind::EMPTY);
  }
  u8 final[32];
  digest_to_bytes(chain.value(), final);
  print_hex(root, sizeof(root));
  print_hex(payload, sizeof(payload));
  print_hex(final, sizeof(final));
  if (positions) {
    const u8 wire[2] = {u8(nonce), u8(nonce >> 8)};
    print_hex(wire, sizeof(wire));
    for (int i = 0; i < 3; ++i)
      std::printf("%llu\n", (unsigned long long)chain.draw_position(4));
    u8 challenge[24];
    E_to_bytes(chain.draw_E(), challenge);
    print_hex(challenge, sizeof(challenge));
  }
}
