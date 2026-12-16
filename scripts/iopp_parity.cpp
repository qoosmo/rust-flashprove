// Test bridge compiled against the pinned FlashProve blocks directory.
#define BLK_PLANS_BY_HAND_FOR_A_TEST
#include "iop/tests/iopp_cases.h"
#include <fstream>
#include <iterator>
#include <string>

using namespace blk;

static IoppPublic bind_fixture(Binder &binder, const IoppWorld &world) {
  return iopp_toy_bind(binder, world, 0);
}

static bool decide_fixture(VerifierRounds &channel, const IoppPublic &bound, Notes *) {
  VerifierContext verifier(bound.codes, channel);
  std::vector<OracleId> ids;
  if (!send_verify(verifier, channel.get(bound.notices), ids)) return false;
  const GroupId group = verifier.st.new_group("initial", 0, 0);
  verifier.st.join(group, ids.at(0));
  return iopp_verify(verifier, group, bound.stages, bound.choice);
}

int main(int argc, char **argv) {
  if (argc != 4) return 2;
  const std::string mode = argv[3];
  if (mode != "standalone" && mode != "rider") return 2;
  IoppWorld world;
  world.choice.masks_ride = mode == "rider";
  world.codes.base = {Code{6, 8, 4}, Code{8, 4, 4}};
  world.codes.mask = {Code{6, 4, 4}, Code{6, 32, 4}, Code{8, 128, 4}};
  world.stages = {{0, 0, 1, 0}, {1, 1, 1, 0}, {1, 2, 0, 0}};
  OracleNotice notice;
  notice.shape.name = "member";
  notice.shape.code = 0;
  notice.shape.main_rows = 2;
  notice.shape.main_deg = 3;
  notice.shape.mask_rows = 1;
  notice.shape.mask_code = 0;
  notice.shape.answers = 1;
  world.notices = {notice};

  Plan plan = toy_empty_plan(1);
  plan.send_root("member");
  toy_plan_sample(plan, world.codes, {notice.shape}, 1);
  toy_plan_iopp(plan, world.codes, world.stages, 1, world.choice, false, 1);
  const Planned completed = plan;
  if (std::string(argv[1]) == "context") {
    Binder binder(17, completed);
    bind_fixture(binder, world);
    Writer out;
    out.put(binder.configuration_digest());
    out.put(binder.parameters_digest());
    const std::vector<u8> &statement = binder.statement_bytes();
    std::ofstream file(argv[2], std::ios::binary);
    file.write(reinterpret_cast<const char *>(out.data()), out.size());
    file.write(reinterpret_cast<const char *>(statement.data()), statement.size());
    return file ? 0 : 2;
  }
  if (std::string(argv[1]) != "verify") return 2;
  std::ifstream file(argv[2], std::ios::binary);
  if (!file) return 2;
  const std::vector<u8> proof((std::istreambuf_iterator<char>(file)), std::istreambuf_iterator<char>());
  const char *why = nullptr;
  const bool ok = run_verifier(17, completed, world, bind_fixture, decide_fixture, proof.data(), proof.size(), &why);
  if (!ok) std::fprintf(stderr, "%s\n", why);
  return ok ? 0 : 1;
}
