// Reference for the fresh-mask specialization of the pinned FOLD prover.
#include <cstdio>
#include "field/field.h"
#include "iop/fold_rounds.h"

using namespace blk;

static E ext(u64 a, u64 b, u64 c) {
  E value;
  value.c[0] = F{a};
  value.c[1] = F{b};
  value.c[2] = F{c};
  return value;
}

static void print(const E& value) {
  std::printf("%llu %llu %llu\n", static_cast<unsigned long long>(value.c[0].v),
              static_cast<unsigned long long>(value.c[1].v),
              static_cast<unsigned long long>(value.c[2].v));
}

int main() {
  std::vector<E> left, right, mask;
  for (u64 i = 0; i < 8; ++i) {
    left.push_back(ext(i + 1, 3, i * i));
    right.push_back(ext(5, i * i, i + 2));
  }
  for (u64 i = 0; i < 7; ++i) mask.push_back(ext(i + 5, i * i, 2));

  const std::vector<E> empty_old_mask(7, E::zero());
  FoldProverRounds<E> rounds(3, 0, 7, mask, empty_old_mask, empty_old_mask);
  const E epsilon = ext(3, 5, 7);
  FoldVerifierRounds<E> verifier(rounds.mask_sum(), epsilon, inner(left, right));
  print(rounds.mask_sum());
  rounds.start(epsilon);
  for (const E& challenge : {E::zero(), ext(4, 6, 9), E::one()}) {
    const auto coefficients = rounds.round(pair_products(left, right));
    print(coefficients[0]);
    print(coefficients[2]);
    verifier.round(coefficients[0], coefficients[2], challenge);
    rounds.bind(challenge);
    fold_low_once(left, challenge);
    fold_low_once(right, challenge);
    print(verifier.claim());
  }
}
