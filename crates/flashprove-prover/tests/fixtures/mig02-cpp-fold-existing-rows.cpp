// Reference for the old-mask and kept-row terms of pinned FOLD.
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

  std::vector<E> d, mu;
  for (u64 i = 0; i < 12; ++i) {
    d.push_back(ext(i + 2, 5, i * i));
    mu.push_back(ext(7, i * i, i + 1));
  }
  const E kept = ext(13, 7, 2);
  FoldProverRounds<E> rounds(3, 1, 6, mask, d, mu, kept);
  const E epsilon = ext(3, 5, 7);
  FoldVerifierRounds<E> verifier(rounds.mask_sum(), epsilon, inner(left, right) + inner(d, mu) + kept);
  print(rounds.mask_sum());
  rounds.start(epsilon);
  const std::vector<E> gamma{ext(2, 3, 5), ext(4, 6, 9), ext(7, 11, 13)};
  for (const E& challenge : gamma) {
    const auto coefficients = rounds.round(pair_products(left, right));
    print(coefficients[0]);
    print(coefficients[2]);
    verifier.round(coefficients[0], coefficients[2], challenge);
    rounds.bind(challenge);
    fold_low_once(left, challenge);
    fold_low_once(right, challenge);
    print(verifier.claim());
  }
  const auto end = rounds.end();
  for (const E& x : end.d) print(x);
  for (const E& x : end.mu) print(x);
  print(fold_kept_factor(epsilon, gamma));
}
