// Group FOLD witness layout using the pinned FOLD algebra.
#include <cstdio>
#include "field/field.h"
#include "iop/fold_algebra.h"

using namespace blk;

static E ext(u64 a, u64 b, u64 c) {
  E value;
  value.c[0] = F{a};
  value.c[1] = F{b};
  value.c[2] = F{c};
  return value;
}

static std::vector<E> values(size_t count, u64 start) {
  std::vector<E> data;
  for (u64 i = 0; i < count; ++i) data.push_back(ext(start + i, i * i, 2 * i + 1));
  return data;
}

static void place(std::vector<E>& group, size_t rows, size_t first, size_t count, const std::vector<E>& part) {
  for (size_t c = 0; c < part.size() / count; ++c)
    for (size_t r = 0; r < count; ++r) group[first + r + rows * c] = part[r + count * c];
}

static void print(const std::vector<E>& row) {
  for (const E& x : row)
    std::printf("%llu %llu %llu\n", static_cast<unsigned long long>(x.c[0].v),
                static_cast<unsigned long long>(x.c[1].v), static_cast<unsigned long long>(x.c[2].v));
}

int main() {
  const std::vector<E> gamma{ext(2, 3, 5), ext(4, 6, 9), ext(7, 11, 13)};
  std::vector<E> main(8 * 4, E::zero()), main_tail(8 * 2, E::zero());
  place(main, 8, 0, 3, values(12, 20));
  place(main, 8, 6, 1, values(4, 40));
  place(main_tail, 8, 0, 3, values(6, 60));
  place(main_tail, 8, 6, 1, values(2, 80));
  print(fold_low(main, gamma.data(), 3));
  print(fold_low(main_tail, gamma.data(), 3));

  const auto w = values(7, 220);
  for (unsigned h : {0, 1, 3}) {
    const size_t rows = size_t(1) << h;
    std::vector<E> mask(rows * 8, E::zero()), mask_tail(rows * 3, E::zero());
    place(mask, rows, 0, 1, values(8, 100));
    place(mask_tail, rows, 0, 1, values(3, 120));
    if (h != 0) {
      place(mask, rows, rows - 1, 1, values(8, 140));
      place(mask_tail, rows, rows - 1, 1, values(3, 160));
    }
    print(fold_low(mask, gamma.data(), h));
    print(fold_low(fold_mask_table(3, h, 8, w), gamma.data(), h));
    print(fold_low(mask_tail, gamma.data(), h));
    print(fold_low(values(rows * 3, 240), gamma.data(), h));
  }
}
