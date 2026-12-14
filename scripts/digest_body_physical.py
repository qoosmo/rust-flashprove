#!/usr/bin/env python3
"""Digest all normalized feed-forward physical coefficients without storing the traces."""

from collections import Counter
import hashlib
import re
import sys


def main():
    terms = {}
    ends = {}
    trace = sys.stdin.buffer
    for line in trace:
        if line == b"YES\n" or line.startswith(b"WITHIN LIMITS:"):
            print(line.decode().strip(), file=sys.stderr)
        if match := re.fullmatch(rb"G(\d+)_REQ_TERM (\d+) (\w+) (\d+) (\d+) (\d+)\n", line):
            group, born, name, ordinal, rows, columns = match.groups()
            key = int(group), int(born), name.decode(), int(ordinal)
            rows, columns = int(rows), int(columns)
            if key in terms or min(rows, columns) <= 0:
                raise ValueError(f"invalid coefficient term {key}")
            prefix = b"G" + group + b"_REQ_VALUE "
            digest = hashlib.sha256()
            for _ in range(rows + columns):
                value = trace.readline()
                if not value.startswith(prefix):
                    raise ValueError(f"truncated coefficients for {key}")
                digest.update(value[len(prefix):])
            terms[key] = rows, columns, digest.hexdigest()
        elif match := re.fullmatch(rb"G(\d+)_REQ_END (\d+)\n", line):
            group, count = map(int, match.groups())
            if group in ends:
                raise ValueError(f"duplicate end for G{group}")
            ends[group] = count

    for group in range(1, 12):
        born = group * 2
        counts = Counter((b, name) for g, b, name, _ in terms if g == group)
        expected = {(born, "U3"): 1, (born, "ZZ"): 4, (born, "BZ"): 3, (born - 2, "M7"): 1}
        expected.update({(born, f"M{i}"): 1 for i in range(8)})
        if counts != expected or ends.get(group) != 17:
            raise ValueError(f"G{group}: incomplete factor inventory {counts}")
        for (b, name), count in counts.items():
            if any((group, b, name, i) not in terms for i in range(count)):
                raise ValueError(f"G{group}: missing ordinal for {(b, name)}")

    if len(terms) != 187 or len(ends) != 11:
        raise ValueError("unexpected group inventory")
    for key, value in sorted(terms.items()):
        print(*key, *value)
    print("BODY_PHYSICAL_DIGESTS", len(terms), sum(rows + cols for rows, cols, _ in terms.values()))


if __name__ == "__main__":
    main()
