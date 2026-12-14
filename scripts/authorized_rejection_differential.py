#!/usr/bin/env python3
"""Compare end-to-end C++ and Rust outcomes on pinned small and full-size fixtures."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
from pathlib import Path
import runpy
import struct
import subprocess
import tempfile

from differential_smoke import PINNED_UPSTREAM, final_line

HELPER = "examples/rejected-proofs/try_altered_copies.py"
EXTENDED_TABLE = "every_kind_of_item.tsv"
PORTABLE_BOUNDARIES = frozenset(("K16", "K21", "E09", "E20", "P19", "P20", "P21", "Y03"))
FILES = (
    "ivk/key.bin", "ivk/leaf/0.bin", "example.proof", "example.req",
    "example.y", "config/policy.txt", "config/layout.txt", "config/KL.bin",
)


def run(command):
    return subprocess.run(command, capture_output=True, text=True, timeout=1200)


def pinned_file(upstream, name):
    result = subprocess.run(
        ["git", "-C", upstream, "show", f"{PINNED_UPSTREAM}:{name}"],
        capture_output=True, check=True,
    )
    return result.stdout


def verify_fixture(upstream, fixture):
    manifest = pinned_file(upstream, f"examples/{fixture.name}/SHA256SUMS")
    hashes = dict(line.split()[::-1] for line in manifest.decode().splitlines())
    for name in (*FILES, "ID.txt"):
        actual = hashlib.sha256((fixture / name).read_bytes()).hexdigest()
        if actual != hashes[name]:
            raise ValueError(f"fixture differs from pinned manifest: {fixture / name}")


def compare(args, upstream_case, fixture, auth, policy, case):
    name, changes, identity, expected = case
    config_digest, leaf_root = auth
    with tempfile.TemporaryDirectory(prefix="flashprove-rejection-") as scratch:
        directory = Path(scratch)
        cpp_exit, cpp_output = upstream_case(args.cpp, directory, changes, identity)
        cpp_line = cpp_output[-1]

        paths = [directory / path if path in changes else fixture / path for path in FILES]
        mode = "verify-clipped" if policy else "verify"
        result = run([
            args.rust, mode, *paths, identity, config_digest, leaf_root, "0", *policy,
        ])

    expected_exit = int(expected.startswith("NO: "))
    if expected_exit == 1:
        # The Rust CLI currently groups verifier errors under this exit status.
        # Distinguish ordinary refusals here from internal or invocation errors.
        rust_line = final_line(result.stderr)
        rust_ok = (
            result.returncode == 5
            and rust_line.startswith((
                "NOT CHECKED: global verification: Input(",
                "NOT CHECKED: global verification: Configuration(",
                "NOT CHECKED: global verification: Authorization(",
                "NOT CHECKED: global verification: Key(",
                "NOT CHECKED: global verification: Link(",
                "NOT CHECKED: global verification: Inference(",
                "NOT CHECKED: invalid policy: ",
            ))
            and "panic" not in result.stderr.lower()
        )
    else:
        rust_line = final_line(result.stdout)
        rust_ok = result.returncode == 0 and rust_line == expected

    ok = rust_ok and (cpp_exit, cpp_line) == (expected_exit, expected)
    return ok, f"{fixture.name} / {name}: C++={cpp_line}; Rust={rust_line}"


def full_size_boundary_rows(table, fixture):
    # Select rows whose original byte preconditions also apply to the full-size files.
    rows = [
        row for row in table.read_text().splitlines()
        if row.split(":", 1)[0] in PORTABLE_BOUNDARIES
    ]
    if len(rows) != len(PORTABLE_BOUNDARIES):
        raise ValueError("missing portable rows in pinned mutation table")
    request = (fixture / "example.req").read_bytes()
    reply = (fixture / "example.y").read_bytes()
    if len(request) < 12 or len(request) % 4 or len(reply) != 4:
        raise ValueError(f"invalid request or reply shape: {fixture}")
    # A request stores T tokens, then r and e, as little-endian u32 words.
    tokens = len(request) // 4 - 2
    policy = (fixture / "config/policy.txt").read_text()
    sizes = [int(line.split()[1]) for line in policy.splitlines() if line.startswith("V ")]
    if len(sizes) != 1:
        raise ValueError(f"expected one vocabulary size: {fixture}")
    vocabulary = sizes[0]

    def replace(case, file, source, offset, value, expected):
        original = source[offset:offset + 4].hex()
        replacement = struct.pack("<I", value).hex()
        rows.append(
            f"{case}\t{file}\tbyte {offset}\tput {replacement} over {original}\tNO: {expected}"
        )

    replace(
        "R03: checked positions exceed the context", "example.req",
        request, len(request) - 4, tokens + 1, "statement-range",
    )
    replace(
        "R04: last request token is one past the vocabulary", "example.req",
        request, (tokens - 1) * 4, vocabulary, "token-range",
    )
    replace(
        "Y02: next token is one past the vocabulary", "example.y",
        reply, 0, vocabulary, "token-range",
    )
    return "\n".join(rows) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("upstream", "cpp", "rust", "fixture-helper"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    parser.add_argument("--jobs", type=int, default=2)
    parser.add_argument("--full-size", action="store_true", help="apply the pinned mutation tables to the full-size profiles")
    parser.add_argument("--profile", choices=("accepted-proof", "accepted-proof-clipped-gap", "full-size", "full-size-clipped-gap"))
    parser.add_argument("--rejections-only", action="store_true")
    parser.add_argument(
        "--full-size-boundaries",
        action="store_true",
        help="run the portable and geometry-derived extended boundary cases",
    )
    parser.add_argument(
        "--extended",
        action="store_true",
        help="run the pinned byte-specific table for the small exact fixture",
    )
    parser.add_argument(
        "--case",
        action="append",
        metavar="ID",
        help="select an extended table case by ID, for example K16 (repeatable)",
    )
    args = parser.parse_args()
    if args.full_size_boundaries:
        if args.extended or args.profile in ("accepted-proof", "accepted-proof-clipped-gap"):
            parser.error("--full-size-boundaries requires full-size profiles")
        args.full_size = True
    if args.extended:
        if args.full_size or args.profile not in (None, "accepted-proof"):
            parser.error("--extended requires the accepted-proof fixture")
        args.profile = "accepted-proof"
    elif args.case and not args.full_size_boundaries:
        parser.error("--case requires --extended or --full-size-boundaries")
    if args.full_size and args.profile and not args.profile.startswith("full-size"):
        parser.error("--full-size requires a full-size profile")
    if args.jobs < 1:
        parser.error("--jobs must be positive")
    for name in ("upstream", "cpp", "rust", "fixture_helper"):
        setattr(args, name, getattr(args, name).resolve(strict=True))

    if (args.upstream / HELPER).read_bytes() != pinned_file(args.upstream, HELPER):
        raise ValueError("upstream mutation helper differs from the pinned revision")
    upstream = runpy.run_path(str(args.upstream / HELPER))
    # The pinned upstream functions share one module environment. Give each
    # verification command a timeout without changing the mutation definitions.
    environment = upstream["cases"].__globals__

    def run_upstream(command):
        result = subprocess.run(
            command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=1200,
        )
        return result.returncode, result.stdout.strip().splitlines()

    environment["run"] = run_upstream
    stated_policy = upstream["stated_policy"]

    def fixture_policy():
        if environment["EXAMPLE"].name == "full-size":
            return [], "YES"
        return stated_policy()

    environment["stated_policy"] = fixture_policy
    passed = total = 0
    for profile, table in upstream["TABLES"].items():
        if args.full_size or (args.profile and args.profile.startswith("full-size")):
            profile = profile.replace("accepted-proof", "full-size")
            # Both full-size requests end at T and authenticate a next token.
            table = upstream["TABLES"]["accepted-proof"]
        if args.profile and args.profile != profile:
            continue
        if args.extended or args.full_size_boundaries:
            table = EXTENDED_TABLE
        fixture = args.upstream / "examples" / profile
        verify_fixture(args.upstream, fixture)
        environment["EXAMPLE"] = fixture
        stated_policy.cache_clear()
        table_path = args.upstream / "examples" / "rejected-proofs" / table
        if table_path.read_bytes() != pinned_file(args.upstream, str(table_path.relative_to(args.upstream))):
            raise ValueError(f"mutation table differs from pinned revision: {table_path}")
        identity = (fixture / "ID.txt").read_text().strip()
        auth_result = run([args.fixture_helper, "auth-pinned", fixture])
        auth_result.check_returncode()
        auth = final_line(auth_result.stdout).split()
        if len(auth) != 2 or any(len(digest) != 64 for digest in auth):
            raise ValueError(f"invalid fixture authorization for {profile}")
        policy_words, expected = fixture_policy()
        if args.full_size_boundaries:
            with tempfile.TemporaryDirectory(prefix="flashprove-boundaries-") as scratch:
                boundary_path = Path(scratch) / "boundaries.tsv"
                boundary_path.write_text(full_size_boundary_rows(table_path, fixture))
                cases = list(upstream["cases"](args.cpp, boundary_path))
        else:
            cases = list(upstream["cases"](args.cpp, table_path))
        if args.case:
            indexed = {case[0].split(":", 1)[0]: case for case in cases}
            unknown = set(args.case) - indexed.keys()
            if unknown:
                parser.error("unknown extended case IDs: " + ", ".join(sorted(unknown)))
            selected = set(args.case)
            cases = [case for case_id, case in indexed.items() if case_id in selected]
        if not args.rejections_only:
            cases.insert(0, ("unaltered proof", {}, identity, expected))
        with ThreadPoolExecutor(max_workers=args.jobs) as pool:
            def check(case):
                return compare(args, upstream["check"], fixture, auth, policy_words[1:], case)

            for ok, description in pool.map(check, cases):
                print(f"{'PASS' if ok else 'FAIL'} {description}", flush=True)
                passed += ok
                total += 1
    print(f"AUTHORIZED_REJECTION_DIFFERENTIAL={passed}/{total}")
    return int(passed != total)


if __name__ == "__main__":
    raise SystemExit(main())
