#!/usr/bin/env python3
"""Dataset generator for dnxpro tests (plan section 6, tools/).

Generates record sets sized past the RAM envelope so the scale-up
behavior can be exercised: zone counts, record counts, and a
domain-list blocklist file. Output goes to stdout or a file; the
caller feeds it to `dnxtool record put` / `dnxtool zone add` in
bounded batches, or to the import path.

Usage:
  dataset_generator.py records --zones 100 --records 10 [--seed 7]
  dataset_generator.py records --zones 200 --records 50          # 10x envelope
  dataset_generator.py blocklist --entries 200000 [--seed 7]
  dataset_generator.py hosts --entries 500

Each `records` row is one RRset of a given type under a generated zone
apex: `hostNNN.zoneNNN.example.lan. A 300 10.x.y.z`.
"""

import argparse
import random
import sys

DEFAULT_ZONES = 100
DEFAULT_RECORDS = 10
RTYPES = ("A", "AAAA", "CNAME", "MX", "TXT", "PTR", "SRV")


def gen_records(zones: int, records: int, seed: int) -> list[str]:
    rng = random.Random(seed)
    lines = []
    for z in range(zones):
        zone = f"zone{z:04d}.example.lan"
        lines.append(f"zone {zone} serial {z + 1}")
        for r in range(records):
            host = f"host{r:04d}.{zone}"
            rtype = rng.choice(RTYPES)
            if rtype == "A":
                rdata = f"10.{rng.randrange(256)}.{rng.randrange(256)}.{rng.randrange(1, 254)}"
            elif rtype == "AAAA":
                rdata = f"fd00::{z:x}:{r:x}"
            elif rtype == "CNAME":
                rdata = f"target{r:04d}.{zone}"
            elif rtype == "MX":
                rdata = f"10 mail.{zone}"
            elif rtype == "TXT":
                rdata = '"generated record"'
            elif rtype == "PTR":
                rdata = host
            else:  # SRV
                rdata = f"0 0 53 service.{zone}"
            lines.append(f"{host} {rtype} 300 {rdata}")
    return lines


def gen_blocklist(entries: int, seed: int) -> list[str]:
    rng = random.Random(seed)
    tlds = ("com", "net", "org", "io", "dev", "shop", "info")
    words = (
        "alpha", "beta", "gamma", "delta", "epsilon", "zeta", "eta",
        "theta", "iota", "kappa", "lambda", "mu", "nu", "xi", "omicron",
    )
    out = set()
    while len(out) < entries:
        name = (
            f"{rng.choice(words)}{rng.randrange(1000)}"
            f".{rng.choice(words)}{rng.randrange(100)}"
            f".{rng.choice(tlds)}"
        )
        out.add(name)
    return sorted(out)


def gen_hosts(entries: int, seed: int) -> list[str]:
    rng = random.Random(seed)
    lines = []
    for i in range(entries):
        lines.append(f"10.1.{i // 250}.{(i % 250) + 1} host{i:04d}.lan")
    return lines


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="kind", required=True)

    p_records = sub.add_parser("records")
    p_records.add_argument("--zones", type=int, default=DEFAULT_ZONES)
    p_records.add_argument("--records", type=int, default=DEFAULT_RECORDS)
    p_records.add_argument("--seed", type=int, default=7)

    p_block = sub.add_parser("blocklist")
    p_block.add_argument("--entries", type=int, default=200_000)
    p_block.add_argument("--seed", type=int, default=7)

    p_hosts = sub.add_parser("hosts")
    p_hosts.add_argument("--entries", type=int, default=500)
    p_hosts.add_argument("--seed", type=int, default=7)

    for sub_parser in (p_records, p_block, p_hosts):
        sub_parser.add_argument("-o", "--output", default="-",
                                help="output file (default stdout)")

    args = parser.parse_args()
    if args.kind == "records":
        lines = gen_records(args.zones, args.records, args.seed)
    elif args.kind == "blocklist":
        lines = gen_blocklist(args.entries, args.seed)
    else:
        lines = gen_hosts(args.entries, args.seed)

    if args.output == "-":
        sys.stdout.write("\n".join(lines) + "\n")
    else:
        with open(args.output, "w", encoding="ascii") as fh:
            fh.write("\n".join(lines) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
