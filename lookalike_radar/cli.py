"""Command-line entry point for lookalike-radar.

    python -m lookalike_radar example.com
    python -m lookalike_radar yourbank.com --out report.csv --format csv
    python -m lookalike_radar yourbank.com --registered-only --no-http
"""
from __future__ import annotations

import argparse
import csv
import json
import sys

from .generate import generate
from .check import check_many

_BANDS = {"HIGH": "\033[91m", "MEDIUM": "\033[93m", "LOW": "\033[90m"}
_RESET = "\033[0m"


def _progress(done: int, total: int) -> None:
    pct = int(done / total * 100)
    print(f"\r  checking {done}/{total} ({pct}%)", end="", file=sys.stderr, flush=True)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="lookalike-radar",
        description="Find registered, live, mail-capable lookalikes of a domain.")
    ap.add_argument("domain", help="the brand domain to protect, e.g. example.com")
    ap.add_argument("--out", help="write full results to this file")
    ap.add_argument("--format", choices=["csv", "json"], default="csv",
                    help="output file format (default: csv)")
    ap.add_argument("--registered-only", action="store_true",
                    help="only show candidates that resolve (exist)")
    ap.add_argument("--no-http", action="store_true",
                    help="skip HTTP probing (faster, DNS/MX only)")
    ap.add_argument("--no-combosquat", action="store_true",
                    help="skip secure-/-login style combosquats")
    ap.add_argument("--timeout", type=float, default=3.0, help="per-lookup timeout (s)")
    ap.add_argument("--workers", type=int, default=40, help="concurrent lookups")
    ap.add_argument("--limit", type=int, help="cap number of candidates checked")
    args = ap.parse_args(argv)

    candidates = generate(args.domain, include_combosquat=not args.no_combosquat)
    if args.limit:
        candidates = candidates[:args.limit]
    print(f"Generated {len(candidates)} lookalike candidates for {args.domain}.",
          file=sys.stderr)

    findings = check_many(candidates, timeout=args.timeout, workers=args.workers,
                          http=not args.no_http, progress=_progress)
    print("", file=sys.stderr)

    shown = [f for f in findings if f.resolves] if args.registered_only else findings
    live = [f for f in findings if f.resolves]
    mailable = [f for f in live if f.has_mx]

    print(f"\n{'RISK':<5} {'BAND':<7} {'DOMAIN':<34} {'IP':<16} MX  HTTP  TYPE")
    print("-" * 86)
    for f in shown:
        if not args.registered_only and not f.resolves and f.risk == 0:
            continue
        colour = _BANDS.get(f.band, "")
        mx = "yes" if f.has_mx else " - "
        http = str(f.http_status) if f.http_status else " - "
        print(f"{colour}{f.risk:<5} {f.band:<7} {f.domain:<34} "
              f"{(f.ip or '-'):<16} {mx:<3} {http:<5} {f.kind}{_RESET}")

    print("-" * 86)
    print(f"Summary: {len(candidates)} checked | {len(live)} registered | "
          f"{len(mailable)} mail-capable | "
          f"{sum(1 for f in findings if f.band == 'HIGH')} HIGH risk")

    if args.out:
        import os
        os.makedirs(os.path.dirname(args.out) or ".", exist_ok=True)
        rows = [f.as_dict() for f in findings]
        if args.format == "json":
            with open(args.out, "w", encoding="utf-8") as fh:
                json.dump(rows, fh, indent=2)
        else:
            with open(args.out, "w", newline="", encoding="utf-8") as fh:
                writer = csv.DictWriter(fh, fieldnames=list(rows[0].keys()))
                writer.writeheader()
                writer.writerows(rows)
        print(f"Wrote {len(rows)} rows to {args.out}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
