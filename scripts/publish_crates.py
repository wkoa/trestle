#!/usr/bin/env python3
"""Publish all 24 Trestle crates to crates.io in verified topological DAG order.

Usage:
  python3 scripts/publish_crates.py             # Dry-run plan (prints exact publish waves)
  python3 scripts/publish_crates.py --execute   # Publish to crates.io (requires `cargo login` or CARGO_REGISTRY_TOKEN)
"""

from __future__ import annotations

import argparse
import pathlib
import subprocess
import sys
import time
import urllib.error
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parent.parent

# Strictly acyclic topological publish order verified by scripts/check_dag.py.
PUBLISH_ORDER = [
    # Wave 1 — zero internal workspace dependencies
    "cordon-core",
    "waybook-spec",
    "weir-hpke",
    "weir-policy",
    "weir-helper-proto",
    "telepane-proto",
    "workgraph-schema",
    "ferry-proto",
    "tallier-core",
    # Wave 2 — depends only on Wave 1
    "cordon-mcp",
    "cordon-tauri-bridge",
    "waybook-runtime",
    "weir-manifest",
    "telepane-capture",
    "telepane-input",
    "telepane-rtc",
    "telepane-ws",
    "ferry-lan",
    "tallier-bom",
    # Wave 3 — depends on Wave 1 + Wave 2
    "waybook-eval",
    "waybook-store",
    "waybook-cordon",
    "telepane-session",
    # Wave 4 — depends on Wave 3
    "waybook-cli",
]


def is_published(crate: str, version: str = "0.1.0") -> bool:
    req = urllib.request.Request(
        f"https://crates.io/api/v1/crates/{crate}/{version}",
        headers={"User-Agent": "trestle-publish (https://github.com/wkoa/trestle)"},
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status == 200
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return False
        raise


def main() -> int:
    parser = argparse.ArgumentParser(description="Publish Trestle workspace crates to crates.io in DAG order.")
    parser.add_argument("--execute", action="store_true", help="Actually publish crates to crates.io.")
    parser.add_argument("--version", default="0.1.0", help="Expected crate version to skip if already published.")
    parser.add_argument("--delay", type=int, default=25, help="Seconds to wait between publishes for crates.io index propagation.")
    args = parser.parse_args()

    print(f"Trestle crates.io publish plan ({len(PUBLISH_ORDER)} crates, execute={args.execute}):")
    for idx, crate in enumerate(PUBLISH_ORDER, start=1):
        print(f"  {idx:02d}. {crate}")

    if not args.execute:
        print("\nDry-run only. Authenticate via `cargo login` (from https://crates.io/settings/tokens), then re-run with `--execute`.")
        return 0

    for idx, crate in enumerate(PUBLISH_ORDER, start=1):
        if is_published(crate, args.version):
            print(f"[{idx:02d}/{len(PUBLISH_ORDER)}] {crate} v{args.version} already on crates.io — skipping.")
            continue
        print(f"\n[{idx:02d}/{len(PUBLISH_ORDER)}] Publishing {crate}...")
        proc = subprocess.run(["cargo", "publish", "-p", crate], cwd=ROOT)
        if proc.returncode != 0:
            print(f"Publish failed for {crate} (exit {proc.returncode}).", file=sys.stderr)
            return proc.returncode
        if idx < len(PUBLISH_ORDER):
            print(f"Waiting {args.delay}s for crates.io sparse index propagation...")
            time.sleep(args.delay)

    print("\nAll Trestle crates published successfully!")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
