#!/usr/bin/env python3
"""
Synchronize the canonical C99 + SIMD core (`c/include`, `c/src`) into standalone
package vendor directories required for crates.io, PyPI sdist, and zero-Makefile `go get`.

Targets:
  - bindings/rust/polaron-sys/vendor/c/{include,src}
  - bindings/python/vendor/c/{include,src}
  - bindings/go/polaron/c_core/{include,src}

Usage:
  python3 scripts/sync_vendor.py          # sync all vendor directories from c/
  python3 scripts/sync_vendor.py --check  # fail non-zero if any vendored file drifted (CI)
"""

from __future__ import annotations

import argparse
import hashlib
import shutil
import sys
from pathlib import Path
from typing import Dict, List

REPO_ROOT = Path(__file__).resolve().parents[1]
C_ROOT = REPO_ROOT / "c"

VENDOR_TARGETS: List[Path] = [
    REPO_ROOT / "bindings" / "rust" / "polaron-sys" / "vendor" / "c",
    REPO_ROOT / "bindings" / "python" / "vendor" / "c",
    REPO_ROOT / "bindings" / "go" / "polaron" / "c_core",
]


def canonical_files() -> Dict[Path, Path]:
    """Return mapping {relative_path_under_c: absolute_source_path}."""
    files: Dict[Path, Path] = {}
    inc_h = C_ROOT / "include" / "polaron.h"
    files[Path("include/polaron.h")] = inc_h
    for p in sorted((C_ROOT / "src").iterdir()):
        if p.is_file() and p.suffix in (".c", ".h"):
            files[Path("src") / p.name] = p
    return files


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def sync_target(target: Path, canon: Dict[Path, Path]) -> None:
    if target.exists():
        shutil.rmtree(target)
    for rel, src in canon.items():
        dst = target / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)


def check_target(target: Path, canon: Dict[Path, Path]) -> List[str]:
    errs: List[str] = []
    if not target.exists():
        return [f"Missing vendor directory: {target.relative_to(REPO_ROOT)}"]

    existing = {
        p.relative_to(target)
        for p in target.rglob("*")
        if p.is_file()
    }
    expected = set(canon.keys())

    for extra in sorted(existing - expected):
        errs.append(f"Unexpected extra file in {target.relative_to(REPO_ROOT)}: {extra}")
    for missing in sorted(expected - existing):
        errs.append(f"Missing vendored file in {target.relative_to(REPO_ROOT)}: {missing}")
    for rel in sorted(expected & existing):
        if sha256_file(target / rel) != sha256_file(canon[rel]):
            errs.append(f"Drifted vendored file: {(target / rel).relative_to(REPO_ROOT)}")
    return errs


def main() -> None:
    parser = argparse.ArgumentParser(description="Sync or check vendored libpolaron C sources.")
    parser.add_argument("--check", action="store_true", help="Check parity without modifying files")
    args = parser.parse_args()

    canon = canonical_files()

    if args.check:
        all_errs: List[str] = []
        for target in VENDOR_TARGETS:
            all_errs.extend(check_target(target, canon))
        if all_errs:
            for e in all_errs:
                print(f"[DRIFT] {e}", file=sys.stderr)
            print("Run `python3 scripts/sync_vendor.py` to resynchronize.", file=sys.stderr)
            sys.exit(1)
        print(
            f"[PASS] All {len(VENDOR_TARGETS)} standalone vendor trees match c/ "
            f"({len(canon)} files each, SHA-256 verified)."
        )
        return

    for target in VENDOR_TARGETS:
        sync_target(target, canon)
        print(f"Synced {len(canon)} files -> {target.relative_to(REPO_ROOT)}")


if __name__ == "__main__":
    main()
