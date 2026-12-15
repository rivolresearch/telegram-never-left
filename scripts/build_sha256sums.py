#!/usr/bin/env python3
"""
Generate SHA256SUMS.txt covering all immutable repository artifacts
(sha256sum -c compatible format, sorted POSIX relative paths).

Sealed scope:
  - Root docs & metadata: README.md, METHODOLOGY.md, RECEIPTS.md, LICENSE, requirements.txt
  - All CSV datasets under data/onchain/ and data/offchain/
  - All Python scripts under scripts/
  - Any final PNG/SVG visual exhibits present under figures/

Usage:
    python scripts/build_sha256sums.py
"""
import hashlib
import pathlib
import sys

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent

ROOT_FILES = [
    "LICENSE",
    "METHODOLOGY.md",
    "README.md",
    "RECEIPTS.md",
    "requirements.txt",
]


def sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def collect_targets() -> list[pathlib.Path]:
    targets: list[pathlib.Path] = []
    for name in ROOT_FILES:
        p = REPO_ROOT / name
        if p.is_file():
            targets.append(p)
    data_dir = REPO_ROOT / "data"
    if data_dir.is_dir():
        targets.extend(sorted(data_dir.rglob("*.csv")))
    scripts_dir = REPO_ROOT / "scripts"
    if scripts_dir.is_dir():
        targets.extend(sorted(scripts_dir.glob("*.py")))
    figure_globs = [
        ("figures/graphs", "graph_*.png"),
        ("figures/graphs", "graph_*.svg"),
        ("figures/charts", "chart_*.png"),
        ("figures/charts", "chart_*.svg"),
        ("figures/receipts", "receipt_*.png"),
        ("figures/receipts", "receipt_*.svg"),
    ]
    for sub, pat in figure_globs:
        d = REPO_ROOT / sub
        if d.is_dir():
            targets.extend(sorted(d.glob(pat)))
    # Deduplicate and sort canonically by POSIX relative path
    unique = {p.relative_to(REPO_ROOT).as_posix(): p for p in targets}
    return [unique[k] for k in sorted(unique.keys())]


def main() -> int:
    targets = collect_targets()
    lines = []
    for p in targets:
        rel = p.relative_to(REPO_ROOT).as_posix()
        lines.append(f"{sha256_file(p)}  {rel}")
    out = REPO_ROOT / "SHA256SUMS.txt"
    out.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    print(f"Wrote {out.name} with {len(lines)} SHA-256 entries.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
