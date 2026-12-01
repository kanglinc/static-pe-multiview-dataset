#!/usr/bin/env python3
"""Validate the fixed dataset manifests and optionally check referenced files."""

from __future__ import annotations

import argparse
import csv
from datetime import datetime
import hashlib
from pathlib import Path
import re
import sys


DATASET = Path(__file__).resolve().parents[1]
EXPECTED = {
    "train_benign.csv": 42466,
    "train_mal.csv": 46334,
    "val_benign.csv": 35019,
    "val_mal.csv": 38209,
    "test_benign.csv": 72971,
    "test_mal.csv": 79617,
}
HELD_OUT_FAMILIES = {"berbew", "virlock"}
SHA256 = re.compile(r"[0-9a-fA-F]{64}\Z")


def digest_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def validate_checksums() -> None:
    checksum_file = DATASET / "SHA256SUMS"
    entries: dict[str, str] = {}
    for line in checksum_file.read_text(encoding="utf-8").splitlines():
        digest, name = line.split(maxsplit=1)
        entries[name.strip()] = digest
    expected_names = {f"manifests/{name}" for name in EXPECTED}
    if set(entries) != expected_names:
        raise ValueError("SHA256SUMS must list exactly the six split manifests")
    for name, digest in entries.items():
        if not SHA256.fullmatch(digest) or digest_file(DATASET / name) != digest.lower():
            raise ValueError(f"Checksum mismatch: {name}")


def validate_manifests(require_binaries: bool, require_programs: bool) -> None:
    seen: dict[str, str] = {}
    missing: dict[str, int] = {"binaries": 0, "programs": 0}
    examples: list[str] = []
    required_columns = {"sha256", "out", "timestamp", "positives", "family", "system", "cfg_node"}

    for filename, expected_count in EXPECTED.items():
        path = DATASET / "manifests" / filename
        is_malicious = filename.endswith("_mal.csv")
        count = 0
        with path.open("r", encoding="utf-8-sig", newline="") as stream:
            rows = csv.DictReader(stream)
            if not required_columns.issubset(rows.fieldnames or ()):
                raise ValueError(f"Required columns are missing from {filename}")
            for count, row in enumerate(rows, start=1):
                identity = (row["sha256"] or "").strip().lower()
                if not SHA256.fullmatch(identity):
                    raise ValueError(f"Invalid SHA-256 in {filename}, row {count + 1}")
                if identity in seen:
                    raise ValueError(f"Duplicate sample in {filename} and {seen[identity]}")
                seen[identity] = filename
                try:
                    datetime.strptime(row["timestamp"], "%Y-%m-%d")
                    positives = int(row["positives"])
                except (TypeError, ValueError) as exc:
                    raise ValueError(f"Invalid timestamp or label in {filename}, row {count + 1}") from exc
                if (is_malicious and positives <= 15) or (not is_malicious and positives != 0):
                    raise ValueError(f"Label rule mismatch in {filename}, row {count + 1}")
                family = (row["family"] or "").strip().casefold()
                if filename.startswith("train_") and family in HELD_OUT_FAMILIES:
                    raise ValueError(f"Held-out family appears in {filename}")
                out_value = (row["out"] or "").strip()
                if not out_value:
                    raise ValueError(f"Empty out in {filename}, row {count + 1}")
                if require_programs and not (path.parent / Path(out_value).expanduser()).is_file():
                    missing["programs"] += 1
                    if len(examples) < 3:
                        examples.append(f"{filename}: {out_value}")
                if require_binaries:
                    binary_rel = (row.get("path") or f"../binaries/{identity}").strip()
                    if not (path.parent / Path(binary_rel).expanduser()).is_file():
                        missing["binaries"] += 1
                        if len(examples) < 3:
                            examples.append(f"{filename}: {binary_rel}")
        if count != expected_count:
            raise ValueError(f"{filename}: expected {expected_count}, found {count}")
        print(f"{filename}: {count:,}")

    if any(missing.values()):
        raise FileNotFoundError(f"Missing referenced files: {missing}; examples: {examples}")
    print(f"Total: {len(seen):,} distinct samples")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--skip-checksums", action="store_true",
                        help="Validate edited manifests without comparing release checksums.")
    parser.add_argument("--require-binaries", action="store_true",
                        help="Check that the PE files referenced by path exist.")
    parser.add_argument("--require-programs", action="store_true",
                        help="Check that the ProgramSSA files referenced by out exist.")
    args = parser.parse_args()
    try:
        if not args.skip_checksums:
            validate_checksums()
        validate_manifests(args.require_binaries, args.require_programs)
    except (OSError, ValueError, csv.Error) as exc:
        print(f"Validation failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
