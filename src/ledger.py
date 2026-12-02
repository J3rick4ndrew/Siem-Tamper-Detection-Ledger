#!/usr/bin/env python3
"""
SIEM Tamper-Evident Audit Ledger & Cryptographic Verifier
Chains exported Microsoft Sentinel CSV telemetry into a SHA-256 hash chain
with a Merkle root anchor to detect post-hoc record edits, deletions,
insertions, or chain rewrites.
"""

import argparse
import csv
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

# Avoid Windows C-long overflow while handling large AzureActivity JSON fields
csv.field_size_limit(10 * 1024 * 1024)

GENESIS_HASH = "0" * 64


def sha256_hex(data: str) -> str:
    return hashlib.sha256(data.encode("utf-8")).hexdigest()


def canonical_json(obj: dict) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def compute_block_hash(index: int, prev_hash: str, source_file: str, record: dict) -> str:
    payload = f"{index}|{prev_hash}|{source_file}|{canonical_json(record)}"
    return sha256_hex(payload)


def compute_merkle_root(hashes: list[str]) -> str:
    if not hashes:
        return GENESIS_HASH
    level = list(hashes)
    while len(level) > 1:
        if len(level) % 2 == 1:
            level.append(level[-1])  # Duplicate last hash if odd count
        level = [
            sha256_hex(level[i] + level[i + 1])
            for i in range(0, len(level), 2)
        ]
    return level[0]


def build_ledger(data_dir: Path, ledger_dir: Path) -> None:
    csv_files = sorted(data_dir.glob("*.csv"))
    if not csv_files:
        print(f"[ERROR] No CSV files found in {data_dir}")
        sys.exit(1)

    ledger_dir.mkdir(parents=True, exist_ok=True)
    ledger_path = ledger_dir / "audit_ledger.jsonl"
    anchor_path = ledger_dir / "anchor_manifest.json"

    prev_hash = GENESIS_HASH
    block_hashes: list[str] = []
    file_stats: dict[str, int] = {}
    index = 0

    with ledger_path.open("w", encoding="utf-8") as out_f:
        for csv_file in csv_files:
            row_count = 0
            # utf-8-sig strips the UTF-8 BOM that Azure Portal CSV exports include
            with csv_file.open("r", encoding="utf-8-sig", newline="") as in_f:
                reader = csv.DictReader(in_f)
                for row in reader:
                    clean_row = {k: (v if v is not None else "") for k, v in row.items()}
                    b_hash = compute_block_hash(index, prev_hash, csv_file.name, clean_row)

                    block = {
                        "index": index,
                        "source_file": csv_file.name,
                        "prev_hash": prev_hash,
                        "block_hash": b_hash,
                        "record": clean_row,
                    }
                    out_f.write(json.dumps(block, ensure_ascii=False) + "\n")

                    block_hashes.append(b_hash)
                    prev_hash = b_hash
                    index += 1
                    row_count += 1

            file_stats[csv_file.name] = row_count

    merkle_root = compute_merkle_root(block_hashes)
    ledger_file_sha256 = hashlib.sha256(ledger_path.read_bytes()).hexdigest()

    anchor = {
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "total_records": index,
        "genesis_hash": GENESIS_HASH,
        "chain_tip_hash": prev_hash,
        "merkle_root": merkle_root,
        "ledger_file_sha256": ledger_file_sha256,
        "sources": file_stats,
    }
    anchor_path.write_text(json.dumps(anchor, indent=2), encoding="utf-8")

    print("=" * 60)
    print("TAMPER-EVIDENT AUDIT LEDGER BUILT SUCCESSFULLY")
    print("=" * 60)
    for fname, count in file_stats.items():
        print(f"  + {fname:<30} : {count} records")
    print("-" * 60)
    print(f"  Total Chained Records : {index}")
    print(f"  Chain Tip (SHA-256)   : {prev_hash}")
    print(f"  Merkle Root (SHA-256) : {merkle_root}")
    print(f"  Ledger File           : {ledger_path}")
    print(f"  Anchor Manifest       : {anchor_path}")
    print("=" * 60)


def verify_ledger(ledger_path: Path, anchor_path: Path) -> None:
    if not ledger_path.exists() or not anchor_path.exists():
        print("[ERROR] Ledger or anchor manifest not found. Run 'build' first.")
        sys.exit(1)

    anchor = json.loads(anchor_path.read_text(encoding="utf-8"))
    errors: list[str] = []
    expected_prev = GENESIS_HASH
    recomputed_hashes: list[str] = []
    count = 0

    with ledger_path.open("r", encoding="utf-8") as f:
        for line_num, raw_line in enumerate(f):
            raw_line = raw_line.strip()
            if not raw_line:
                continue
            try:
                block = json.loads(raw_line)
            except json.JSONDecodeError as exc:
                errors.append(f"[Line {line_num}] Corrupted JSON: {exc}")
                continue

            idx = block.get("index")
            src = block.get("source_file", "")
            stored_prev = block.get("prev_hash", "")
            stored_hash = block.get("block_hash", "")
            record = block.get("record", {})

            # 1. Check sequence index
            if idx != count:
                errors.append(
                    f"[Block {count}] SEQUENCE BREAK: expected index {count}, found {idx} (possible deletion/insertion)"
                )

            # 2. Check backward chain linkage
            if stored_prev != expected_prev:
                errors.append(
                    f"[Block {count}] CHAIN LINK BROKEN: prev_hash mismatch "
                    f"(expected {expected_prev[:12]}..., found {stored_prev[:12]}...)"
                )

            # 3. Recompute payload hash
            actual_hash = compute_block_hash(idx, stored_prev, src, record)
            if actual_hash != stored_hash:
                errors.append(
                    f"[Block {count} | {src}] PAYLOAD TAMPERED: "
                    f"stored hash {stored_hash[:12]}... != recomputed {actual_hash[:12]}..."
                )

            recomputed_hashes.append(actual_hash)
            expected_prev = stored_hash
            count += 1

    # 4. Verify against external Anchor Manifest
    recomputed_merkle = compute_merkle_root(recomputed_hashes)
    if count != anchor["total_records"]:
        errors.append(
            f"[ANCHOR] RECORD COUNT MISMATCH: expected {anchor['total_records']}, found {count} (possible truncation/injection)"
        )
    if expected_prev != anchor["chain_tip_hash"]:
        errors.append(
            f"[ANCHOR] CHAIN TIP MISMATCH: expected {anchor['chain_tip_hash'][:12]}..., found {expected_prev[:12]}..."
        )
    if recomputed_merkle != anchor["merkle_root"]:
        errors.append(
            f"[ANCHOR] MERKLE ROOT MISMATCH: expected {anchor['merkle_root'][:12]}..., found {recomputed_merkle[:12]}..."
        )

    print("=" * 60)
    if not errors:
        print("VERIFICATION PASSED: LEDGER INTEGRITY INTACT")
        print("=" * 60)
        print(f"  Verified Records : {count}")
        print(f"  Chain Tip Match  : {expected_prev[:24]}...")
        print(f"  Merkle Root Match: {recomputed_merkle[:24]}...")
        print("=" * 60)
        sys.exit(0)
    else:
        print(f"VERIFICATION FAILED: {len(errors)} INTEGRITY VIOLATION(S) DETECTED")
        print("=" * 60)
        for err in errors[:15]:
            print(f"  [!] {err}")
        if len(errors) > 15:
            print(f"  ... and {len(errors) - 15} more cascading error(s).")
        print("=" * 60)
        sys.exit(1)


def main() -> None:
    parser = argparse.ArgumentParser(description="SIEM Tamper-Evident Audit Ledger CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    p_build = sub.add_parser("build", help="Build hash-chained ledger from exported CSV logs")
    p_build.add_argument("--data-dir", type=Path, default=Path("data"))
    p_build.add_argument("--ledger-dir", type=Path, default=Path("ledger"))

    p_verify = sub.add_parser("verify", help="Verify ledger integrity against anchor manifest")
    p_verify.add_argument("--ledger", type=Path, default=Path("ledger/audit_ledger.jsonl"))
    p_verify.add_argument("--anchor", type=Path, default=Path("ledger/anchor_manifest.json"))

    args = parser.parse_args()
    if args.command == "build":
        build_ledger(args.data_dir, args.ledger_dir)
    elif args.command == "verify":
        verify_ledger(args.ledger, args.anchor)


if __name__ == "__main__":
    main()