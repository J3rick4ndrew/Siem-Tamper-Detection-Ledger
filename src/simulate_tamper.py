#!/usr/bin/env python3
"""
Adversarial Tamper-Detection Evaluation Suite
Simulates 5 realistic post-compromise log tampering attacks against copies of the
hash-chained audit ledger and measures detection rate using ledger.py verify.
"""

import copy
import json
import subprocess
import sys
from pathlib import Path

# Reuse exact hash logic from ledger.py for Attack 5 (Full Chain Rewrite)
sys.path.insert(0, str(Path(__file__).parent))
from ledger import GENESIS_HASH, compute_block_hash


def load_blocks(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def save_blocks(path: Path, blocks: list[dict]) -> None:
    with path.open("w", encoding="utf-8") as f:
        for b in blocks:
            f.write(json.dumps(b, ensure_ascii=False) + "\n")


def run_verifier(tampered_ledger: Path, anchor_path: Path) -> tuple[bool, str]:
    result = subprocess.run(
        [sys.executable, "src/ledger.py", "verify", "--ledger", str(tampered_ledger), "--anchor", str(anchor_path)],
        capture_output=True,
        text=True,
    )
    detected = result.returncode != 0
    first_alert = next(
        (line.strip() for line in result.stdout.splitlines() if "[!]" in line),
        "No violation reported",
    )
    return detected, first_alert


def main() -> None:
    base_ledger = Path("ledger/audit_ledger.jsonl")
    anchor_path = Path("ledger/anchor_manifest.json")
    out_dir = Path("ledger/tamper_tests")
    out_dir.mkdir(parents=True, exist_ok=True)

    original = load_blocks(base_ledger)
    if len(original) < 5:
        print("[ERROR] Ledger too small for tamper evaluation.")
        sys.exit(1)

    scenarios: list[tuple[str, str, list[dict]]] = []

    # Attack 1: Silent Field Edit (attacker alters Caller identity in block 2)
    b1 = copy.deepcopy(original)
    first_key = next(iter(b1[2]["record"]))
    b1[2]["record"][first_key] = "SPOOFED_BENIGN_VALUE"
    scenarios.append(("1. Silent Field Edit", "tamper_01_field_edit.jsonl", b1))

    # Attack 2: Timestamp Backdating (attacker shifts TimeGenerated on block 5)
    b2 = copy.deepcopy(original)
    if "TimeGenerated [UTC]" in b2[5]["record"]:
        b2[5]["record"]["TimeGenerated [UTC]"] = "1/1/2025, 12:00:00.000 AM"
    else:
        b2[5]["record"]["TimeGenerated"] = "2025-01-01T00:00:00Z"
    scenarios.append(("2. Timestamp Backdating", "tamper_02_backdate.jsonl", b2))

    # Attack 3: Selective Record Deletion (attacker deletes an incriminating row)
    b3 = copy.deepcopy(original)
    del b3[3]
    scenarios.append(("3. Record Deletion", "tamper_03_deletion.jsonl", b3))

    # Attack 4: Fake Record Insertion (attacker injects a decoy event mid-chain)
    b4 = copy.deepcopy(original)
    fake = copy.deepcopy(b4[4])
    fake["record"]["OperationNameValue"] = "MICROSOFT.INSIGHTS/BENIGN/NOOP"
    b4.insert(4, fake)
    scenarios.append(("4. Record Insertion", "tamper_04_insertion.jsonl", b4))

    # Attack 5: Full Chain Rewrite (attacker edits block 1 AND recalculates every hash downstream)
    b5 = copy.deepcopy(original)
    target_key = next(iter(b5[1]["record"]))
    b5[1]["record"][target_key] = "REWRITTEN_HISTORY"
    prev = GENESIS_HASH
    for idx, blk in enumerate(b5):
        blk["index"] = idx
        blk["prev_hash"] = prev
        blk["block_hash"] = compute_block_hash(idx, prev, blk["source_file"], blk["record"])
        prev = blk["block_hash"]
    scenarios.append(("5. Full Chain Rewrite", "tamper_05_chain_rewrite.jsonl", b5))

    print("=" * 78)
    print("ADVERSARIAL TAMPER-DETECTION EVALUATION RESULTS")
    print("=" * 78)
    caught = 0
    results = []

    for name, fname, mutated in scenarios:
        test_file = out_dir / fname
        save_blocks(test_file, mutated)
        detected, reason = run_verifier(test_file, anchor_path)
        if detected:
            caught += 1
        status = "CAUGHT" if detected else "MISSED"
        print(f"  [{status}] {name:<25} -> {reason}")
        results.append({"attack": name, "status": status, "first_detection": reason})

    print("-" * 78)
    print(f"  SUMMARY: Caught {caught}/{len(scenarios)} simulated tamper attacks ({(caught/len(scenarios))*100:.0f}% detection rate)")
    print("=" * 78)

    report_path = Path("ledger/tamper_eval_report.json")
    report_path.write_text(
        json.dumps({"caught": caught, "total": len(scenarios), "results": results}, indent=2),
        encoding="utf-8",
    )


if __name__ == "__main__":
    main()