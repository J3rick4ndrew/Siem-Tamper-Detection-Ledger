#!/usr/bin/env python3
"""
RFC 3161 Trusted Timestamping Client (Zero-Dependency)
Anchors anchor_manifest.json against a public Trusted Timestamping Authority (TSA)
to provide independent cryptographic proof of existence at a specific point in time.
"""

import hashlib
import json
import sys
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

TSA_ENDPOINTS = [
    ("DigiCert TSA", "http://timestamp.digicert.com"),
    ("FreeTSA", "https://freetsa.org/tsr"),
]


def build_rfc3161_request(sha256_digest: bytes) -> bytes:
    """Construct a valid DER-encoded RFC 3161 TimeStampReq (v1, SHA-256, certReq=TRUE)."""
    if len(sha256_digest) != 32:
        raise ValueError("Expected 32-byte SHA-256 digest.")

    # SEQUENCE { version INTEGER(1), messageImprint SEQUENCE { algId(SHA-256), digest }, certReq TRUE }
    prefix = bytes.fromhex(
        "3039"                              # SEQUENCE (57 bytes)
        "020101"                            # INTEGER 1 (v1)
        "3031"                              # MessageImprint SEQUENCE (49 bytes)
        "300d"                              # AlgorithmIdentifier SEQUENCE (13 bytes)
        "0609608648016503040201"            # OID 2.16.840.1.101.3.4.2.1 (SHA-256)
        "0500"                              # NULL
        "0420"                              # OCTET STRING (32 bytes)
    )
    suffix = bytes.fromhex("0101ff")        # BOOLEAN TRUE (certReq)
    return prefix + sha256_digest + suffix


def anchor_manifest(anchor_path: Path) -> None:
    if not anchor_path.exists():
        print(f"[ERROR] {anchor_path} not found. Run ledger.py build first.")
        sys.exit(1)

    manifest_bytes = anchor_path.read_bytes()
    digest = hashlib.sha256(manifest_bytes).digest()
    digest_hex = digest.hex()

    tsq_bytes = build_rfc3161_request(digest)
    tsq_path = anchor_path.with_suffix(".tsq")
    tsr_path = anchor_path.with_suffix(".tsr")
    tsq_path.write_bytes(tsq_bytes)

    tsr_bytes = None
    used_tsa = None

    for name, url in TSA_ENDPOINTS:
        try:
            req = urllib.request.Request(
                url,
                data=tsq_bytes,
                headers={"Content-Type": "application/timestamp-query"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=15) as resp:
                if resp.status == 200:
                    tsr_bytes = resp.read()
                    used_tsa = f"{name} ({url})"
                    break
        except Exception as exc:
            print(f"[WARN] {name} failed ({exc}), trying next TSA...")

    if not tsr_bytes:
        print("[ERROR] Could not reach any public TSA endpoint. Check internet access.")
        sys.exit(1)

    tsr_path.write_bytes(tsr_bytes)

    # Confirm the signed TSA response embeds our exact 32-byte SHA-256 digest
    digest_embedded = digest in tsr_bytes
    proof = {
        "anchored_utc": datetime.now(timezone.utc).isoformat(),
        "tsa_provider": used_tsa,
        "manifest_file": str(anchor_path),
        "manifest_sha256": digest_hex,
        "tsq_file": str(tsq_path),
        "tsr_file": str(tsr_path),
        "tsr_size_bytes": len(tsr_bytes),
        "digest_verified_in_token": digest_embedded,
    }
    proof_path = anchor_path.parent / "tsa_proof_metadata.json"
    proof_path.write_text(json.dumps(proof, indent=2), encoding="utf-8")

    print("=" * 60)
    print("RFC 3161 EXTERNAL TIMESTAMP ANCHOR CREATED")
    print("=" * 60)
    print(f"  TSA Provider        : {used_tsa}")
    print(f"  Manifest SHA-256    : {digest_hex}")
    print(f"  Token Saved         : {tsr_path} ({len(tsr_bytes)} bytes)")
    print(f"  Digest in TSA Token : {'YES (VERIFIED)' if digest_embedded else 'NO (FAILED)'}")
    print("=" * 60)


if __name__ == "__main__":
    anchor_manifest(Path("ledger/anchor_manifest.json"))