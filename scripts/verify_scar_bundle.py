#!/usr/bin/env python3
"""Read-only verifier for exported SAMA SCAR audit bundles.

Exit codes: 0 = Ed25519 bundle checks pass (PQC remains UNPROVEN),
2 = invalid input or verification failure, 3 = verified bundle but required
ML-DSA-87 assurance is not established.
"""
from __future__ import annotations

import argparse
import json
import os
import stat
import sys

from sovereignty_core.audit.scar_verify import (
    BundleVerificationError,
    strict_json_loads,
    verify_scar_bundle,
)


def read_regular_file(path: str, maximum: int) -> bytes:
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(path, flags)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise BundleVerificationError("input must be a regular file")
        if info.st_size > maximum:
            raise BundleVerificationError("input exceeds size limit")
        chunks = []
        remaining = maximum + 1
        while remaining:
            block = os.read(fd, min(65536, remaining))
            if not block:
                break
            chunks.append(block)
            remaining -= len(block)
        raw = b"".join(chunks)
        if len(raw) > maximum:
            raise BundleVerificationError("input exceeds size limit")
        after = os.fstat(fd)
        if (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns) != (
            after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns
        ):
            raise BundleVerificationError("input changed while being read")
        return raw
    finally:
        os.close(fd)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bundle", required=True)
    parser.add_argument("--public-key-hex", required=True,
                        help="out-of-band pinned Ed25519 public key (32-byte hex)")
    parser.add_argument("--expected-identity-id", required=True)
    parser.add_argument("--pqc-public-key-b64", default=None,
                        help="out-of-band pinned ML-DSA-87 public key (base64); omit only to report UNPROVEN")
    args = parser.parse_args()

    try:
        raw = read_regular_file(args.bundle, 64 * 1024 * 1024)
        bundle = strict_json_loads(raw.decode("utf-8"))
        result = verify_scar_bundle(
            bundle,
            trusted_public_key_hex=args.public_key_hex,
            expected_identity_id=args.expected_identity_id,
            trusted_pqc_public_key_b64=args.pqc_public_key_b64,
        )
    except (OSError, UnicodeError, BundleVerificationError) as exc:
        print(json.dumps({"status": "FAIL", "reason": str(exc)}, sort_keys=True))
        return 2

    report = {
        "status": result.overall_status,
        "identity_id": result.identity_id,
        "device_id": result.device_id,
        "entry_count": result.entry_count,
        "chain_valid": result.chain_valid,
        "event_signatures_valid": result.event_signatures_valid,
        "merkle_valid": result.merkle_valid,
        "attestation_valid": result.attestation_valid,
        "signature_algorithm": result.signature_algorithm,
        "pqc_status": result.pqc_status,
        "pqc_key_id": result.pqc_key_id,
        "mutations": "NONE",
    }
    print(json.dumps(report, sort_keys=True, indent=2))
    return 3 if result.pqc_status != "PASS" else 0


if __name__ == "__main__":
    raise SystemExit(main())
