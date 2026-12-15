"""SCAR ML-DSA-87 attestation construction helpers.

Private-key custody remains outside this module. The caller supplies a signer
that accepts canonical bytes and returns raw ML-DSA-87 signature bytes.
"""
from __future__ import annotations

import base64
import hashlib
from collections.abc import Callable
from typing import Any

from sia.utils.canonical import canonical_bytes


def scar_pqc_signing_document(bundle: dict[str, Any]) -> dict[str, Any]:
    """Return the domain-separated ML-DSA-87 commitment for a complete SCAR bundle."""
    if bundle.get("format") != "SAMA-SCAR-AUDIT-BUNDLE-1":
        raise ValueError("unsupported SCAR bundle format")
    entries = bundle.get("entries")
    attestation = bundle.get("attestation")
    if not isinstance(entries, list) or not entries or not isinstance(attestation, dict):
        raise ValueError("SCAR bundle must contain entries and an Ed25519 attestation")
    root = bundle.get("merkle_root")
    algorithm = bundle.get("merkle_algorithm")
    if not isinstance(root, str) or not isinstance(algorithm, str):
        raise ValueError("SCAR bundle lacks Merkle commitment")
    return {
        "domain": "SAMA-SCAR-MLDSA87/1",
        "identity_id": bundle.get("identity_id"),
        "device_id": bundle.get("device_id"),
        "merkle_root": root,
        "merkle_algorithm": algorithm,
        "entry_count": len(entries),
        "ed25519_attestation_hash": hashlib.sha3_512(canonical_bytes(attestation)).hexdigest(),
    }


def attach_mldsa87_attestation(
    bundle: dict[str, Any],
    *,
    public_key: bytes,
    sign: Callable[[bytes], bytes],
) -> dict[str, Any]:
    """Return a detached bundle copy with a real ML-DSA-87 signature attached.

    The sign callback must be backed by the configured ML-DSA-87 implementation.
    This function does not generate, persist, or export private keys.
    """
    if not isinstance(public_key, bytes) or not public_key:
        raise ValueError("ML-DSA-87 public key bytes are required")
    message = canonical_bytes(scar_pqc_signing_document(bundle))
    signature = sign(message)
    if not isinstance(signature, bytes) or not signature:
        raise ValueError("ML-DSA-87 signer returned no signature bytes")
    result = dict(bundle)
    result["pqc_attestation"] = {
        "algorithm": "ML-DSA-87",
        "public_key_id": hashlib.sha3_512(public_key).hexdigest(),
        "signature_b64": base64.b64encode(signature).decode("ascii"),
    }
    return result
