"""Read-only verifier for exported SAMA SCAR audit bundles.

This verifier validates the repository's current Ed25519/SHA3-512 bundle format.
It deliberately does not claim ML-DSA-87 or dual-signature assurance.
"""
from __future__ import annotations

import base64
import hashlib
import json
from dataclasses import dataclass
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from sia.utils.canonical import canonical_bytes
from sovereignty_core.audit.merkle import build_merkle_from_scarlog
from gateone.verifier.pqc import MLDSA87Verifier
from sovereignty_core.audit.scar_pqc import scar_pqc_signing_document

GENESIS_EVENT_HASH = "0" * 128


class BundleVerificationError(ValueError):
    """Raised when a SCAR bundle fails structural or cryptographic checks."""


@dataclass(frozen=True)
class BundleVerification:
    identity_id: str
    device_id: str
    entry_count: int
    chain_valid: bool
    event_signatures_valid: bool
    merkle_valid: bool
    attestation_valid: bool
    signature_algorithm: str
    pqc_status: str = "UNPROVEN"
    overall_status: str = "UNPROVEN"
    pqc_key_id: str | None = None


def strict_json_loads(raw: str) -> Any:
    """Parse JSON while rejecting duplicate object keys and non-finite values."""
    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in items:
            if key in result:
                raise BundleVerificationError(f"duplicate JSON key: {key}")
            result[key] = value
        return result

    def reject_constant(value: str) -> None:
        raise BundleVerificationError(f"non-finite JSON number: {value}")

    try:
        return json.loads(
            raw,
            object_pairs_hook=pairs,
            parse_constant=reject_constant,
        )
    except (json.JSONDecodeError, UnicodeError) as exc:
        raise BundleVerificationError(f"invalid JSON: {exc}") from exc


def _verify_ed25519(public_key: Ed25519PublicKey, payload: bytes, signature_hex: str) -> bool:
    try:
        signature = bytes.fromhex(signature_hex)
        public_key.verify(signature, payload)
    except (ValueError, TypeError, InvalidSignature):
        return False
    return True


def verify_scar_bundle(
    bundle: dict[str, Any],
    *,
    trusted_public_key_hex: str,
    expected_identity_id: str,
    trusted_pqc_public_key_b64: str | None = None,
) -> BundleVerification:
    """Verify bundle identity, Ed25519 event signatures, chain, Merkle root and attestation.

    The public key and expected identity are out-of-band trust inputs. The
    function never loads private key material and never mutates the bundle.
    """
    if not isinstance(bundle, dict) or bundle.get("format") != "SAMA-SCAR-AUDIT-BUNDLE-1":
        raise BundleVerificationError("unsupported SCAR bundle format")
    entries = bundle.get("entries")
    if not isinstance(entries, list) or not entries:
        raise BundleVerificationError("SCAR bundle must contain a non-empty entries array")
    if len(entries) > 1_000_000:
        raise BundleVerificationError("SCAR entry count exceeds verifier limit")

    try:
        public_bytes = bytes.fromhex(trusted_public_key_hex)
        public_key = Ed25519PublicKey.from_public_bytes(public_bytes)
    except (ValueError, TypeError) as exc:
        raise BundleVerificationError("trusted Ed25519 public key must be 32-byte hex") from exc
    if len(public_bytes) != 32:
        raise BundleVerificationError("trusted Ed25519 public key must be 32 bytes")

    derived_identity = hashlib.sha3_512(b"SAMA_IDENTITY:" + public_bytes).hexdigest()
    identity_id = bundle.get("identity_id")
    device_id = bundle.get("device_id")
    if identity_id != expected_identity_id:
        raise BundleVerificationError("human identity does not match the expected owner identity")
    if device_id != derived_identity:
        raise BundleVerificationError("pinned public key does not derive the recorded device identity")

    previous = GENESIS_EVENT_HASH
    event_signatures_valid = True
    for sequence, entry in enumerate(entries):
        if not isinstance(entry, dict):
            raise BundleVerificationError(f"entry {sequence} must be an object")
        required = {
            "sequence", "event_id", "event_type", "timestamp", "identity_id",
            "actor", "capability_id", "memory_hash", "previous_event_hash",
            "metadata", "signature", "event_hash",
        }
        if set(entry) != required:
            raise BundleVerificationError(f"entry {sequence} has missing or unknown fields")
        if entry["sequence"] != sequence:
            raise BundleVerificationError(f"entry {sequence} has invalid sequence")
        if entry["identity_id"] != identity_id:
            raise BundleVerificationError(f"entry {sequence} identity mismatch")
        if entry["previous_event_hash"] != previous:
            raise BundleVerificationError(f"entry {sequence} predecessor mismatch")
        if entry["actor"] == "PROVIDER" and not entry["capability_id"]:
            raise BundleVerificationError(f"entry {sequence} lacks provider capability provenance")

        signing_doc = {key: entry[key] for key in (
            "sequence", "event_id", "event_type", "timestamp", "identity_id",
            "actor", "capability_id", "memory_hash", "previous_event_hash", "metadata",
        )}
        if not _verify_ed25519(public_key, canonical_bytes(signing_doc), entry["signature"]):
            event_signatures_valid = False
            raise BundleVerificationError(f"entry {sequence} Ed25519 signature invalid")

        calculated_hash = hashlib.sha3_512(
            canonical_bytes({**signing_doc, "signature": entry["signature"]})
        ).hexdigest()
        if entry["event_hash"] != calculated_hash:
            raise BundleVerificationError(f"entry {sequence} event hash mismatch")
        previous = calculated_hash

    tree = build_merkle_from_scarlog(entries)
    merkle_valid = (
        bundle.get("merkle_root") == tree.root
        and bundle.get("merkle_algorithm") == tree.algorithm
    )
    if not merkle_valid:
        raise BundleVerificationError("Merkle root or algorithm mismatch")

    attestation = bundle.get("attestation")
    if not isinstance(attestation, dict):
        raise BundleVerificationError("missing Merkle attestation")
    signature = attestation.get("signature")
    signing_doc = {key: value for key, value in attestation.items() if key != "signature"}
    attestation_valid = (
        attestation.get("identity_id") == identity_id
        and attestation.get("device_id") == device_id
        and attestation.get("root_hash") == tree.root
        and attestation.get("entry_count") == len(entries)
        and attestation.get("algorithm") == tree.algorithm
        and attestation.get("signature_algorithm") == "Ed25519"
        and isinstance(signature, str)
        and _verify_ed25519(public_key, canonical_bytes(signing_doc), signature)
    )
    if not attestation_valid:
        raise BundleVerificationError("Ed25519 Merkle attestation invalid")

    pqc_status = "UNPROVEN"
    pqc_key_id = None
    signature_algorithm = "Ed25519"
    overall_status = "UNPROVEN"

    if trusted_pqc_public_key_b64 is not None:
        pqc_attestation = bundle.get("pqc_attestation")
        if not isinstance(pqc_attestation, dict) or set(pqc_attestation) != {
            "algorithm", "public_key_id", "signature_b64"
        }:
            raise BundleVerificationError("missing or malformed ML-DSA-87 attestation")
        if pqc_attestation.get("algorithm") != "ML-DSA-87":
            raise BundleVerificationError("SCAR bundle does not declare ML-DSA-87")
        try:
            trusted_pqc_public_key = base64.b64decode(
                trusted_pqc_public_key_b64, validate=True
            )
            pqc_signature = base64.b64decode(
                pqc_attestation["signature_b64"], validate=True
            )
        except (TypeError, ValueError) as exc:
            raise BundleVerificationError("ML-DSA-87 key or signature is not valid base64") from exc
        if len(trusted_pqc_public_key) != 2592:
            raise BundleVerificationError("trusted ML-DSA-87 public key must be 2592 bytes")
        if len(pqc_signature) != 4627:
            raise BundleVerificationError("ML-DSA-87 signature must be 4627 bytes")
        pqc_key_id = hashlib.sha3_512(trusted_pqc_public_key).hexdigest()
        if pqc_attestation.get("public_key_id") != pqc_key_id:
            raise BundleVerificationError("ML-DSA-87 public-key identifier mismatch")

        pqc_payload = canonical_bytes(scar_pqc_signing_document(bundle))
        pqc_result = MLDSA87Verifier().verify(
            payload=pqc_payload,
            signature_b64=pqc_attestation["signature_b64"],
            public_key_b64=trusted_pqc_public_key_b64,
        )
        if not pqc_result.available:
            raise BundleVerificationError(
                "ML-DSA-87 verification backend unavailable: " + pqc_result.reason
            )
        if not pqc_result.verified:
            raise BundleVerificationError(
                "ML-DSA-87 signature invalid: " + pqc_result.reason
            )
        pqc_status = "PASS"
        signature_algorithm = "Ed25519 + ML-DSA-87"
        overall_status = "PASS"

    return BundleVerification(
        identity_id=identity_id,
        device_id=device_id,
        entry_count=len(entries),
        chain_valid=True,
        event_signatures_valid=event_signatures_valid,
        merkle_valid=merkle_valid,
        attestation_valid=attestation_valid,
        signature_algorithm=signature_algorithm,
        pqc_status=pqc_status,
        overall_status=overall_status,
        pqc_key_id=pqc_key_id,
    )
