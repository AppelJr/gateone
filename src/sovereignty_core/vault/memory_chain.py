"""
Append-only provenance-aware memory chain.

New blocks use the versioned BLAKE3-512 profile. Explicitly tagged legacy
SHA3-512 blocks remain verifiable without changing their historical bytes.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
import hashlib
import json
import time
import uuid
from typing import Any, Callable

from blake3 import blake3

GENESIS_HASH = "0" * 128
BLAKE3_HASH_PROFILE = "SOVEREIGNTY-BLAKE3-512-V1"
SHA3_HASH_PROFILE = "SOVEREIGNTY-SHA3-512-V1"
MEMORY_BLOCK_HASH_DOMAIN = b"SOVEREIGNTY-MEMORY-BLOCK-V1\x00"


class MemoryClassification(StrEnum):
    USER_CONFIRMED = "USER_CONFIRMED"
    AI_SUGGESTED = "AI_SUGGESTED"
    TEMPORARY_CONTEXT = "TEMPORARY_CONTEXT"


@dataclass(frozen=True)
class MemoryProvenance:
    owner_identity: str
    source_type: str
    source_id: str
    issuer_device: str | None = None
    capability_token_id: str | None = None
    consent_id: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "owner_identity": self.owner_identity,
            "source_type": self.source_type,
            "source_id": self.source_id,
            "issuer_device": self.issuer_device,
            "capability_token_id": self.capability_token_id,
            "consent_id": self.consent_id,
            "metadata": dict(self.metadata),
        }


@dataclass(frozen=True)
class MemoryBlock:
    block_id: str
    index: int
    previous_hash: str
    block_hash: str
    classification: MemoryClassification
    content: Any
    provenance: MemoryProvenance
    created_at: int
    signature: str | None = None
    signer: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)
    hash_profile: str = BLAKE3_HASH_PROFILE

    def payload(self) -> dict[str, Any]:
        payload = {
            "block_id": self.block_id,
            "index": self.index,
            "previous_hash": self.previous_hash,
            "classification": self.classification.value,
            "content": self.content,
            "provenance": self.provenance.to_dict(),
            "created_at": self.created_at,
            "metadata": dict(self.metadata),
        }
        if self.hash_profile == BLAKE3_HASH_PROFILE:
            payload["hash_profile"] = self.hash_profile
        elif self.hash_profile != SHA3_HASH_PROFILE:
            raise ValueError(f"Unsupported memory hash profile: {self.hash_profile}")
        return payload

    def to_dict(self) -> dict[str, Any]:
        return {
            **self.payload(),
            "block_hash": self.block_hash,
            "signature": self.signature,
            "signer": self.signer,
            "hash_profile": self.hash_profile,
        }


class MemoryChain:
    """Append-only chain; new blocks are always written with BLAKE3-512."""

    GENESIS_HASH = GENESIS_HASH

    def __init__(self, blocks: list[MemoryBlock] | None = None) -> None:
        self._blocks = list(blocks or [])

    @property
    def blocks(self) -> tuple[MemoryBlock, ...]:
        return tuple(self._blocks)

    def append(
        self,
        *,
        classification: MemoryClassification | str,
        content: Any,
        provenance: MemoryProvenance,
        signer: str | None = None,
        sign_payload: Callable[[bytes], str] | None = None,
        created_at: int | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> MemoryBlock:
        index = len(self._blocks)
        previous_hash = self._blocks[-1].block_hash if self._blocks else self.GENESIS_HASH
        timestamp = int(time.time()) if created_at is None else int(created_at)
        block_id = str(uuid.uuid4())
        normalized = MemoryClassification(classification)
        block_metadata = dict(metadata or {})
        payload = {
            "block_id": block_id,
            "index": index,
            "previous_hash": previous_hash,
            "classification": normalized.value,
            "content": content,
            "provenance": provenance.to_dict(),
            "created_at": timestamp,
            "metadata": block_metadata,
            "hash_profile": BLAKE3_HASH_PROFILE,
        }
        payload_bytes = self._canonical_bytes(payload, BLAKE3_HASH_PROFILE)
        block_hash = self._hash_bytes(previous_hash, payload_bytes, BLAKE3_HASH_PROFILE)
        signature = sign_payload(payload_bytes) if sign_payload is not None else None
        block = MemoryBlock(
            block_id=block_id,
            index=index,
            previous_hash=previous_hash,
            block_hash=block_hash,
            classification=normalized,
            content=content,
            provenance=provenance,
            created_at=timestamp,
            signature=signature,
            signer=signer,
            metadata=block_metadata,
            hash_profile=BLAKE3_HASH_PROFILE,
        )
        self._blocks.append(block)
        return block

    def validate(self, verify_signature: Callable[[bytes, str], bool] | None = None) -> bool:
        expected_previous = self.GENESIS_HASH
        for index, block in enumerate(self._blocks):
            if block.index != index or block.previous_hash != expected_previous:
                return False
            try:
                payload_bytes = self._canonical_bytes(block.payload(), block.hash_profile)
                expected_hash = self._hash_bytes(
                    block.previous_hash, payload_bytes, block.hash_profile
                )
            except (TypeError, ValueError):
                return False
            if expected_hash != block.block_hash:
                return False
            if verify_signature is not None:
                if block.signature is None or not verify_signature(payload_bytes, block.signature):
                    return False
            expected_previous = block.block_hash
        return True

    def to_dict(self) -> dict[str, Any]:
        return {"blocks": [block.to_dict() for block in self._blocks]}

    @staticmethod
    def _canonical_bytes(value: dict[str, Any], hash_profile: str) -> bytes:
        if hash_profile == BLAKE3_HASH_PROFILE:
            from sia.utils.canonical import canonical_bytes
            return canonical_bytes(value)
        if hash_profile == SHA3_HASH_PROFILE:
            return json.dumps(
                value,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
            ).encode("utf-8")
        raise ValueError(f"Unsupported memory hash profile: {hash_profile}")

    @staticmethod
    def _hash_bytes(
        previous_hash: str,
        payload_bytes: bytes,
        hash_profile: str,
    ) -> str:
        if hash_profile == BLAKE3_HASH_PROFILE:
            previous_bytes = bytes.fromhex(previous_hash)
            return blake3(
                MEMORY_BLOCK_HASH_DOMAIN + previous_bytes + b"\x00" + payload_bytes
            ).hexdigest(length=64)
        if hash_profile == SHA3_HASH_PROFILE:
            return hashlib.sha3_512(previous_hash.encode("utf-8") + payload_bytes).hexdigest()
        raise ValueError(f"Unsupported memory hash profile: {hash_profile}")
