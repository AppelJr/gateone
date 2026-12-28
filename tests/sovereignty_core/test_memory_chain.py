from __future__ import annotations

from dataclasses import replace
import hashlib
import json

import pytest

from sovereignty_core.vault.memory_chain import (
    BLAKE3_HASH_PROFILE,
    GENESIS_HASH,
    SHA3_HASH_PROFILE,
    MemoryBlock,
    MemoryChain,
    MemoryClassification,
    MemoryProvenance,
)


def _provenance() -> MemoryProvenance:
    return MemoryProvenance(
        owner_identity="owner-test",
        source_type="owner-confirmed",
        source_id="test-source-1",
        issuer_device="device-test",
        capability_token_id="cap-test",
        consent_id="consent-test",
        metadata={"scope": "test"},
    )


def test_new_memory_blocks_use_versioned_blake3_512_and_link_in_order():
    chain = MemoryChain()
    first = chain.append(
        classification=MemoryClassification.USER_CONFIRMED,
        content={"text": "first"},
        provenance=_provenance(),
        created_at=1,
    )
    second = chain.append(
        classification=MemoryClassification.AI_SUGGESTED,
        content={"text": "second"},
        provenance=_provenance(),
        created_at=2,
    )

    assert first.hash_profile == BLAKE3_HASH_PROFILE
    assert second.hash_profile == BLAKE3_HASH_PROFILE
    assert len(first.block_hash) == 128
    assert second.previous_hash == first.block_hash
    assert chain.validate() is True
    assert chain.to_dict()["blocks"][0]["hash_profile"] == BLAKE3_HASH_PROFILE


def test_memory_chain_rejects_content_tampering():
    chain = MemoryChain()
    block = chain.append(
        classification=MemoryClassification.USER_CONFIRMED,
        content={"text": "original"},
        provenance=_provenance(),
        created_at=1,
    )

    tampered = replace(block, content={"text": "modified"})
    assert MemoryChain([tampered]).validate() is False


def test_legacy_sha3_512_block_remains_verifiable_without_rewriting_payload():
    provenance = _provenance()
    payload = {
        "block_id": "legacy-block-1",
        "index": 0,
        "previous_hash": GENESIS_HASH,
        "classification": MemoryClassification.USER_CONFIRMED.value,
        "content": {"text": "legacy"},
        "provenance": provenance.to_dict(),
        "created_at": 1,
        "metadata": {},
    }
    payload_bytes = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    legacy_hash = hashlib.sha3_512(
        GENESIS_HASH.encode("utf-8") + payload_bytes
    ).hexdigest()
    block = MemoryBlock(
        block_id="legacy-block-1",
        index=0,
        previous_hash=GENESIS_HASH,
        block_hash=legacy_hash,
        classification=MemoryClassification.USER_CONFIRMED,
        content={"text": "legacy"},
        provenance=provenance,
        created_at=1,
        metadata={},
        hash_profile=SHA3_HASH_PROFILE,
    )

    assert block.payload() == payload
    assert MemoryChain([block]).validate() is True
    assert block.to_dict()["hash_profile"] == SHA3_HASH_PROFILE


def test_requested_signature_verification_rejects_unsigned_memory_block():
    chain = MemoryChain()
    chain.append(
        classification=MemoryClassification.USER_CONFIRMED,
        content={"text": "unsigned"},
        provenance=_provenance(),
        created_at=1,
    )

    assert chain.validate(verify_signature=lambda _payload, _signature: True) is False


def test_memory_chain_verifies_supplied_signature_callback():
    chain = MemoryChain()
    chain.append(
        classification=MemoryClassification.USER_CONFIRMED,
        content={"text": "signed"},
        provenance=_provenance(),
        signer="test-signer",
        sign_payload=lambda _payload: "test-signature",
        created_at=1,
    )

    assert chain.validate(
        verify_signature=lambda _payload, signature: signature == "test-signature"
    ) is True
    assert chain.validate(verify_signature=lambda _payload, _signature: False) is False


def test_non_finite_values_are_rejected_before_append():
    chain = MemoryChain()
    with pytest.raises(ValueError, match="Non-finite"):
        chain.append(
            classification=MemoryClassification.USER_CONFIRMED,
            content={"number": float("nan")},
            provenance=_provenance(),
            created_at=1,
        )
    assert chain.blocks == ()
