"""Gate.one's core verification pipeline, independent of any HTTP transport."""
from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Protocol

from gateone.evidence.scar import GateOneEvidence
from gateone.verifier.attestation import (
    AttestationEnvelope,
    AttestationVerification,
    AttestationVerifier,
)
from gateone.verifier.policy import (
    AuthorityDecision,
    AuthorityOutcome,
    AuthorityPolicy,
)
from gateone.verifier.resource_acl import (
    ACLDecision,
    ACLOutcome,
    ResourceCompartmentACL,
    ResourceRequest,
)
from sovereignty_core.audit.scar import SCAREvent


class GateOneEvidenceRecorder(Protocol):
    """The minimal SCAR-compatible evidence boundary used by the core pipeline."""

    def record(self, evidence: GateOneEvidence) -> SCAREvent:
        """Append immutable evidence for the completed authority decision."""


@dataclass(frozen=True)
class GateOneVerificationResult:
    """The complete decision and immutable evidence generated for one challenge."""

    verification: AttestationVerification
    decision: AuthorityDecision
    evidence: SCAREvent
    acl_decision: ACLDecision | None = None


class GateOneAuthority:
    """Execute attestation, resource ACL, final decision, then SCAR evidence."""

    def __init__(
        self,
        *,
        attestation_verifier: AttestationVerifier,
        policy: AuthorityPolicy,
        evidence_recorder: GateOneEvidenceRecorder,
        resource_acl: ResourceCompartmentACL | None = None,
    ) -> None:
        self._attestation_verifier = attestation_verifier
        self._policy = policy
        self._evidence_recorder = evidence_recorder
        self._resource_acl = resource_acl

    def verify(
        self,
        envelope: AttestationEnvelope,
        *,
        expected_nonce: str,
        resource_request: ResourceRequest | None = None,
    ) -> GateOneVerificationResult:
        """Verify attestation, enforce configured ACL, and append decision evidence."""
        verification = self._attestation_verifier.verify(
            envelope, expected_nonce=expected_nonce
        )
        decision = self._policy.decide(verification)
        acl_decision: ACLDecision | None = None

        # ACL evaluation is downstream of successful cryptographic and hardware
        # verification. A configured protected-resource path cannot omit its
        # request and fall back to the legacy attestation-only allow decision.
        if self._resource_acl is not None and decision.outcome is AuthorityOutcome.ALLOW:
            if resource_request is None:
                acl_decision = ACLDecision(
                    ACLOutcome.DENY, "RESOURCE_REQUEST_REQUIRED", None, None
                )
            else:
                acl_decision = self._resource_acl.authorize(resource_request)
            if acl_decision.outcome is ACLOutcome.DENY:
                decision = AuthorityDecision(
                    AuthorityOutcome.DENY,
                    acl_decision.reason_code,
                    "Resource-compartment ACL denied the request.",
                )

        evidence = self._evidence_recorder.record(
            GateOneEvidence(
                identity_id=envelope.identity_id,
                decision=decision,
                nonce_hash=hashlib.sha3_512(expected_nonce.encode("utf-8")).hexdigest(),
                verification_codes=(
                    verification.reason_code,
                    verification.pqc.reason_code,
                    verification.tpm.reason_code,
                ),
                acl_decision=acl_decision,
            )
        )
        return GateOneVerificationResult(verification, decision, evidence, acl_decision)
