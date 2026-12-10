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
    GrantError,
    ProtectedResourceRegistry,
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
    """Attestation gate plus mandatory ACL for every resource in protected mode.

    When a protected-resource registry is configured, every request must name
    a registered resource and pass the exact ACL. There is no unregistered
    resource fallback in this mode. The caller must be the verified envelope
    identity; caller-provided grant JSON is never accepted.
    """

    def __init__(
        self,
        *,
        attestation_verifier: AttestationVerifier,
        policy: AuthorityPolicy,
        evidence_recorder: GateOneEvidenceRecorder,
        resource_acl: ResourceCompartmentACL,
        protected_resources: ProtectedResourceRegistry,
    ) -> None:
        self._attestation_verifier = attestation_verifier
        self._policy = policy
        self._evidence_recorder = evidence_recorder
        self._resource_acl = resource_acl
        self._protected_resources = protected_resources

    def verify(
        self,
        envelope: AttestationEnvelope,
        *,
        expected_nonce: str,
        resource_request: ResourceRequest | None = None,
    ) -> GateOneVerificationResult:
        """Verify attestation, enforce protected-resource routing, then record SCAR."""
        verification = self._attestation_verifier.verify(
            envelope, expected_nonce=expected_nonce
        )
        decision = self._policy.decide(verification)
        acl_decision: ACLDecision | None = None

        if decision.outcome is AuthorityOutcome.ALLOW:
            if resource_request is None:
                acl_decision = ACLDecision(
                    ACLOutcome.DENY, "RESOURCE_REQUEST_REQUIRED", None, None
                )
            else:
                try:
                    protected = self._protected_resources.resolve(
                        resource_request.resource_id
                    )
                    if resource_request.subject != envelope.identity_id:
                        acl_decision = ACLDecision(
                            ACLOutcome.DENY, "VERIFIED_SUBJECT_MISMATCH",
                            resource_request.grant_id, None,
                        )
                    elif (
                        resource_request.audience != protected.audience
                        or resource_request.compartment != protected.compartment
                        or resource_request.resource_id != protected.resource_id
                    ):
                        acl_decision = ACLDecision(
                            ACLOutcome.DENY, "PROTECTED_RESOURCE_BINDING_MISMATCH",
                            resource_request.grant_id, protected.policy_version,
                        )
                    else:
                        acl_decision = self._resource_acl.authorize(resource_request)
                        if (
                            acl_decision.outcome is ACLOutcome.ALLOW
                            and acl_decision.policy_version != protected.policy_version
                        ):
                            acl_decision = ACLDecision(
                                ACLOutcome.DENY,
                                "POLICY_VERSION_MISMATCH",
                                acl_decision.grant_id,
                                protected.policy_version,
                            )
                except GrantError:
                    acl_decision = ACLDecision(
                        ACLOutcome.DENY, "PROTECTED_RESOURCE_NOT_REGISTERED",
                        resource_request.grant_id, None,
                    )

            if acl_decision.outcome is ACLOutcome.DENY:
                decision = AuthorityDecision(
                    AuthorityOutcome.DENY,
                    acl_decision.reason_code,
                    "Protected-resource routing or resource-compartment ACL denied the request.",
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
