# Runtime lifecycle and provider lane contract

**Status: contract documentation and provider-lane admission code only.** The diagram below is the intended request lifecycle. It is not a claim that the Watcher, QResist, council/quorum, three-vault persistence, provider network connectors, or deployment integration are implemented.

```mermaid
flowchart TD
    OWNER[Human / Device Owner] --> ID[Identity + Owner Authority]
    ID --> LEASE[Scoped, timed, revocable lease]
    LEASE --> ORING[O-Ring boundary]
    ORING --> HYD[Hydrate minimum authorized context]
    HYD --> ENV[Request envelope]
    ENV --> SAN[Sanitization / private processing boundary]
    SAN --> POL[Policy gate]
    SAN --> RISK[Risk gate]
    POL --> GATES{Both authorize?}
    RISK --> GATES
    GATES -->|No| QUAR[Visible quarantine / owner recovery]
    GATES -->|Yes| ROUTER[Owner-configured provider lane registry]
    ROUTER --> APPROVE[Bind owner approval to exact payload digest]
    APPROVE --> LANES[Independent provider lane]
    LANES --> COUNCIL[Quorum; disagreement blocks]
    COUNCIL --> JUDGE[Independent verdict only]
    JUDGE -->|Pass| RUNOFF[Leakage checks and loss prevention]
    JUDGE -->|Rewrite| REPAIR[Snapshot, diagnose, revalidate]
    REPAIR --> ROUTER
    JUDGE -->|Yank| QUAR
    RUNOFF -->|Leak| QUAR
    RUNOFF -->|Clean| VERIFY[Independent verification]
    VERIFY -->|Fail| REPAIR
    VERIFY -->|Pass| DECIDE{Owner accepts?}
    DECIDE -->|Deny| QUAR
    DECIDE -->|Discuss| REVIEW[Human review]
    REVIEW --> REC[Owner-visible recovery]
    DECIDE -->|Accept| OUT[Output / implementation]
    OUT --> DEPLOY[Separate deployment authorization]
    OUT --> DEHYD[Checkpoint and dehydrate]
    DEHYD --> PRIVATE[Private owner vault]
    PRIVATE -->|Explicit sharing only| SHARED[Living Room vault]
    PRIVATE -->|Eligible deletion| DELETE[Owner-controlled deletion]
    QUAR --> REC
    REC --> PRIVATE
    REC -->|Authorized retry| LEASE
    PRIVATE -->|Owner-authorized rehydrate| HYD
    ENV -.-> SCAR[Machine SCAR: metadata and evidence only]
    JUDGE -.-> SCAR
    QUAR -.-> SCAR
    RUNOFF -.-> SCAR
    DEHYD -.-> SCAR
    SCAR --> AUDIT[Owner + authorized audit metadata]
    SCAR --> ESEAL[Evidence seal]
    ESEAL --> PRIVATE
    WATCHER[Watcher: detect and alert only] -.-> SCAR
    BREACH[O-Ring breach] --> QRES[QResist: containment after durable evidence if available]
    LEASE -->|Expired or revoked| STOP[Stop protected work]
    STOP --> DEHYD
```

## Provider-lane rules

1. A lane is identified by an exact provider ID and has its own connector ID, opaque credential reference, policy ID, jurisdiction, provenance policy, allowed scopes, model allowlist, and enable/disable state.
2. Lane registration is configuration—not authorization. Before invocation, the caller must validate the lane and then obtain GateOne authorization for the request. Provider selection never bypasses the authority gate.
3. No provider inherits another provider's credentials, models, scopes, policy, identity, or approval. No implicit default provider, fallback, or cross-lane retry is allowed.
4. Provider output is untrusted until independent policy and evidence checks pass. A model, council, router, or watcher cannot issue a lease, owner approval, or deployment authorization.
5. The credential reference is an opaque secret-store locator. Credential values must not enter this registry, SCAR, provider prompts, logs, or audit views.
6. Raw private content stays in the owner boundary. SCAR records only necessary event metadata, provenance, decisions, references/commitments, and usage counts. Company audit visibility does not grant access to private vault contents.
7. Provider IDs such as xAI, Anthropic, OpenAI, GitHub Copilot, DuckAI, and custom providers describe possible configured lanes only. They are not claims that a connector, account, credential, or provider API is present.

## SHA-256 approval binding

The approval digest must cover canonical, exact provider request bytes plus provider ID, model ID, connector version, policy epoch, lease ID, and relevant data classification. The dispatch layer must recompute and compare the digest immediately before sending. Any change requires new owner approval. A digest is integrity binding, not owner identity proof or Gate authorization.

## SCAR, recovery, and QResist boundaries

- SCAR append failure blocks protected work. A hash chain is tamper-evident, not inherently immutable against an administrator who can replace the whole store; separately pinned signatures and durable storage are needed for stronger claims.
- Quarantine, denial, repair, and provider-failure paths should create owner-visible recovery receipts without copying private payloads into shared audit storage.
- QResist must not claim successful SCAR recording if the ledger is unavailable. The emergency policy must define a bounded local emergency receipt or a fail-safe containment path, then reconcile it when the ledger returns.
- Deployment remains a separate authorization gate after verification and owner acceptance.

## Explicit implementation gaps

The lane registry does not call real APIs. The end-to-end Genesis → GateOne runtime composition, owner/device lease issuance, exact-payload approval UX, sanitization, private septic processing, council, independent judge, Runoff Guardian, Watcher, QResist containment, and persistent isolated vaults remain separate implementation and verification tasks. No production, certification, or compliance approval is implied.
