[![Conformance Checks](https://github.com/AppelJr/gateone/actions/workflows/conformance.yml/badge.svg)](https://github.com/AppelJr/gateone/actions/workflows/conformance.yml) [![Python Tests](https://github.com/AppelJr/gateone/actions/workflows/pytests.yml/badge.svg)](https://github.com/AppelJr/gateone/actions/workflows/pytests.yml) [![Dashboard Lint](https://github.com/AppelJr/gateone/actions/workflows/dashboard-lint.yml/badge.svg)](https://github.com/AppelJr/gateone/actions/workflows/dashboard-lint.yml) [![Node.js CI](https://github.com/AppelJr/gateone/actions/workflows/node.js.yml/badge.svg)](https://github.com/AppelJr/gateone/actions/workflows/node.js.yml) [![GateOne Container Smoke](https://github.com/AppelJr/gateone/actions/workflows/container-smoke.yml/badge.svg)](https://github.com/AppelJr/gateone/actions/workflows/container-smoke.yml) [![Dependabot compatibility score](https://dependabot-badges.githubapp.com/badges/compatibility_score?dependency-name=cross-spawn&package-manager=npm_and_yarn&previous-version=7.0.6&new-version=7.1.2)](https://docs.github.com/en/github/managing-security-vulnerabilities/about-dependabot-security-updates#about-compatibility-scores) [![SCAR ML-DSA-87 Dual-Signature Conformance](https://github.com/AppelJr/gateone/actions/workflows/scar-pqc-conformance.yml/badge.svg)](https://github.com/AppelJr/gateone/actions/workflows/scar-pqc-conformance.yml)
# GateOne 

@claude @codex @copilot @grok

This is the main dedicated branch. All changes by Claude Grok/Ara GPT/Codex Copilot must be made in their dedicated branch. Do not push directly to main. Create a Pull Request for review.

## README Guide

- [Purpose and guarantees](#what-this-project-guarantees)
- [Repository guide](#repository-guide)
- [Architecture and protocol documentation](#architecture-and-protocol-documentation)
- [Development workflow](#development-workflow)
- [Policy and contribution requirements](#provider-and-platform-policy)
- [FedRAMP Phase 4 hardening (internal evidence phase)](#fedramp-phase-4-hardening-internal-evidence-phase)

## Provider policy

This repository is offline-first and provider-neutral in implementation. Dashboard configuration, documentation, and test fixtures must not hard-code vendor model lists or promotional provider catalogs.

---

Sovereignty AI Gate is a **user-rooted authority framework** for AI governance.
It is built to be **offline-first, deterministic, auditable, and enforceable**.

This project is serious by design:
- It says what it does.
- It does what it says.
- Every critical behavior is expected to be verifiable in code and tests.

## Global Government / DoD-Grade Posture

This project is engineered for high-assurance environments where failure, ambiguity, and hidden behavior are unacceptable.

- **Mission-critical reliability**: core workflows are deterministic, testable, and reproducible.
- **Operational sovereignty**: critical authority paths remain functional in offline and air-gapped deployments.
- **Cryptographic accountability**: identity, delegation, and audit evidence are signed, chained, and tamper-evident.
- **Policy enforcement over preference**: security-critical behavior is enforced by code paths and tests, not documentation alone.
- **Evidence-first governance**: claims must be backed by verifiable artifacts, logs, and repeatable validation runs.

Compliance note: this repository targets defense-grade engineering rigor, but no formal certification is implied unless explicitly documented in governed release artifacts.

## What This Project Guarantees

- **Human authority is explicit**: AI actions must trace back to a human grant.
- **Offline-first operation**: core workflows run locally without required cloud calls.
- **Deterministic execution**: random behavior in authority-critical paths is not allowed.
- **Tamper-evident auditability**: authority events are recorded in an append-only chain.
- **Provider independence**: governance logic is not tied to a single vendor stack.

## Non-Negotiable Rules

- No hidden synchronization.
- No silent external persistence.
- No backdoors.
- No fake demos or non-functional flows presented as real.
- No implicit network behavior in core local workflows.

## Provider and Platform Policy

- Supported providers: OpenAI, Anthropic/Claude, Grok, GitHub Copilot.
- Prohibited stacks in this governance surface: Google/Gemini, Meta/Llama, Firebase, Vertex.
- Dashboard configs, docs, and fixtures must not hard-code promotional vendor catalogs.

## Branch and Contribution Policy

Do not push directly to `main`.

Use dedicated branches for agent work and open a Pull Request for review:
- `ara-hardened` for direct owner hardening work
- `copilot` for GitHub Copilot changes
- `GPT` for GPT/Codex changes

## Quick Verification

Run the checks used in this repository:

```bash
npm install
npm test
python -m pip install -e '.[dev]'
pytest
```

Note: `npm run lint` currently requires an `eslint.config.*` file for ESLint v9.

## Start Here

- Governance intent: `CHARTER.md`
- Collaboration mode: `PLAYGROUND.md`
- Security expectations: `SECURITY.md`

If a behavior cannot be audited, explained, and tested, it does not belong in this project.

## Repository Guide

The repository is organized so that the authority protocol, core primitives, dashboard, documentation, deployment assets, and tests can be reviewed independently.

| Location | What it contains |
|----------|------------------|
| `src/sia/` | The authority-gate protocol: authority lifecycle, boundaries and policy enforcement, delegation, memory, import/export validation, audit recording, conformance evidence, shared utilities, and tool execution. |
| `src/sovereignty_core/` | Lower-level sovereignty primitives for identity and root-of-trust material, consent and capability permissions, encrypted memory chains, and tamper-evident SCAR/Merkle audit records. |
| `src/dashboard/` | The local deterministic dashboard, including its interface, styles, model view, and deterministic compliance, signature, TPM, and threat-feed modules. |
| `tests/` | Python governance, conformance, core, runtime, and smoke tests, plus dashboard determinism tests and reusable protocol fixtures. |
| `docs/architecture/` | Focused explanations of the authority lifecycle, boundary rules, deployment model, registry governance, and deterministic dashboard behavior. |
| `docs/compliance/fedramp_phase4/` | Internal FedRAMP Rev. 5 hardening evidence: cloud/dependency inventory, SBOM, control matrix, monitoring model, and security decision index. |
| `docs/rfc/` and `RFC/` | Protocol specifications and implementation-planning records that define authority semantics and compatibility expectations. |
| `docs/conformance/` | The conformance test matrix and documented failure codes used to evaluate protocol behavior. |
| `scripts/` | Local development helpers for bootstrapping dependencies, running tests and conformance checks, linting the dashboard, and building releases. |
| `deploy/` | Docker, Nginx, and Kubernetes deployment assets. Review these as deployment configuration; they do not replace the offline local workflow. |
| Root policy files | `CHARTER.md`, `ARCHITECTURE_RULES.md`, `SECURITY.md`, `CONTRIBUTING.md`, and `PLAYGROUND.md` define project governance, security, contribution, and collaboration expectations. |

### Project Tree

```text
.
├── .github/
│   └── workflows/             # Python, conformance, and dashboard CI checks
├── deploy/
│   ├── docker/                # Container image and Compose configuration
│   └── nginx/                 # Reverse-proxy configuration
├── docs/
│   ├── architecture/          # Architecture decisions and system models
│   ├── conformance/           # Test matrix and failure-code reference
│   └── rfc/                   # Current protocol RFCs
├── RFC/                       # Legacy RFC records and implementation plans
├── scripts/                   # Bootstrap, test, lint, conformance, and release helpers
├── src/
│   ├── dashboard/             # Local deterministic dashboard
│   ├── sia/                   # Authority-gate protocol implementation
│   └── sovereignty_core/      # Identity, permissions, vault, and audit primitives
├── tests/
│   ├── conformance/           # Protocol conformance tests
│   ├── dashboard/             # Dashboard determinism tests
│   ├── fixtures/              # Reusable protocol test data
│   ├── governance/            # Authority-boundary governance tests
│   └── sovereignty_core/      # Core primitive tests
├── ARCHITECTURE_RULES.md
├── CHARTER.md
├── CONTRIBUTING.md
├── PLAYGROUND.md
├── README.md
├── SECURITY.md
├── mcp_server.py              # Governed MCP server entry point
├── package.json               # Dashboard tooling
└── pyproject.toml             # Python package and test configuration
```

### Authority Protocol Modules

| Module | Responsibility |
|--------|----------------|
| `authority.py` and `authority_gate.py` | Establish and operate the user-rooted authority lifecycle. |
| `security/` | Register immutable authority boundaries and apply authority policy. |
| `delegation/` | Create and verify constrained authority delegations. |
| `memory/` | Define and validate scoped AI memory records. |
| `imports/` and `export/` | Validate portable authority data entering or leaving the system. |
| `audit/` and `sovereignty_core/audit/` | Record, chain, and verify audit evidence. |
| `conformance/` | Produce and evaluate protocol conformance evidence. |
| `tools/` | Register, validate, execute, and audit governed tools. |
| `errors/` and `utils/` | Provide protocol failure codes, exceptions, canonical data handling, serialization, and hashing. |

## Architecture and Protocol Documentation

Read these documents by purpose rather than treating the repository as a single monolith:

1. **Governance:** Start with `CHARTER.md` and `ARCHITECTURE_RULES.md` for non-negotiable system rules.
2. **Authority model:** Read `docs/architecture/authority_lifecycle.md` and `docs/architecture/boundary_model.md` to understand how authority is initialized, scoped, delegated, and audited.
3. **Implementation details:** Consult the remaining `docs/architecture/` documents for deployment, registry, and dashboard decisions.
4. **Protocol requirements:** Use `docs/rfc/` and `RFC/` when changing authority semantics, data formats, or compatibility behavior.
5. **Verification:** Use `docs/conformance/test_matrix.md` and `docs/conformance/failure_codes.md` with the tests in `tests/`.

## Development Workflow

1. Install local development dependencies with `bash scripts/bootstrap.sh`, or use the commands in [Quick Verification](#quick-verification).
2. Make a focused change in the module that owns the behavior.
3. Run `bash scripts/run_tests.sh` for the Python suite and `npm test` for dashboard checks.
4. Run `bash scripts/lint_dashboard.sh` when dashboard JavaScript changes.
5. Review the relevant architecture and RFC documents when a change affects authority semantics.
6. Follow the branch and pull-request rules above before sharing work.

## FedRAMP Phase 4 Hardening (Internal Evidence Phase)

This branch includes FedRAMP Rev. 5 Phase 4 internal hardening work focused on evidence-readiness and repeatable controls verification:

- Deterministic and pinned Python and npm dependency baselines.
- SBOM generation with freshness validation checks.
- Pinned GitHub Actions usage and read-only workflow permissions defaults.
- Fail-closed Docker/Nginx and offline deployment defaults.
- Cloud and dependency inventory evidence artifacts.
- Continuous monitoring and evidence-check workflows.
- Internal control-to-evidence mapping and security decision records.
- Portable `sia.cloud-egress.v1` envelope documentation in `docs/architecture/cloud_egress_protection.md` and `RFC/SIA-EP-0001.md`.

This hardening is for internal FedRAMP Rev. 5 evidence-readiness only and does **not** claim FedRAMP authorization, ATO, or certification.

The phase keeps core workflows offline-first and records optional cloud integrations, CI dependencies, deployment boundaries, and supporting evidence in:

## FedRAMP Phase 4 Hardening (Internal)

This repository's FedRAMP Phase 4 work is an internal FedRAMP Rev. 5 evidence-readiness and cloud/dependency-hardening phase. It is not a FedRAMP authorization or certification claim.

The phase keeps the core workflow offline-first and records optional cloud integrations, CI dependencies, deployment boundaries, and their evidence sources in:

- [`cloud_dependency_inventory.json`](docs/compliance/fedramp_phase4/cloud_dependency_inventory.json) — machine-readable dependency and trust-boundary inventory.
- [`control_evidence_matrix.md`](docs/compliance/fedramp_phase4/control_evidence_matrix.md) — internal mapping to NIST SP 800-53 control families.
- [`continuous_monitoring.md`](docs/compliance/fedramp_phase4/continuous_monitoring.md) — repeatable evidence checks and exception requirements.
- [`security_decision_record_index.md`](docs/compliance/fedramp_phase4/security_decision_record_index.md) — security decisions and supporting evidence.
- [`sbom.json`](docs/compliance/fedramp_phase4/sbom.json) — reproducible software bill of materials.

### Verification

Run:

```bash
python scripts/check_dependency_policy.py
python scripts/generate_sbom.py --check docs/compliance/fedramp_phase4/sbom.json
python scripts/validate_cloud_config.py
pytest
npm test
```

Run the phase-specific checks locally:

```bash
python scripts/check_dependency_policy.py
python scripts/validate_cloud_config.py
python scripts/generate_sbom.py --check docs/compliance/fedramp_phase4/sbom.json
```

---

## What's New — FedRAMP Schema Support & SBP v0.2

This section documents the improvements added in the `copilot/add-fedramp-schema-support` branch.

### FedRAMP Package Overview Schema (`docs/compliance/fedramp/`)

Two JSON Schema Draft 2020-12 definitions were added to support FedRAMP evidence automation:

| File | Purpose |
|------|---------|
| `fedramp-package-overview.schema.json` | Core FedRAMP Certification Package Overview metadata (FRC-CSO-PKG) |
| `x-sovereignty-extension.schema.json` | `x-sovereignty` extension namespace for authority-chain, Merkle-ledger, and ML-DSA attestation metadata (v1.1.0) |
| `SCHEMA_LAYERING.md` | Layering guide: how the core FedRAMP schema and the `x-sovereignty` extension relate, plus NIST SP 800-53 Rev. 5 control mapping and ML-DSA attestation examples |

The `x-sovereignty` extension (v1.1.0) declares:

- **Versioned authority**: `authorityId`, `authorityVersion`, `authorityFingerprint`, `authorityPolicyVersion`, `evidenceDigest`
- **Merkle evidence**: `merkleRoot`, `merkleRootAlgorithm`, `merkleTreeFormat`, `canonicalizationVersion`, `leafHashAlgorithm`
- **SCAR audit chain**: `auditChainId`, `scarLedgerReference`
- **ML-DSA attestation**: inline signature or external attestation-bundle reference (supports `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`)
- **SBP capability negotiation**: `sovereigntyProtocol` block declaring SBP name, semantic version, and supported capabilities

Validation note: these schemas are internal evidence-readiness tools. They do **not** claim FedRAMP authorization, ATO, or certification.

Example documents:

| File | Description |
|------|-------------|
| `examples/valid-core-package.json` | Minimum valid core package (no x-sovereignty) |
| `examples/valid-with-sovereignty.json` | Full package with x-sovereignty and ML-DSA attestation reference |
| `examples/invalid-missing-required.json` | Expected-to-fail: missing required top-level fields |
| `examples/invalid-bad-format.json` | Expected-to-fail: invalid enum/format values |

### SBP v0.2 Protocol Contracts (`src/sbp/protocol.py`)

The Sovereignty Boundary Protocol (SBP) v0.2 offline contract layer was added. All contracts are transport-independent and offline-first.

Algorithm suite: `SBP-INTEROP-0.2/Ed25519-SHA3-512-AES-256-GCM`

| Primitive | Description |
|-----------|-------------|
| `CapabilityOffer` | Peer-to-peer capability advertisement and negotiation |
| `AuthorityExchange` | Binds peer identity to an Ed25519 public root key |
| `Delegation` | Root-signed, capability-scoped, subset-enforced grant with optional expiry |
| `ReplicationRecord` | Encrypted `ObjectEnvelope` synchronization record (backup/sync only, no authority transfer) |
| `negotiate_capabilities` | Fail-closed intersection of two `CapabilityOffer` sets |
| `verify_authority_exchange` | Verifies an `AuthorityExchange` against its root signature |
| `verify_delegation` | Verifies a `Delegation` against the issuing root signature, optional expiry, and required capability |
| `resolve_replication_conflict` | Deterministic conflict resolution for concurrent replication records |

### SBP v0.2 Conformance Vectors (`tests/sbp_protocol/`)

Executable vector conformance suite implementing RFC-SBP-0006:

- Normative JSON vectors in `tests/sbp_protocol/vectors/` (capability negotiation, authority exchange, delegation, branch creation, audit events, replication)
- Vectors contain no private keys and are fully reproducible offline
- Conformance RFC: `docs/rfc/RFC-SBP-0006-Protocol-Conformance.md`

### Schema Conformance Tests (`tests/conformance/test_fedramp_package_schema.py`)

pytest suite covering:

- Valid core and valid x-sovereignty documents
- All ML-DSA FIPS 204 parameter sets (`ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`)
- Both attestation discriminator kinds (`inline-signature`, `attestation-reference`)
- Missing required fields and invalid enum/format values
- Conditional validation (`authenticationRequired → authenticationMechanism`)
- Digest algorithm and pattern validation
- x-sovereignty field constraints

Run schema conformance tests:

```bash
python3 -m pytest tests/conformance/test_fedramp_package_schema.py -v
python3 -m pytest tests/sbp_protocol/ -v
```

### Repository map additions

| Location | What it contains |
|----------|-----------------|
| `docs/compliance/fedramp/` | FedRAMP Package Overview and x-sovereignty extension schemas, layering guide, and example documents |
| `docs/rfc/RFC-SBP-0006-Protocol-Conformance.md` | Normative SBP v0.2 protocol conformance RFC |
| `src/sbp/protocol.py` | SBP v0.2 transport-independent protocol contracts |
| `tests/sbp_protocol/` | SBP v0.2 vector conformance suite |
| `tests/conformance/test_fedramp_package_schema.py` | JSON schema validation tests for FedRAMP and x-sovereignty artifacts |


tools

To install dependencies:

bun install
To run:

bun run index.ts
This project was created using bun init in bun v1.3.1. Bun is a fast all-in-one JavaScript runtime.

check-published-sync.py

Compares the schema files in this repo against the copies published at https://www.fedramp.gov/schemas/. The site build picks up whatever is on main, so a mismatch normally just means the site has not rebuilt since the last merge. A mismatch that persists after a rebuild is worth looking into — it suggests something was published from a source other than this repo.

This is a manual check, deliberately not part of bun test. It depends on the network and on the site's build cadence, either of which would make the test suite flaky.

Python 3.10+, standard library only. No bun install needed.

python3 check-published-sync.py           # full report, with a diff for anything out of sync
python3 check-published-sync.py --quiet   # only the schemas needing attention
python3 check-published-sync.py --full    # untruncated diffs
fedramp.gov serves the schemas minified, so the script compares parsed JSON rather than bytes — formatting differences are not drift. Diffs are rendered from a canonicalized (sorted-key, indented) form of both sides, so they show content changes only, and key order is never reported as a difference.

Each schema is reported as one of:

Status	Meaning
OK	Published copy matches this repo.
DRIFT	Published copy differs. Shows local <ver> vs published <ver> and a diff.
GONE	No published copy (HTTP 404).
ERROR	Could not be fetched or parsed.
Exit codes, for wiring into a periodic job:

Code	Meaning
0	Everything in sync.
1	Something is out of sync or unpublished.
2	A fetch failed.
Other flags: --base-url to check a staging build, --dir to point at a different schema directory, --timeout for slow connections, and --no-color.

Certificates on macOS

Framework Python builds on macOS ship without a usable CA bundle, which makes every fetch fail with CERTIFICATE_VERIFY_FAILED. The script detects an empty trust store and falls back to certifi when it is installed; if it is not, run pip install certifi (or the Install Certificates.command bundled with python.org builds).


## Device SCAR Evidence Update — 2026-12-15

A December 2026 iSH recovery session recorded a device-side Ed25519 evidence chain. Captured terminal evidence includes successful OpenSSH verification of the `scar-event.json` signature for signer `Derek` under namespace `scar`, plus a tamper test that rejected a modified event. The event and attribution receipt signatures were reported verified in the recovery session. The owner reports that final-seal signature verification was also executed earlier in shell history; the supplied final-seal excerpt captures the SHA3-512 digests and final status output, but not the verifier's `Good "scar" signature` line itself.

Final-seal manifest SHA3-512:

```text
2bea057829a468bd92f502bcd94bc44896c4d211ffea8caa86d27a67672c749cb0306353c278da80a501715ad5b6f4ec7e6d88a352db081ebfe1b4bcf0ce8471
```

Final-seal signature-file SHA3-512:

```text
cb85d1540363e30d1fb693a839d0b0995a054ae3abdf5166d79c962107d54633fef1e7b6c79c43f44d221f2ba002461fbda925209412fd8cee02797b0406c902
```

The recovery dump reports `operations.jsonl` as 21 valid JSON records, including the owner-requested shell-recovery event. These device-side signatures and digests establish evidence for the named artifacts only. They do **not** by themselves prove that this repository's runtime emits signed SCAR records, that a remote/Merkle anchor exists, or that the separate recovery delivery archive was completed. Preserve those distinctions in repository-specific implementation and release claims. The device recovery record also reports `commands.history` absent at its configured path and `scarlog.sh` not persisted; those remain open recovery-tooling items.


## SCAR device-signature evidence — 2026-12-29

**Correction: the owner-provided device event is signed and its Ed25519 signature was successfully verified. It must not be described as unsigned, awaiting signature, or signature-unverified.**

Evidence supplied from the owner's iSH terminal:

- Evidence reference: `device-scar-001` (event timestamp `2026-12-11T14:03:00Z`).
- Signature: SSHSIG / Ed25519, namespace `scar`; detached signature file `event.json.sig`.
- Verification: `ssh-keygen -Y verify` returned `Good "scar" signature for Derek` with key fingerprint `SHA256:SJnfIL40HIANkOq52twnHOpAkPMvfVTppFPN8hfDRq0` — **PASS**.
- Event-byte digest: SHA-256 `5f871b11155e1c0f3240766b58960213644a63e1cdd99490f0ab5a86c5af8f25`; `sha256sum -c` returned `event.json: OK` — **PASS**.
- Bundle integrity: `bundle.sha256` verification returned OK for `event.json`, `event.json.sig`, `allowed_signers`, and `verification.txt` — **PASS**.

These results establish the signature and the listed SHA-256 file-integrity checks for the supplied device evidence. They do **not** establish other properties:

| Property | Evidence status |
|---|---|
| Device event Ed25519 signature | **SIGNED / VERIFIED — PASS** |
| Event and bundle SHA-256 integrity checks | **PASS** |
| Provider token/billing measurement | **PENDING_MEASUREMENT** (event payload) |
| Persistent SCAR ledger append/read-back | **NOT_ESTABLISHED** |
| BLAKE3 event hash / chain finalization | **NOT_ESTABLISHED** |
| Merkle inclusion proof | **NOT_ESTABLISHED** |
| ML-DSA-87 signature on this SCAR event | **NOT_ESTABLISHED** |
| ML-DSA-87 + Ed25519 dual-signature on this SCAR event | **NOT_ESTABLISHED** |

Do not transfer the Ed25519 PASS to ledger persistence, BLAKE3, Merkle, ML-DSA-87, or ULPA accounting. Conversely, do not downgrade this verified Ed25519 signature to `UNSIGNED` because those separate controls remain open. GateOne task-authorization ML-DSA-87 evidence is a distinct artifact and is not proof of ML-DSA-87 signing of this SCAR event.

Provenance note: this status records the owner's supplied terminal transcript; it is not a claim that this repository independently re-ran verification or that the event has been appended to a repository ledger. Preserve the original event bytes and signature unchanged.
