# PLAYGROUND MODE

This repository is a proposal, testing, and evidence surface. It is not an authority source.

## Mandatory gates
1. Submit complete 5W1H with risk, reward, pros, and cons.
2. Obtain authenticated owner decision: ACCEPT, DENY, or DISCUSS.
3. ACCEPT approves a proposal only; it does not authorize execution.
4. Require a separate pre-test PASS receipt.
5. Require a second owner grant scoped to execution.
6. Record execution and receipt in append-only evidence.
7. Require a separate owner grant scoped to promotion. Promotion authorization does not merge a PR.

Missing verifier, invalid owner/device binding, stale proof, digest/policy/scope mismatch, failed test, or unverifiable evidence fails closed.

## Architecture boundaries
- Smart Router is DevAssist420 Stage 1; bilingual translation is Stage 2.
- DevAssist420 routes/translates; it never authorizes.
- Grok, GPT, and Claude produce independent proposals. Judge returns PASS / REWRITE / YANK.
- Judge failure permits only versioned, read-only static policy. No silent downgrade.
- Grok failure is explicitly degraded; GPT performs adversarial checks with Claude backup. Judge receives a reduced envelope.
- Orchestrator coordinates; it is not authority. Council agreement is not authorization.
- SCAR/Merkle evidence proves integrity, not authenticity or ownership.
- Dashboard is a read-only projection and cannot issue decisions.

See docs/architecture/playground-governance.md and src/sia/playground/.
The controller requires an injected trusted owner verifier; it does not claim to supply production identity authentication.
