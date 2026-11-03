# Playground Governance Workflow

```text
REQUEST (5W1H + risk/reward + pros/cons)
  -> SHA3-512 proposal digest
  -> OWNER DECISION: ACCEPT / DENY / DISCUSS
  -> PRE-TEST (PASS only)
  -> SECOND OWNER GRANT: execution scope
  -> EXECUTION + receipt
  -> SEPARATE OWNER GRANT: promotion scope
  -> PR review (never automatic merge)
```

The controller is a proposal/evidence state machine, not an identity provider.
A production verifier must bind owner, trusted device, exact request digest,
decision, policy version, scope, issue/expiry time, and proof reference.
Missing, stale, or mismatched bindings fail closed. Test fixtures are not
production authentication.

Provider PASS is proposal-only. REWRITE returns to rework; YANK quarantines.
Judge failure permits only a versioned read-only static policy. Grok failure
is explicitly degraded (GPT adversarial checks, Claude backup, reduced Judge
envelope). Provider fallback never changes owner authority.

The local SQLite evidence chain is append-only by trigger and verifiable by
sequence, predecessor hash, and SHA3-512. It proves integrity, not identity,
authenticity, or ownership. Provider runtime integration, production identity
verification, TLS/port wiring, and dashboard integration remain separate gates.
