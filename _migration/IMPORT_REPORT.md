# Archive import and ownership migration

- Source: `Archive.zip` (retained unchanged)
- Source blob SHA-1: `09c0d96d645cc0269fade91afacea86eb02c09d0`
- Target: `AppelJr/gateone`
- Branch: `agent/gateone-archive-import`
- Files extracted: 253
- ZIP entries: 314
- Total uncompressed bytes: 895154
- CRC and uncompressed-size validation: PASS (253/253)
- UTF-8 validation: PASS
- Path traversal and symlink checks: PASS
- Differing pre-existing files backed up verbatim: 10
- Existing LICENSE retained: byte-identical to archive.
- Repository owner and repository URLs updated to AppelJr where destination ownership was explicit.
- Historical author, decider, and copyright attribution preserved.

## Owner-reference updates
- `SECURITY.md`
- `CHARTER.md`
- `RFC/RFC-002-Proof-Gated-Authority.md`
- `scripts/generate_sbom.py`
- `tests/conformance/test_fedramp_package_schema.py`
- `docs/architecture/s004-governed-github-deployment-skill.md`
- `docs/rfc/RFC-sbp-v0.1.md`
- `docs/rfc/RFC-SBP-0005-Test-Vectors.md`
- `docs/compliance/fedramp_phase4/sbom.json`
- `docs/compliance/fedramp_phase4/cloud_dependency_inventory.json`
- `docs/compliance/fedramp/SCHEMA_LAYERING.md`
- `docs/compliance/fedramp/examples/valid-core-package.json`
- `docs/compliance/fedramp/examples/valid-with-sovereignty.json`

## Conflict handling
Canonical paths contain the archive version. Existing conflicting files remain under `_migration/originals/` with their original Git blob IDs. No conflicting original was discarded.

## CI repair

The pre-existing root `gateone.py` was a 63-byte hard-coded absolute-path loader that shadowed the `src/gateone/` package and caused pytest collection to fail. Its original blob is preserved at `_migration/originals/gateone.py`; the invalid root shim is removed so the installed `src/gateone/` package resolves correctly. This is a compatibility repair, not an archive file replacement.
