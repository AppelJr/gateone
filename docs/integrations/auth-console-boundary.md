# Sovereign Auth + Console integration boundary

## Components and authority separation

- Sovereign Auth is an independent OAuth 2.0 / OpenID Connect issuer. The supplied implementation signs tokens with ES256. ES256 is a compatibility identity assertion, **not PQC** and never a substitute for GateOne's ML-DSA-87 plus TPM attestation path.
- `gateone.integrations.oidc` verifies an access token against an explicitly supplied issuer JWKS. It performs no network fetch and does not trust token-embedded keys. It returns an authenticated principal and provenance record.
- The resulting `IdentityContext` is marked verified for issuer authentication only, `hardware_backed=False`, and has no device binding. A process-local integrity tag binds the verified principal metadata to the context and rejects caller-constructed or mutated contexts; this tag is ephemeral application state, not a cryptographic signature or SCAR evidence. GateOne capability verification and policy evaluation remain mandatory and independent.
- `gateone.integrations.console` provides a strictly read-only `/api/health` probe. It sends no API key, follows no redirects, accepts loopback HTTP only, and requires HTTPS plus an explicit host allow-list for remote endpoints.
- Sovereign Console remains a separate operator surface and process. Its state directory, admin token, PKI material, API keys, Git service credentials, and event log must remain separate from GateOne and Auth state. Do not share master keys or copy secrets between services.

## Supplied Console startup defect and repair

The as-found Console archive imported `Alerts` twice under the same name. The second import replaced the first class, but `App.__init__` then called it with the first class's two-argument constructor. The service exited immediately with:

`TypeError: Alerts.__init__() takes 2 positional arguments but 3 were given`

The repair removes the stale import and the invalid first constructor call. The existing `Alerts(self)` initialization remains the single active implementation.

Apply the minimal patch from the Console source directory:

```sh
patch --dry-run -p1 < 0001-alerts-init.patch
patch -p1 < 0001-alerts-init.patch
python -m py_compile server.py
```

The original archive's `SHA256SUMS` authenticates the as-found files. Keep that manifest unchanged as provenance; the patch is a separate, reviewable overlay and changes the post-patch digest of `server.py`.

## Trust inputs

The deployment must provide the configured issuer URL, API audience, and JWKS obtained from that issuer through an authenticated channel. JWKS must be deployment-pinned or otherwise integrity-protected. Rotation must update the trusted JWKS deliberately. A token cannot introduce its own trust key.

## Explicit limitations

The supplied Auth and Console archives use SHA-256 hash-chained logs. Those historical logs are not BLAKE3 SCAR and must not be relabelled or represented as PQC evidence. GateOne's existing SCAR/Merkle implementation and PR #19 are a separate cryptographic track; this integration does not silently change their hash format. No production certification or full Auth/Console runtime conformance is claimed by these adapters.

## Required deployment topology

Run Auth and Console as separate loopback-bound services behind an owner-controlled TLS reverse proxy. Use separate OS identities and state directories with restrictive permissions. Do not expose either service directly on a public interface without an independently reviewed TLS and access-control configuration. Console outbound connectivity remains governed by its own explicit host allow-list and connectivity mode.

## Authorization flow

1. Auth verifies the user/client and issues an ES256 access token.
2. GateOne verifies the signature, issuer, audience, time bounds, token id, client id, and requested OAuth scope using configured JWKS.
3. GateOne maps only the authenticated subject to an identity context and retains issuer/key/token provenance separately.
4. GateOne independently verifies the owner's capability and evaluates GateOne policy.
5. GateOne's ML-DSA-87 and TPM attestation requirements remain unchanged; OIDC does not satisfy them.
6. The decision and provenance are recorded through the configured GateOne evidence recorder. Denials remain auditable.

## Verification

Run `pytest tests/gateone/integrations`. These tests exercise real P-256 signatures and a live loopback HTTP health endpoint, including negative cases and redirect rejection. They do not establish the complete Auth server, Console server, ML-DSA-87 provider, TPM hardware, or deployment as production-ready.
