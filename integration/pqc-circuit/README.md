# Sovereignty PQC Circuit — pinned integration sources

This directory binds the nine-repository source set into GateOne without treating source presence as runtime activation.

## Layout

- `third_party/pqc/mlkem-native`: FIPS 203 ML-KEM candidate.
- `third_party/pqc/mldsa-native`: FIPS 204 ML-DSA candidate.
- `third_party/hash/blake3-qresist`: BLAKE3 integrity hashing only; not a PQC algorithm.
- `third_party/research/mlkem-libjade`: quarantined comparison implementation.
- `third_party/research/slhdsa-c`: quarantined; upstream project explicitly warns against production use.
- `third_party/support/swift-crypto`: supporting Swift cryptography library, not assumed to implement these PQC algorithms.
- `third_party/governance/pqcp-tsc`: governance reference only.
- `third_party/provenance/genesis`: Genesis source and provenance contract.

The GateOne repository itself is the ninth component and remains the authorization/integration host.

## Checkout

```sh
git submodule update --init --recursive
```

Each submodule is pinned by a Git gitlink commit and recorded again in `manifest.json`. Do not use floating branches or tags for reproducible builds.

## Security boundary

Genesis creates provenance envelopes. GateOne independently authorizes operations. Native cryptographic libraries perform only their declared primitive. SCAR records what happened; it does not authorize it.

The current GateOne root-of-trust software backend uses Ed25519. This source wiring does not silently replace it with ML-DSA, does not claim hardware key custody, and does not activate a post-quantum production trust root.

## Activation status

`SOURCE_PINNED_RUNTIME_NOT_ACTIVATED`

No compiled native bindings, official ACVP run, production key custody, offline build, or runtime interoperability test is claimed by this change. Activation requires every gate in `manifest.json` and a separate owner-approved promotion.
