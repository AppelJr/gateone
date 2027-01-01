# Post-Quantum Upstream Boundary

These repositories remain separately attributable third-party works. GateOne's own license does not relicense upstream source. Preserve upstream copyright and per-file SPDX identifiers when source is vendored or distributed.

| Repository | GateOne role | Current disposition |
|---|---|---|
| [mlkem-native](https://github.com/AppelJr/mlkem-native) | ML-KEM-768 KEM backend | Selected primary backend; exact commit in `PQ_UPSTREAM_LOCK.json` |
| [mlkem-libjade](https://github.com/AppelJr/mlkem-libjade) | Formally verified Jasmin/assembly ML-KEM candidate | Reference only; README states public-key validation is not yet implemented |
| [slhdsa-c](https://github.com/AppelJr/slhdsa-c) | SLH-DSA signature implementation | Reference only; README explicitly says not production-recommended |
| [tsc](https://github.com/AppelJr/tsc) | PQ Code Package governance/process | Documentation only; not runtime code |

## Source material inspection

The repository lock records the latest commit SHAs observed during this integration branch preparation. Before release, verify that each SHA is still the intended upstream pin and inspect the complete license and security documentation for the exact files distributed.

No upstream source is silently copied into GateOne by this manifest. The pinned mlkem-native source must be materialized as a reviewed, offline-available dependency (for example, a Git submodule at the exact commit or an approved vendored source snapshot) before the native build can run. Build scripts MUST NOT fetch source from the network.

The runtime adapter is deliberately unavailable until the native library has been built from the pinned source and its explicit local path configured.
