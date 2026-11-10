# License compatibility and provenance status

**Audit status: INCOMPLETE — NOT LEGAL CLEARANCE**

## GateOne repository facts

- Root `LICENSE`: BSD 3-Clause, copyright notice naming Appel420.
- `LICENSES/SOVEREIGNTY-LICENSE-2.2.2.md`: release candidate only. Its own text says it is not effective until the ownership manifest is verified and publication is approved.
- `provenance/ownership-manifest.json`: licensor is null; `authority_verified=false`; `covered_materials=[]`; all repository contents are excluded pending file-level authorship, ownership, contribution, and upstream-license review.
- `provenance/license-integrity.json`: SHA3-512 digest matches the exact license artifact bytes; byte length is 22,793 UTF-8 bytes. This proves file integrity only, not authorship, ownership, or legal effectiveness.
- Third-party inventory remains `NOT_AUDITED`; commercial authorization remains disabled.

## Compatibility boundary

The BSD 3-Clause root license remains in force for material it covers. The Sovereignty License 2.2.2 release candidate does not replace, narrow, or retroactively revoke BSD permissions. Third-party code and dependencies retain their own licenses. No repository administrator can grant rights that belong to upstream authors.

The npm lockfile currently records license metadata for 86 package entries. Observed metadata labels include MIT, Apache-2.0, Python-2.0, BSD-2-Clause, BSD-3-Clause, and ISC. Metadata presence is not, by itself, a compatibility opinion. Python dependency license inventory and file-level provenance still require review.

The automated metadata inventory passed in [GitHub Actions run 42739489358](https://github.com/AppelJr/gateone/actions/runs/42739489358): 86 npm package entries and 17 installed Python packages had license metadata; zero unknown Python license labels and zero missing npm license fields were reported. The optional `liboqs-python==0.15.0` extra was not installed in that audit and remains outside its Python package scan. The per-component receipt is `docs/compliance/dependency-license-inventory.json`. This is metadata coverage, not legal compatibility analysis. Imported archives, vendored sources, and files without dependency-manager records remain unreviewed.

**No current effective-license conflict is established merely by the presence of the draft Sovereignty license.** Applying its commercial restrictions to BSD-covered or third-party material without authority would create a rights conflict and is not approved by this repository state.

## Genesis relationship

Genesis is the origin/router layer; GateOne is the authorization boundary. Genesis envelope provenance is now validated before GateOne's independent authority decision. A Genesis route or approval field is never treated as Gate authorization.

## Required before any relicensing or commercial launch

1. Identify the lawful licensor and retain documentary evidence of authority.
2. Complete file-level authorship and contributor review, including imported archives and vendored code.
3. Generate and review a complete Python, npm, container, and optional-dependency license inventory.
4. Define the exact covered-materials and excluded-materials lists.
5. Preserve BSD and all upstream notices; use a lawful dual-license or separate covered-materials boundary where necessary.
6. Complete and approve the commercial schedule if commercial exploitation is intended.
7. Obtain qualified legal review for the actual distribution and jurisdiction.

This document is a technical provenance and compatibility record, not legal advice or a legal opinion.
