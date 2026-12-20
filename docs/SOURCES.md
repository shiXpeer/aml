# Source policy

`config/aml_sources.yaml` records provenance, license text, evidence hosts,
networks, parser, update mode and policy version. Registry entries are an inventory,
not a promise that every integration is enabled or usable without permission.

The public API profile disables PublicAML, Eagle Virtual, ACHIVX, GoPlus, Bewary,
OpenSanctions and wallet-attribution integrations by default. This is intentionally
stricter than the first-party Wallet profile. Do not remove these restrictions
without checking API redistribution/product-use rights and request quotas.
Existing government lists and on-chain issuer state remain attributable factual
checks with explicit freshness and coverage.

Commercial use of this MIT software does not change any dataset license. A license
on provider tooling is not necessarily a license on provider output. Do not publish
bulk datasets in this repository. Attribution travels in report source metadata.
An `evaluate` source stays disabled even when requested through optional sources.

Automatic retries never turn a timeout into `clear`. Delisting and unfreezing must
preserve event provenance and update active status rather than silently deleting history.
