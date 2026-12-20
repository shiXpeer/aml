# Source policy

`config/aml_sources.yaml` records provenance, license text, evidence hosts,
networks, parser, update mode and policy version. Registry entries are an inventory,
not a promise that every integration is enabled or usable without permission.

All API keys, the website and the Wallet use one deployment-wide configuration.
There is no reduced public profile and clients cannot override source flags.
Provider keys, approvals and quotas belong to the operator; obtain any necessary
product-use or API distribution permission before activating integrations.
The hosted Shixpeer deployment uses the same configured providers for all clients.
Self-hosted installations need their own credentials; the Docker image includes none.

Commercial use of this MIT software does not change any dataset license. A license
on provider tooling is not necessarily a license on provider output. Do not publish
bulk datasets in this repository. Attribution travels in report source metadata.
An `evaluate` source stays disabled even when requested through optional sources.

Automatic retries never turn a timeout into `clear`. Delisting and unfreezing must
preserve event provenance and update active status rather than silently deleting history.
