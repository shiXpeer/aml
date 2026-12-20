# First-party Wallet integration

The existing Wallet API remains the compatibility gateway. Native clients and the
public checker keep their existing routes, report IDs, share URLs and authorization.
The gateway delegates the `basic_payload` calculation to this API's durable job
queue and forwards source progress while it waits. Report storage remains in Wallet.

Set on Wallet API and public site:

```
AML_SERVICE_URL=http://wallet-aml-service:8787
AML_SERVICE_KEY=<same as service AML_INTERNAL_KEY>
AML_SERVICE_FALLBACK=true
AML_SERVICE_TIMEOUT_SECONDS=180
```

Wallet sends the `wallet` profile with its source feature flags. The service must
have corresponding provider configuration/permissions; a client cannot enable a
provider disabled by the service. Existing provider cache/evidence and incoming
history are preserved during the initial deployment by using the existing database.
The internal service is reachable only inside the Docker network, not the public proxy.
Third-party API users must use a separate deployment/database with the public profile.

For a staged rollout the old collector can remain active while the new service uses
`AML_COLLECTORS_ENABLED=false`. After validation collector ownership can be moved
using `AML_SERVICE_COLLECTORS_LOCAL=false` on the Wallet worker and
`AML_COLLECTORS_ENABLED=true` on the AML service. Do not run both collectors normally.
This preserves existing report retries and in-flight work during migration.

Immediate rollback: set `AML_SERVICE_URL=` and recreate the Wallet API/site.
All native/API contracts and database IDs are unchanged. Keep the previous container
image and saved environment until the migration is verified. With fallback enabled,
transport failure runs the existing local engine, never fabricates a clean result.

`AML_INTELLIGENCE_V2_ENABLED=true` uses a different legacy intelligence API path;
keep it false during this migration. That path is not a supported remote compatibility
contract in v0.1. The deployed Wallet currently uses the Basic engine path.

The hosted Shixpeer deployment now runs the standalone collector and has local
Wallet collectors disabled. Its saved rollback restores the original collector owner.
