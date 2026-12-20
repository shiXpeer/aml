# Deployment

Docker image: `shixpeer/aml:0.2.0`. Default HTTP port: 8787. Run behind a TLS reverse
proxy for remote use. Do not expose PostgreSQL. Do not expose the internal Wallet
credential or use it for third-party tenants. Use a distinct random API key per tenant.
Rotate keys by changing `AML_API_KEYS` and recreating the API container.

Environment:

| Variable | Meaning |
| --- | --- |
| DATABASE_URL | PostgreSQL SQLAlchemy URL; Compose supplies it |
| AML_API_KEYS | Comma-separated random client keys |
| AML_INTERNAL_KEY | Separate first-party credential; keep private |
| AML_WORKERS | Concurrent screening jobs, default 2 |
| AML_MAX_ACTIVE_PER_KEY | Active job quota, default 8 |
| AML_COLLECTORS_ENABLED | Run source synchronization, default true |
| AML_AUTO_CREATE_SCHEMA | Create missing tables, default true; false for existing Wallet DB |
| AML_BIND / AML_PORT | Compose host bind, default 127.0.0.1:8787 |
| AML_IMAGE | Pinned image tag |
| TRON_OWN_NODE_URL | Optional compatible Shixpeer TRON adapter |
| TRON_OWN_NODE_API_KEY | Adapter credential |
| TRONGRID_API_KEY | Optional chain RPC fallback key |

Resource limits: API 2 CPUs / 2 GiB; PostgreSQL 1 GiB. Dataset size depends on enabled
sources. Docker logs rotate at 10 MiB x 3. Monitor host disk and PostgreSQL size;
keep at least 20% free. This release does not automatically delete active evidence
or customer reports to make space. Choose a retention policy before offering a
high-volume hosted service. Backups also need their own retention/off-host storage.

Only one collector should own a shared source database. Screening workers use
PostgreSQL row locks and leases; interrupted jobs become eligible for recovery.
API access logging is disabled to avoid logging checked addresses or credentials.
Do not enable request-body logging at your reverse proxy.

## Reuse an existing database

The API container can use your existing PostgreSQL server. Set `DATABASE_URL` to
that database and `AML_AUTO_CREATE_SCHEMA=false` for an existing Wallet schema.
Run the API service only; the bundled Compose PostgreSQL service is for a new,
standalone installation. Do not initialize a fresh database over production data.

Back up both databases before consolidating an earlier split deployment. Retain the
current Wallet database as authoritative, insert missing API jobs and their reports,
verify every copied field and preserve API keys. Switch traffic only after validation.
Stop and remove the obsolete API/PostgreSQL containers after verifying old report
access; retain the database volume and backup for rollback.

## Publish your own image

```sh
docker login
docker buildx build --platform linux/amd64,linux/arm64 \
  -t YOUR_NAMESPACE/aml:0.2.0 --push .
```

The GitHub workflow publishes a version tag and `latest` on a version release tag,
using repository secrets `DOCKERHUB_USERNAME` and `DOCKERHUB_TOKEN`. Configure these
in GitHub Actions settings; never put the token in source or an issue.

Issue another self-hosted tenant key with `python3 scripts/api-key.py`. It appends a
new independent key to your local `.env`, recreates only the API and prints the key
once in your local terminal. Treat that output as a password. To revoke a key,
remove it from `AML_API_KEYS` and recreate the API. Each key has a separate job namespace.
