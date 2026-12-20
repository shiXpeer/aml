# Shixpeer AML

Self-hosted address screening with a versioned source registry, durable check queue,
per-source progress and an OpenAPI interface. Extracted from Shixpeer Wallet's AML engine.

**Screening is informational. A missing match is not proof of safety. Unavailable
sources remain unavailable, never a successful clean result.**

## Run the Docker Hub image

Prebuilt image: [`shixpeer/aml:0.2.0`](https://hub.docker.com/r/shixpeer/aml)
(`linux/amd64` and `linux/arm64`). No Git checkout or local build is needed.

### Use your existing PostgreSQL database

Create a private `aml.env` file (`chmod 600 aml.env`):

```dotenv
DATABASE_URL=postgresql+psycopg://USER:PASSWORD@YOUR_POSTGRES_HOST:5432/YOUR_DATABASE
AML_API_KEYS=YOUR_RANDOM_API_KEY
AML_INTERNAL_KEY=ANOTHER_RANDOM_KEY
AML_ENABLED=true
AML_COLLECTORS_ENABLED=true
```

Generate each key separately with `openssl rand -hex 32`. Use a database hostname
reachable from the container, not `localhost`. For an existing Wallet schema add
`AML_AUTO_CREATE_SCHEMA=false`; run only one collector against that database.

Start the API with one command:

```sh
docker run -d --name shixpeer-aml --restart unless-stopped --env-file ./aml.env -p 127.0.0.1:8787:8787 --log-opt max-size=10m --log-opt max-file=3 shixpeer/aml:0.2.0
```

If PostgreSQL is another Docker container, add `--network YOUR_DATABASE_NETWORK`
before the image name. This starts only the API and reuses your database; it does
not create another PostgreSQL container or replace existing data.

Open <http://127.0.0.1:8787/docs>. Configure your own provider keys and permissions
as described in [deployment](docs/DEPLOYMENT.md) and [source policy](docs/SOURCES.md).
The first source download takes time; incomplete source coverage is reported explicitly.

### New installation with PostgreSQL included

For a new standalone installation, the Compose installer generates unique keys
and starts the published image together with a persistent PostgreSQL container:

```sh
git clone https://github.com/shiXpeer/aml.git && cd aml && ./scripts/install.sh
```

This optional installer requires Git and Docker Compose v2. It pulls the Docker Hub
image; it does not build the application. Do not use it to replace an existing database.
To build from source instead, configure `.env` then run `docker compose up -d --build --wait`.

## Call the API

Use one of your comma-separated `AML_API_KEYS` as the Bearer token. Never ship this
key inside browser JavaScript or mobile binaries; call through your own backend.

```sh
curl http://127.0.0.1:8787/v1/checks \
  -H "Authorization: Bearer $AML_KEY" -H 'Content-Type: application/json' \
  -d '{"network":"tronMainnet","targetType":"address","target":"TQTxtrqxNcZyGhbPdEUszFw719ETQM7FHX","idempotencyKey":"my-check-0001"}'
curl http://127.0.0.1:8787/v1/checks/CHECK_ID -H "Authorization: Bearer $AML_KEY"
```

`POST /v1/checks` returns 202 and an ID. Poll `GET /v1/checks/{id}` until `complete`
or `failed`. A complete job may still contain unavailable sources: inspect each
source status and coverage. `POST /v1/checks/{id}/retry` retries failures/incomplete
checks under the same ID after a cooldown. Successful provider caches are reused.
Free incomplete provider lookups also use the existing durable source retry worker.

- `GET /v1/sources`: source policies, licensing, supported networks and enabled state.
- `GET /health`: process/database readiness, not a guarantee of source freshness.
- `/docs`, `/openapi.json`: generated interactive documentation and schema.
- Networks use the existing Wallet IDs: `tronMainnet`, `ethereum`, `polygon`,
  `bitcoin`, `solana`; actual coverage varies by source.

## Source policy and licenses

The source of truth is [`config/aml_sources.yaml`](config/aml_sources.yaml).
Open source code does **not** license third-party datasets or API responses.
Every client uses the same server-side source policy. There is no reduced public
profile. Configure sources whose terms you can meet, preserve attribution and obtain
your own keys. Provider credentials and datasets are not bundled in the image. Never upload keys, customer reports or raw proprietary feeds.
Updating the registry does not install arbitrary code: parser implementations and
policy changes are reviewed together. See [source policy](docs/SOURCES.md).

## Operations

See [configuration and deployment](docs/DEPLOYMENT.md), [Wallet migration/rollback](docs/WALLET.md)
and [security](SECURITY.md). PostgreSQL persists progress across container restarts.
There are no transaction signing or broadcast routes, and the API never needs wallet keys.
Two screening workers, 8 active checks per API key and 30 new checks/minute per key
are the defaults. Requests are tenant-scoped. Polling does not re-run a check.

The hosted API can be requested via <https://wallet.shixpeer.com/support>.
Self-hosting is independent of hosted API access; no Shixpeer account is required.

## Update / rollback

Back up the database first. Pin an image version rather than `latest`:

```sh
docker compose exec -T postgres pg_dump -U aml aml > aml-backup.sql
docker compose pull && docker compose up -d --wait
```

Change `AML_IMAGE` in `.env` to an earlier compatible release to roll back the image.
Never run `docker compose down -v` unless you intend to delete your database.
The initial release creates missing tables, does not drop existing tables, and is
not a general schema upgrade system. Future incompatible migrations must be explicit.

## Contributing

PRs for source corrections are welcome. Include the official source URL, networks,
update cadence, license, attribution, delisting rules, sample fixtures and tests.
Do not submit third-party credentials or personal wallet histories.

Code is MIT licensed; third-party source data keeps its own license.

## Maintainer

Maintained by [Shixpeer](https://github.com/shiXpeer).
Support: karkhov@shixpeer.com.
