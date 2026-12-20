#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
command -v docker >/dev/null
if [ ! -f .env ]; then
  umask 077
  docker run --rm --entrypoint python shixpeer/aml:0.1.1 -c 'import secrets; print("POSTGRES_PASSWORD="+secrets.token_hex(32)); print("AML_API_KEYS="+secrets.token_urlsafe(36)); print("AML_INTERNAL_KEY="+secrets.token_urlsafe(36)); print("AML_ENABLED=true\nAML_OFAC_ENABLED=true\nAML_UK_ENABLED=true\nAML_PAID_ENABLED=false\nAML_PUBLICAML_ENABLED=false\nAML_BEWARY_ENABLED=false\nAML_WALLET_ATTRIBUTION_ENABLED=false\nAML_GOPLUS_ENABLED=false\nAML_EAGLE_VIRTUAL_ENABLED=false\nAML_ACHIVX_ENABLED=false\nAML_OPENSANCTIONS_ENABLED=false")' > .env
fi
docker compose up -d --wait
printf '\nShixpeer AML is available at http://127.0.0.1:8787/docs\nAPI keys are in .env; keep this file private.\n'
