#!/usr/bin/env bash
# Usage: bash ci/check.sh [kind] from the checkout root.
set -euo pipefail
for script in lab ci/*.sh examples/*/*.sh; do
  bash -n "$script"
done
shellcheck lab ci/check.sh examples/*/*.sh
mvn -B -ntp spotless:check checkstyle:check compile javadoc:javadoc -DfailOnWarnings=true
terraform -chdir=terraform fmt -check
RUN_ID=syntax ISSUER_PORT=34567 docker compose config --quiet
KEYCLOAK_URL=http://127.0.0.1:1 ./lab verify --config examples/keycloak-admin/verify.json --plan >/dev/null
./lab prepare "$@"
terraform -chdir=terraform validate
./lab drill "$@"
# The verifier alone, against servers the lab did not start.
if [[ ${1:-} != kind ]]; then
  bash examples/keycloak-admin/run.sh
  # Adoption as OpenTofu code, with a search for every secret of the realm.
  python3 examples/adopt-realm/run.py
fi
