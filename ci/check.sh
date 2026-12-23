#!/usr/bin/env bash
# Usage: bash ci/check.sh [kind] from the checkout root.
set -euo pipefail
for script in lab ci/*.sh; do
  bash -n "$script"
done
shellcheck lab ci/check.sh
mvn -B -ntp spotless:check checkstyle:check compile javadoc:javadoc -DfailOnWarnings=true
terraform -chdir=terraform fmt -check
RUN_ID=syntax ISSUER_PORT=34567 docker compose config --quiet
./lab prepare "$@"
terraform -chdir=terraform validate
./lab drill "$@"
