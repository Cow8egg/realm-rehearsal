#!/usr/bin/env bash
# Usage: bash examples/keycloak-admin/run.sh
# Starts an unrelated Keycloak, checks its admin API with ./lab verify --config,
# widens a permission behind the verifier's back and requires that it is caught.
set -euo pipefail
umask 077
cd "$(dirname "$0")"
project="rr-example-$(openssl rand -hex 6)"
output=$(mktemp)
undecided=$(mktemp)
config=$PWD/verify.json
for name in ROOT_PASSWORD HELPDESK_SECRET ONBOARDING_SECRET DEPLOY_SECRET INSPECTOR_SECRET; do
  export "$name=$(openssl rand -hex 24)"
done
compose() { docker compose -p "$project" "$@"; }
finish() {
  compose down -v -t 3 >/dev/null 2>&1 || echo "Remove project $project by hand" >&2
  rm -f -- "$output" "$undecided"
}
trap finish EXIT
trap 'exit 130' INT TERM

compose up -d --quiet-pull 2>/dev/null
KEYCLOAK_URL="http://$(compose port keycloak 8080)"
export KEYCLOAK_URL
api=${KEYCLOAK_URL#http://}
ready=
for _ in $(seq 180); do
  if curl -fsS --max-time 3 -o /dev/null "$KEYCLOAK_URL/realms/acme" 2>/dev/null; then ready=1; break; fi
  sleep 1
done
if [[ -z $ready ]]; then
  compose logs --no-log-prefix keycloak 2>&1 | grep -E 'ERROR|started in' | tail -n 5 >&2 || true
  echo 'Keycloak did not start. Check free memory in Docker.' >&2
  exit 1
fi

# expect STATUS TITLE [option ...] fails unless the verifier exits with STATUS.
expect() {
  local wanted=$1 title=$2 status=0
  shift 2
  printf '\n## %s\n\n' "$title"
  ../../lab verify --config "$config" "$@" >"$output" 2>&1 || status=$?
  cat "$output"
  echo "exit $status"
  [[ $status == "$wanted" ]] || { echo "Expected exit $wanted." >&2; exit 1; }
}
kcadm() { compose exec -T keycloak /opt/keycloak/bin/kcadm.sh "$@"; }

expect 3 'Default: read-only'
expect 2 'Opt-in for a different host' --allow-state-changes production.example.test
expect 0 'Whole contract' --allow-state-changes "$api"

# The realm has an impersonation role. Pretend nobody has decided how to treat it.
sed -e '/"impersonation",/d' -e "s|\"contract.csv\"|\"$PWD/contract.csv\"|" verify.json >"$undecided"
config=$undecided
expect 2 'A live role that no caller declares' --allow-state-changes "$api"
grep -qF 'no caller declares: impersonation.' "$output"
config=$PWD/verify.json

# The password goes over stdin into the disposable container, not into an argument list.
compose exec -T keycloak bash -c 'read -r KC_CLI_PASSWORD; export KC_CLI_PASSWORD
  exec /opt/keycloak/bin/kcadm.sh config credentials --server http://127.0.0.1:8080 --realm master --user root' \
  <<<"$ROOT_PASSWORD" 2>/dev/null
kcadm add-roles -r acme --rname default-roles-acme --cclientid realm-management --rolename manage-users
expect 1 'manage-users slipped into the default role' --allow-state-changes "$api"
grep -qF 'granted: user service-account-deploy-bot > default role default-roles-acme > realm-management:manage-users' "$output"
kcadm remove-roles -r acme --rname default-roles-acme --cclientid realm-management --rolename manage-users
expect 0 'Reverted' --allow-state-changes "$api"
left=$(kcadm get users -r acme -q search=probe- --fields username)
[[ $left != *probe-* ]] || { echo 'Test users were left behind.' >&2; exit 1; }
printf '\nThe over-grant was caught and no test user was left behind.\n'
