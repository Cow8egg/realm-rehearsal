#!/usr/bin/env bash
# Usage: bash examples/adopt-realm/verify-google.sh DIR
# Checks a project generated with "state": {"gcp": ...} against your real Google project.
# Run DIR/bootstrap first and log in with: gcloud auth login
# It applies the imports, which writes the encrypted state and changes nothing in Keycloak.
set -euo pipefail
umask 077
[[ $# == 1 && -f $1/adopt.json ]] || { sed -n '2,5p' "$0" >&2; exit 2; }
lab=$(cd "$(dirname "$0")/../.." && pwd)/lab
directory=$(cd "$1" && pwd)
scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT
trap 'exit 130' INT TERM
setting() {
  python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))["state"]["gcp"][sys.argv[2]])' \
    "$directory/adopt.json" "$1"
}
fail() { echo "FAILED: $1" >&2; exit 1; }
bucket=$(setting bucket)
prefix=$(setting prefix)

echo '1. Without a login nothing opens'
status=0
CLOUDSDK_CONFIG=$scratch "$lab" tofu "$directory" plan >"$scratch/out" 2>&1 || status=$?
[[ $status == 2 ]] || fail 'a run without login was not refused'
grep -q 'gcloud auth login' "$scratch/out" || fail 'the refusal had another reason'

echo '2. With your login the plan only imports, or shows no change'
"$lab" tofu "$directory" plan
"$lab" tofu "$directory" apply

echo '3. The object in the bucket is encrypted'
gcloud storage cat "gs://$bucket/$prefix/default.tfstate" >"$scratch/state"
grep -q '"encrypted_data"' "$scratch/state" || fail 'no encrypted data in the state object'
! grep -q '"resources"' "$scratch/state" || fail 'the state object is readable'

echo '4. The bucket is private and keeps versions'
gcloud storage buckets describe "gs://$bucket" --format=json >"$scratch/bucket"
python3 - "$scratch/bucket" <<'PYTHON' || fail 'the bucket is not set up as in bootstrap/main.tf'
import json
import sys

bucket = json.load(open(sys.argv[1]))
good = (
    bucket.get("uniform_bucket_level_access") is True
    and bucket.get("public_access_prevention") == "enforced"
    and bucket.get("versioning_enabled") is True
)
sys.exit(not good)
PYTHON

echo '5. These accounts may decrypt it, plus anyone who inherits use of the key'
gcloud kms keys get-iam-policy "$(setting key)" --project "$(setting project)" \
  --location "$(setting location)" --keyring "$(setting keyRing)" \
  --flatten='bindings[].members' --format='value(bindings.role, bindings.members)'
echo 'PASS'
