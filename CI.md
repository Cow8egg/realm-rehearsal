# Verification and secret handling

GitHub Actions runs on hosted Linux workers. The GitLab pipeline requires
a fresh, single-use Linux x86-64 VM tagged `isolated-linux-amd64`, with Bash,
Git, curl, Docker, the documented build and test tools, and no deployment
credentials. Destroy the VM after every job. Never share a Docker socket
between projects or attach a trusted runner to untrusted contributions.

The test workflow runs the lab once per backend. The Compose job then runs
`examples/keycloak-admin/run.sh`, which starts its own Keycloak and requires
each exit code of `./lab verify --config` in turn, and
`examples/adopt-realm/run.py`, which adopts a realm as OpenTofu code and
searches everything produced for the realm's secrets. It needs OpenTofu
1.11 or later, which CI installs from a pinned digest. No Google account
is used and no cloud resource is created.

Use a full clone. Run `bash ci/guard.sh` before committing and after tests.
It checks reachable history, the index and working directory, including
ignored files. Pass additional **dedicated** output directories as arguments.
It refuses leftover Terraform state, plans, common private keys, databases,
editor backups and temporary files even when content detection misses them.
Use Gitleaks 8.30.1 locally. CI checks the Linux download against a pinned digest.

Run `bash ci/audit.sh` for the Trivy 0.77.0 source and configuration check.
High and critical findings fail the job. Scanner or download failures also
fail CI. Coverage depends on supported file formats. These checks cannot
inspect already removed files, process memory, remote state or arbitrary
binary formats. Keep sensitive jobs isolated and avoid logging credentials.
If a real credential appears, stop publishing, revoke it, review affected
history and logs privately, and rescan before release.

The downloaded Keycloak 5.12.0 provider README contains three example
client secrets. Terraform and OpenTofu each keep a copy. The worktree check verifies the entire upstream document
against a fixed SHA-256 before accepting its two exact cache paths. A changed
document fails. The history and index checks have no such exception.
