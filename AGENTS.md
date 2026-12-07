# Project Guide

## What this project is

containd is a Docker-based ICS firewall with a management API and UI, plus a
dataplane engine that enforces policy with nftables and inspects industrial
protocols, including IEC 104. The executable in `cmd/containd/main.go` supports
`all`, `mgmt`, `engine`, and `cli` modes.

## Repository map

- `api/` — management HTTP API and engine API clients.
- `cmd/` — executable entry points, including `cmd/containd`.
- `pkg/cp/` — control-plane configuration, policy, identity, and validation.
- `pkg/dp/` — dataplane capture, protocol inspection, enforcement, and state.
- `pkg/app/` — management and engine application assembly.
- `pkg/mp/` — management-plane services, including the SSH server.
- `pkg/evidence/` — learner evidence contracts and the engine-owned SQLite evidence store (`CONTAIND_EVIDENCE_DB`, default `/data/evidence.db`).
- `ui/` — web application and its API client.
- `docs/` — public documentation source, OpenAPI description, and build config.
- `build/` — management and engine Dockerfiles.
- `deploy/` — Docker Compose deployment files.
- `test/` — smoke-test fixtures and IEC 104 test tools.
- `scripts/` — development, verification, and test scripts.

## Working conventions

- Read [Contributing](CONTRIBUTING.md) for setup, workflow, and project standards.
- Keep source files focused on one responsibility and below 1,000 lines.
- Format Go changes with `gofmt`. New Go files include an
  `SPDX-License-Identifier: Apache-2.0` header.
- Keep `docs/openapi.yaml` in sync with registered public routes.
  `api/http/openapi_routes_test.go` checks that both operation sets match.
- Put user-visible changes under `[Unreleased]` in `CHANGELOG.md`, using Keep a
  Changelog headings. Update `README.md` when a change affects its overview or
  contributor-facing entry points.
- Public pages in `docs/mkdocs/` are present-tense documentation for users.
  Maintain their navigation in `docs/mkdocs.yml`.
- Before a change merges into `main`, check it for docs drift: search
  `docs/`, `README.md` and `docs/openapi.yaml` for the settings, routes, paths,
  defaults and behaviour it changes, and update every statement it makes wrong
  in the same branch.
- Never commit `ui/node_modules/`; it is a local dependency installation.
- Follow [Code Boundaries](docs/mkdocs/code-boundaries.md) for code placement
  and [Testing and Coverage](docs/mkdocs/testing.md) for test selection.

## Validation

Run commands from the repository root unless a command changes directory.
The checks below cover CI validation and additional UI checks. CI details are in
`.github/workflows/ci.yml`; Go lint settings are in `.golangci.yml` (golangci-lint
v2 configuration). CI uses golangci-lint action v9 with version v2.11.

```bash
go mod tidy && git diff --exit-code go.mod go.sum
go test -race ./...
bash scripts/gate-kernel-tests.sh
GOOS=linux go build ./...
GOOS=linux go vet ./...
GOOS=linux golangci-lint run ./...
bash scripts/semgrep-verify.sh
(cd ui && npm ci && npm run lint && npm run typecheck && npm test && npm run build && npx playwright install --with-deps chromium && npm run test:routes)  # needs MkDocs on PATH
mkdocs build --strict -f docs/mkdocs.yml
python3 scripts/release-ci-gate.test.py
docker buildx build --load --file build/Dockerfile.mgmt --tag containd/containd:ci .
```

The Docker command builds the management image used by CI. The release workflow
also builds `build/Dockerfile.engine` for `linux/amd64` and `linux/arm64`.
CI's independent `kernel-tests` job runs the script's eight default kernel test
roots on `ubuntu-latest`, with verbose failure logs uploaded as
`kernel-tests-log`. This is not every opt-in kernel test. The script requires
Docker's Linux kernel, bridge netfilter and TUN; CI loads `br_netfilter` and `tun`
on the host before launching its disposable test container. The local
`dev-verify.sh` baseline ShellChecks this script but does not execute it.
CI additionally runs npm audit, the public Compose quickstart, the AV scanning
gate smoke against the just-built image, and a HIGH/CRITICAL Trivy image scan.
The UI job installs Chromium and runs all Playwright specs, uploading the report
on failure. The docs job rejects warnings with `--strict`; the release CI gate
tests run offline in their own job. The explicit UI `typecheck` command above is
an additional local check, not a separate CI step.
CI's lint action invokes golangci-lint against the repository using
`.golangci.yml`. Consult [Testing and Coverage](docs/mkdocs/testing.md) for
Linux-only tests, route smoke prerequisites, and other focused checks.
During development, run focused tests for the changed package before the full
suite. Native macOS builds do not exercise Linux-only dataplane files.
To check the OpenAPI route contract directly, run:

```bash
go test ./api/http -run TestOpenAPIRoutes
```

## Releases

The release workflow runs for pushed `v*` tags and checks that the tag's version
matches `VERSION`. It resolves the tag to a commit but does not require an
annotated tag. The workflow promotes release images to `:latest` only for a
non-prerelease tag whose commit is an ancestor of `main`.
Promotion also requires successful `CI` from a push to `main` for that exact
peeled commit, using the newest run and its latest attempt. Pending CI is polled
with a bounded wait; missing or unsuccessful CI fails promotion visibly.
A manual workflow run can promote an existing eligible tag without rebuilding
the images, subject to the same CI gate. See
[Update Policy](docs/mkdocs/update-policy.md#when-latest-moves).

Release vulnerability statements and scanner suppressions share
`security/csaf/triage.json`. Justified `known_not_affected` statements and
`known_affected` statements with a `none_available` remediation suppress findings,
scoped to the same product and release range. The exclusive `before` bound
expires acceptance; `fixed`, `under_investigation` and known-affected statements
without `none_available` do not suppress findings. Acceptance text names source
advisories where present; the CSAF/VEX status stays `known_affected`.
Every untriaged release-image
finding is emitted as `under_investigation` in the release VEX.
Package statements use `when: "scan"` and apply only to platforms reporting the
exact identifier; `when: "always"` also emits a vendor statement without a scan
hit. Non-CVE identifiers use a single CSAF `ids` entry. Known-affected statements
carry a `remediations` array, which can include both workaround and fix status.
If the CHANGELOG section for `VERSION` contains `### Security` without an advisory
under `security/csaf/advisories/` marking that product version `fixed`, CI and
release emit a GitHub warning and step-summary notice, but do not block
publication. Malformed inputs still fail. `[Unreleased]` is not checked. Before tagging,
review `under_investigation` / `known_affected` entries and decide on an advisory
with the maintainer.

Run the CSAF tools and full document validation with:

```bash
for test in scripts/csaf/*.test.py; do python3 "$test" || exit; done
bash scripts/csaf/validate.sh security/csaf/advisories
python3 scripts/csaf/gate.py
```

Validation uses gocsaf v3.7.1 with a local container running the digest-pinned
Secvisogram validator service v3.0.3 image; Docker and Go are required.
The validator's `basic` preset checks strict schema and mandatory CSAF tests.
When CSAF sources or tools merge to main, after each successful Release run and
on manual dispatch, the CSAF Pages workflow builds, validates and deploys the
aggregate directory to Pages. The Pages upload explicitly includes hidden files to retain
`.well-known`. The maintainer must enable Pages with build type GitHub Actions.
