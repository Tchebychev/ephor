# CI/CD & Distribution Integrations

`ephor` is built to run **100% offline** in CI/CD pipelines, air-gapped networks, and developer pre-commit hooks.

## 1. Air-Gapped All-in-One Docker Image

The official OCI image bundles `ephor` (including its built-in native Rust secrets engine), SHA-256 verified OpenGrep and OSV-Scanner binaries, curated Apache 2.0 rules, and a pre-synced 5-ecosystem offline OSV database.

```bash
# Verify offline readiness with networking disabled
docker run --rm --network=none ghcr.io/tchebychev/ephor:latest doctor

# Full repository scan (offline, SARIF 2.1.0 output)
docker run --rm --network=none \
  -v "${PWD}:/workspace" \
  -w /workspace \
  ghcr.io/tchebychev/ephor:latest \
  scan . --offline --format sarif --output ephor.sarif.json

# Pull-request diff scan relative to origin/main
docker run --rm --network=none \
  -v "${PWD}:/workspace" \
  -w /workspace \
  ghcr.io/tchebychev/ephor:latest \
  scan . --offline --diff origin/main --fail-on high
```

Build the image locally from source:

```bash
docker build -f packaging/docker/Dockerfile -t ephor:local .
```

## 2. GitHub Actions (with Code Scanning SARIF Upload)

Add `.github/workflows/security.yml` to your repository:

```yaml
name: AppSec Scan (ephor)

on:
  push:
    branches: [main]
  pull_request:

permissions:
  contents: read
  security-events: write

jobs:
  ephor:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0

      - name: Run ephor (SAST + SCA + Secrets)
        uses: Tchebychev/ephor@0.1.0
        with:
          target: "."
          diff: ${{ github.event_name == 'pull_request' && format('origin/{0}', github.base_ref) || '' }}
          fail-on: "high"
          sarif-output: "ephor.sarif.json"
          upload-sarif: "true"
          network-none: "true"
```

## 3. GitLab CI

Include [packaging/ci/gitlab-ci.yml](../packaging/ci/gitlab-ci.yml) in your `.gitlab-ci.yml`:

```yaml
include:
  - remote: "https://raw.githubusercontent.com/Tchebychev/ephor/main/packaging/ci/gitlab-ci.yml"

ephor_security_scan:
  extends: .ephor_scan
  stage: test
  variables:
    EPHOR_FAIL_ON: "high"
    EPHOR_TARGET: "."
```

Merge-request pipelines automatically pass `--diff ${CI_MERGE_REQUEST_DIFF_BASE_SHA}` and upload `ephor.sarif.json` as an artifact even when findings fail the job.

## 4. Public repositories in ephor Server

The self-hosted **ephor Server** can import public GitHub.com and GitLab.com repositories directly, without access to their CI configuration. An authorized SecurityLead or Admin verifies the public URL and immutable provider identity, then imports it as a Project; the Scanner can fetch it anonymously and run an initial or later server-side ScanJob. See [the server operations runbook](./server-operations.md#public-githubcom-and-gitlabcom-projects) and [ADR 0013](./adr/0013-public-scm-repositories.md) for the trust boundaries.

A provider read-only token is optional and is used only for API metadata. It raises the API quota and enables conditional ETag revalidation, but never authenticates Git fetches. Anonymous API pacing is adaptive to provider quota headers, interactive probes retain a reserved budget, and Git transport has its own cooldown. Rate-limit responses distinguish local pacing, concurrent requests, provider API limits, and Git transport limits; they include both `Retry-After` and `retry_after_secs`.

For these public-only tokens, use the narrowest available permissions:

- **GitHub:** no scopes or additional repository permissions are required. A classic PAT can have no scopes; a fine-grained PAT has read-only access to public repositories by default. Do not select `repo` or `public_repo` for this feature. See [GitHub PAT guidance](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/managing-your-personal-access-tokens), [`GET /user`](https://docs.github.com/en/rest/users/users#get-the-authenticated-user), and [`GET /repos/{owner}/{repo}`](https://docs.github.com/en/rest/repos/repos#get-a-repository).
- **GitLab:** for a personal access token, Ephor uses the `read_user` scope to verify the token owner through `GET /user`. Public project metadata is accessible without authentication, so `read_api` is not required; Git clones remain anonymous, so `read_repository` is not required either. See [GitLab access token scopes](https://docs.gitlab.com/security/tokens/access_token_scopes/) and [Retrieve a project](https://docs.gitlab.com/api/projects/#retrieve-a-project).

The server-side import and quota controls do not change the CLI's offline-first behavior. CI pipelines that already run `ephor scan` can continue to scan locally and upload reports without granting the server repository read access.

## 5. Local `pre-commit` Hook

Add the hook to `.pre-commit-config.yaml` (secrets scanning runs natively out of the box with `ephor`; run `ephor setup` once to also enable SAST and SCA):

```yaml
repos:
  - repo: https://github.com/Tchebychev/ephor
    rev: 0.1.0
    hooks:
      - id: ephor-staged
```

Install the hook once:

```bash
pre-commit install
```

Run a manual full-repository scan via `pre-commit`:

```bash
pre-commit run --hook-stage manual ephor-full --all-files
```
