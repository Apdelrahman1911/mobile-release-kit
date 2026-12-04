# GitHub App Least-Privilege Permission Matrix (`#70`, `#71`, `#30`)

- **Registered GitHub App:** `Mobile Release Kit Desktop`
- **App ID:** `6042980` · **Slug:** `mobile-release-kit-desktop` · **Owner:** `Apdelrahman1911`
- **Inspected live on:** `2026-12-03` via `GET /apps/mobile-release-kit-desktop`
- **Owner Decision (`2026-12-03`):** **TEMPORARILY KEPT UNCHANGED FOR PRIVATE SINGLE-USER TESTING ONLY.** This temporary acceptance is **not** approval for public GitHub App distribution. Before public distribution of the GitHub integration, the permissions below MUST be trimmed to the minimal required set.

---

## 1. Required Minimal Permission Set (Mapped to Codebase REST Endpoints)

| Permission | Current Setting | Required Setting (Public Release) | Verified Codebase Call Sites |
| --- | --- | --- | --- |
| `metadata` | `read` | **`read`** (mandatory) | `GET /repos/{owner}/{repo}` (`github_activity.py`, `github_repository_create.py`, `_github_connection_transport.py`) |
| `contents` | `write` | **`write`** | `GET /contents/...`, `GET/POST /git/trees`, `/git/commits`, `/git/blobs`, `/git/refs`, `/git/ref/heads/...` (`github_setup_publication.py`, `github_play_cleanup.py`, `github_release.py`, `github_pull_request.py`) |
| `workflows` | `write` | **`write`** | Creating/updating `.github/workflows/*.yml` via Git trees/commits (`github_setup_publication.py`, `github_workflow_edit`) |
| `actions` | **`read`** *(mismatch!)* | **`write`** | `POST /actions/workflows/{id}/dispatches` (`github_preflight.py`, `github_release.py`), `POST /actions/runs/{id}/rerun-failed-jobs` (`github_actions_retry.py`), `GET /actions/runs`, `GET /actions/permissions` (`github_activity.py`, `github_setup_remote.py`). *Note: `read` alone cannot dispatch workflows or rerun failed jobs!* |
| `actions_variables` | `write` | **`write`** | `GET/POST/PATCH /repos/{owner}/{repo}/environments/{env}/variables` & repo variables (`github_setup_variables.py`) |
| `environments` | `write` | **`write`** | `GET/PUT /repos/{owner}/{repo}/environments/{name}` (`github_setup_remote.py`) |
| `secrets` | `write` | **`write`** | `GET .../secrets/public-key`, `PUT .../secrets/{name}` (`github_setup_remote.py` — encrypted with libsodium sealed box) |
| `pull_requests` | `write` | **`write`** | `GET/POST /repos/{owner}/{repo}/pulls` (`github_pull_request.py`, `github_pull_request_management.py`, `github_activity.py`) |
| `administration` | `write` | **`none`** *(or `write` ONLY if repo-creation via App is kept)* | `github_repository_create.py` checks/creates repositories; if repository creation is removed or handled via user OAuth/web, drop `administration` completely to eliminate destructive repo-admin risk. |

**Target Public-Release Footprint:** **8 repository permissions** (or 9 if repository creation via App is explicitly retained), down from **43**.

---

## 2. Unnecessary Permissions Currently Granted (34 Permissions to Remove Before Public Release)

None of the following 34 permissions are used by Mobile Release Kit Desktop and ALL MUST be set to **No access** before public GitHub App distribution:

| Category | Current Unnecessary Permissions (All Currently `write` Unless Noted) |
| --- | --- |
| **Codespaces & Agents (9)** | `codespaces`, `codespaces_lifecycle_admin`, `codespaces_metadata` (`read`), `codespaces_secrets`, `agent_secrets`, `agent_tasks`, `agent_variables`, `copilot_agent_settings`, `dependabot_secrets` |
| **Security & Alerts (8)** | `security_events`, `secret_scanning_alerts`, `secret_scanning_bypass_requests`, `repo_secret_scanning_dismissal_requests`, `vulnerability_alerts`, `repository_advisories`, `code_quality`, `license_compliance_alerts` |
| **Repository Admin & Hooks (6)** | `repository_creation`, `repository_hooks`, `repository_custom_properties`, `repository_projects`, `repository_license_policy` (`read`), `installation_repositories` |
| **Publishing, Discussions & Misc (11)** | `packages`, `pages`, `discussions`, `issues`, `merge_queues`, `checks`, `statuses`, `deployments`, `attestations`, `artifact_metadata`, *(plus `administration` if repo creation is not needed)* |

---

## 3. Live Device Flow Verification Summary (`2026-12-03`)

- `POST https://github.com/login/device/code` with registered App Client ID → **HTTP 200** (`verification_uri: https://github.com/login/device`, `expires_in: 899`, `interval: 5`).
- Immediate unapproved poll (`POST https://github.com/login/oauth/access_token`) → **HTTP 200 `authorization_pending`** (clean refusal).
- Invalid `device_code` → **HTTP 200 `incorrect_device_code`** (clean refusal).
- Invalid `client_id` → **HTTP 404 `Not Found`** (clean refusal).
- **Pre-Public-Distribution Gate:** Before shipping GitHub App sign-in to external users, update `https://github.com/settings/apps/mobile-release-kit-desktop/permissions` to remove the 34 unnecessary permissions above, upgrade `actions` from `read` to `write` (so `workflow_dispatch` and `rerun-failed-jobs` succeed cleanly), and re-verify via `GET /apps/mobile-release-kit-desktop`.
