# Enterprise IAM Lifecycle Auditor

A joiner, mover and leaver access review that reconciles workforce records, enabled accounts and an approved RBAC policy into one security report.

```mermaid
flowchart LR
    H[Employee directory CSV] --> J[Join accounts to immutable employee IDs]
    A[Account and entitlement CSV] --> J
    P[JSON access policy] --> E[RBAC, SoD and MFA rules]
    J --> E
    E --> R[Central severity-ranked JSON report]
```

## Run locally

The demo uses Python 3.14 and bundled synthetic data. Run these commands from this repository in PowerShell.

```powershell
python -m venv .venv
$python = ".venv/Scripts/python.exe"
& $python -m pip install --upgrade pip==26.3
& $python -m pip install -r requirements.txt -r requirements-dev.txt
& $python lifecycle.py
```

On Linux or macOS, use `.venv/bin/python` for the commands below.

## Verify and reproduce

```powershell
& $python -m pip check
& $python -m unittest discover -s tests -v
& $python -m bandit -r lifecycle.py tests
& $python -m pip_audit --strict
```

The dependency audit queries public vulnerability advisories for the packages installed in the environment. GitHub Actions runs the same checks, compares generated reports with the checked-in samples, and archives passing synthetic reports as workflow artifacts. See [security CI](.github/workflows/security-ci.yml).

## Inputs and policy

| Input | Required fields |
| --- | --- |
| `data/employees.csv` | `employee_id`, `name`, `role`, `status` with active or terminated |
| `data/accounts.csv` | `account_id`, `employee_id`, `enabled`, `mfa` and pipe-delimited `entitlements` |
| `data/access-policy.json` | `roles` maps job roles to allowed entitlements, `privileged` lists elevated grants, and `conflicts` maps named rules to sets of conflicting grants |

CSV IDs must be unique and have a header. Account flags use `true` or `false`. Blank account owner IDs represent unlinked accounts. Each conflict applies when all its grants are present on an enabled account. Edit the JSON policy to reflect approved job roles and business conflicts. Flags are raised independently, so an enabled orphan can also have missing privileged MFA.

## Findings and triage

| Signal | Severity | Evidence |
| --- | --- | --- |
| Privileged MFA missing | Critical | Enabled account with designated privileged entitlements and MFA absent |
| Orphaned account | High | Enabled account with a missing or terminated owner |
| Separation of Duties | High | Full entitlement conflict on an enabled account |
| Privilege creep | Medium | Grants beyond the owner's current role baseline |
| Unmapped role | Medium | Active employee's role has no policy baseline |

The [sample report](sample-reports/lifecycle.json) has 28 fictional employees, 29 accounts and 11 findings. `--employees`, `--accounts`, `--policy` and `--output` override input and output paths. The default output is `output/lifecycle.json`. Reports include employee and account IDs for remediation routing. Names remain in the source CSV.

This is a snapshot audit of entitlement exports. The policy defines the allowed set, so missing grants do not produce a finding. Group expansion, access exceptions, service identities and conflicts across multiple accounts require additional policy and source data. Findings can support access certification and remediation tickets. The tool performs no account changes.

## Development disclosure

OpenAI Codex assisted with implementation, documentation, and test development. Verification used synthetic data and local test doubles.
