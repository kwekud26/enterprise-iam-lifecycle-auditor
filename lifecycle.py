
"""Reconcile identity exports against a workforce directory and access policy."""

import argparse
from collections import Counter
import csv
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent
LEVELS = ("critical", "high", "medium")


def read_csv(path, fields, key):
    records = {}
    with path.open(encoding="utf-8-sig", newline="") as handle:
        reader = csv.DictReader(handle, strict=True)
        if len(reader.fieldnames or []) != len(fields) or set(reader.fieldnames or []) != set(fields):
            raise ValueError(f"{path.name}: expected columns {', '.join(fields)}")
        for raw in reader:
            if None in raw or None in raw.values():
                raise ValueError(f"{path.name}:{reader.line_num}: invalid field count")
            row = {field: value.strip() for field, value in raw.items()}
            identity = row[key]
            if not identity or identity in records:
                raise ValueError(f"{path.name}:{reader.line_num}: blank or duplicate {key}")
            records[identity] = row
    return records


def policy_set(values):
    if not isinstance(values, list) or any(not isinstance(value, str) or not value or
                                           value != value.strip() for value in values):
        raise ValueError("Policy entitlement lists require nonblank, trimmed strings")
    if len(values) != len(set(values)):
        raise ValueError("Policy entitlement lists cannot contain duplicates")
    return set(values)


def read_policy(path):
    policy = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(policy, dict) or set(policy) != {"roles", "privileged", "conflicts"}:
        raise ValueError("Expected roles, privileged and conflicts in the policy")
    roles = policy["roles"]
    if not isinstance(roles, dict) or not roles or any(not key.strip() for key in roles):
        raise ValueError("Policy roles must map nonblank job roles to entitlement lists")
    allowed = {role: policy_set(values) for role, values in roles.items()}
    privileged = policy_set(policy["privileged"])
    if not isinstance(policy["conflicts"], dict):
        raise ValueError("Policy conflicts must map rule names to entitlement lists")
    conflicts = {label: policy_set(values) for label, values in policy["conflicts"].items()}
    if any(not label.strip() or len(values) < 2 for label, values in conflicts.items()):
        raise ValueError("Each conflict needs a name and at least two distinct entitlements")
    return allowed, privileged, conflicts


def finding(code, severity, account, evidence, action):
    return {"control": code, "severity": severity, "account_id": account["account_id"],
            "employee_id": account["employee_id"] or None, "evidence": evidence,
            "remediation": action}


def audit(employees, accounts, policy):
    allowed, privileged, conflicts = policy
    findings = []
    enabled = 0
    for employee in employees.values():
        if employee["status"] not in {"active", "terminated"} or not employee["role"]:
            raise ValueError(f"Invalid workforce record for {employee['employee_id']}")
    for account in accounts.values():
        account_id = account["account_id"]
        if account["enabled"] not in {"true", "false"} or account["mfa"] not in {"true", "false"}:
            raise ValueError(f"{account_id}: enabled and mfa must be true or false")
        grants = set(account["entitlements"].split("|")) if account["entitlements"] else set()
        if any(not grant or grant != grant.strip() for grant in grants):
            raise ValueError(f"{account_id}: invalid entitlement data")
        if account["enabled"] == "false":
            continue
        enabled += 1
        owner = employees.get(account["employee_id"])
        # Reconcile immutable IDs; names and email addresses change or may be reused.
        if owner is None or owner["status"] == "terminated":
            reason = "owner_missing" if owner is None else "owner_terminated"
            findings.append(finding("ORPHANED_ACCOUNT", "high", account, {"reason": reason},
                                    "Verify ownership and disable unauthorized access."))
        elif owner["role"] not in allowed:
            findings.append(finding("UNMAPPED_ROLE", "medium", account, {"role": owner["role"]},
                                    "Map the role to an approved entitlement baseline."))
        else:
            # Set difference identifies residual grants after a mover changes jobs.
            extra = grants - allowed[owner["role"]]
            if extra:
                findings.append(finding("PRIVILEGE_CREEP", "medium", account,
                                        {"role": owner["role"], "unexpected": sorted(extra)},
                                        "Review exceptions and revoke unauthorized grants."))
        for label, values in conflicts.items():
            # Every entitlement in a rule must be present for the conflict to apply.
            if values <= grants:
                findings.append(finding("SEPARATION_OF_DUTIES", "high", account,
                                        {"rule": label, "entitlements": sorted(values)},
                                        "Split conflicting duties or route through exception review."))
        elevated = grants & privileged
        if elevated and account["mfa"] == "false":
            findings.append(finding("PRIVILEGED_MFA_MISSING", "critical", account,
                                    {"privileged_entitlements": sorted(elevated)},
                                    "Enforce approved MFA before restoring privileged access."))
    findings.sort(key=lambda row: (LEVELS.index(row["severity"]), row["account_id"], row["control"],
                                   row["evidence"].get("rule", "")))
    counts = Counter(row["severity"] for row in findings)
    return {
        "schema_version": 1,
        "inventory": {"employees": len(employees), "accounts": len(accounts), "enabled": enabled},
        "severity_counts": {level: counts[level] for level in LEVELS},
        "findings": findings,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--employees", type=Path, default=ROOT / "data" / "employees.csv")
    parser.add_argument("--accounts", type=Path, default=ROOT / "data" / "accounts.csv")
    parser.add_argument("--policy", type=Path, default=ROOT / "data" / "access-policy.json")
    parser.add_argument("--output", type=Path, default=ROOT / "output" / "lifecycle.json")
    args = parser.parse_args(argv)
    try:
        employees = read_csv(args.employees, ("employee_id", "name", "role", "status"), "employee_id")
        accounts = read_csv(args.accounts, ("account_id", "employee_id", "enabled", "mfa", "entitlements"),
                            "account_id")
        report = audit(employees, accounts, read_policy(args.policy))
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8", newline="\n")
    except (OSError, ValueError, csv.Error) as exc:
        parser.exit(2, f"error: {exc}\n")
    print(f"Audited {len(accounts)} accounts with {len(report['findings'])} finding(s) in {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
