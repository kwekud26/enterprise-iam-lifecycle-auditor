
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from lifecycle import audit, main, read_csv, read_policy


class LifecycleTests(unittest.TestCase):
    def setUp(self):
        self.employees = {"E1": {"employee_id": "E1", "status": "active", "role": "Analyst"},
                          "E2": {"employee_id": "E2", "status": "terminated", "role": "Analyst"}}
        self.policy = ({"Analyst": {"read", "create"}}, {"admin"}, {"payments": {"create", "approve"}})

    def evaluate(self, grants, owner="E1", mfa="true", enabled="true"):
        accounts = {"a1": {"account_id": "a1", "employee_id": owner, "entitlements": grants,
                           "mfa": mfa, "enabled": enabled}}
        return audit(self.employees, accounts, self.policy)["findings"]

    def test_current_role_excess_and_sod(self):
        result = self.evaluate("read|create|approve")
        self.assertEqual([row["control"] for row in result], ["SEPARATION_OF_DUTIES", "PRIVILEGE_CREEP"])
        self.assertEqual(result[1]["evidence"]["unexpected"], ["approve"])

    def test_normal_and_disabled_accounts(self):
        self.assertEqual(self.evaluate("read|create"), [])
        self.assertEqual(self.evaluate("admin", "E2", mfa="false", enabled="false"), [])

    def test_terminated_owner_and_missing_privileged_mfa(self):
        result = self.evaluate("admin", "E2", mfa="false")
        self.assertEqual([row["control"] for row in result], ["PRIVILEGED_MFA_MISSING", "ORPHANED_ACCOUNT"])
        self.assertEqual(result[1]["evidence"]["reason"], "owner_terminated")

    def test_missing_owner_and_unknown_role(self):
        self.assertEqual(self.evaluate("read", "E404")[0]["evidence"]["reason"], "owner_missing")
        self.employees["E1"]["role"] = "Unmapped"
        self.assertEqual(self.evaluate("read")[0]["control"], "UNMAPPED_ROLE")

    def test_bad_boolean_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "must be true or false"):
            self.evaluate("read", mfa="yes")

    def test_duplicate_identity_rejected(self):
        with TemporaryDirectory() as folder:
            path = Path(folder) / "input.csv"
            path.write_text("id,name\n1,one\n1,two\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "duplicate id"):
                read_csv(path, ("id", "name"), "id")

    def test_invalid_policy_rejected(self):
        with TemporaryDirectory() as folder:
            path = Path(folder) / "policy.json"
            path.write_text(json.dumps({"roles": {"Analyst": ["read"]}, "privileged": [],
                                        "conflicts": {"broken": ["create"]}}), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "at least two"):
                read_policy(path)

    def test_cli_report_contains_full_synthetic_inventory(self):
        with TemporaryDirectory() as folder:
            path = Path(folder) / "report.json"
            self.assertEqual(main(["--output", str(path)]), 0)
            report = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(report["inventory"], {"employees": 28, "accounts": 29, "enabled": 28})
            self.assertEqual(report["severity_counts"], {"critical": 3, "high": 4, "medium": 4})
