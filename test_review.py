import json
from pathlib import Path
import subprocess
import sys
import unittest

from review_plan import review


class ReviewTests(unittest.TestCase):
    def setUp(self):
        self.plan = json.loads(Path("examples/change.json").read_text())
        self.change = self.plan["resource_changes"][0]["change"]
        self.change["after"]["public_access_prevention"] = "enforced"

    def test_versioning_must_be_known_and_enabled(self):
        for value in ([], None, [{"enabled": False}], [{"enabled": 1}]):
            self.change["after"]["versioning"] = value
            self.assertIn("versioning", review(self.plan)[1][0])

    def test_nested_unknown(self):
        self.change["after_unknown"] = {"versioning": [{"enabled": True}]}
        self.assertIn("versioning", review(self.plan)[1][0])

    def test_ambiguous_metadata(self):
        for patch in [{"complete": 0}, {"errored": None}, {"format_version": 1.2}]:
            with self.assertRaises(ValueError):
                review(self.plan | patch)

    def test_missing_mode_cannot_hide_another_bucket(self):
        self.plan["resource_changes"].append({"type": "google_storage_bucket"})
        with self.assertRaises(ValueError):
            review(self.plan)

    def test_ambiguous_json_cannot_pass(self):
        raw = json.dumps(self.plan)
        for bad in [raw.replace('"force_destroy": false', '"force_destroy": true, "force_destroy": false'),
                    '{"unused": NaN,' + raw[1:]]:
            run = subprocess.run([sys.executable, "review_plan.py"], input=bad,
                                 text=True, capture_output=True)
            self.assertEqual(run.returncode, 2)
            self.assertEqual(run.stdout, "")

    def test_bucket_grants(self):
        for field, value, count in [("member", "allUsers", 1),
                                    ("members", ["allAuthenticatedUsers"], 1),
                                    ("member", "user:test@example.org", 0),
                                    ("members", None, 1)]:
            kind = "member" if field == "member" else "binding"
            grant = {"mode": "managed", "type": "google_storage_bucket_iam_" + kind,
                     "change": {"actions": ["create"], "after": {field: value}}}
            plan = self.plan | {"resource_changes": self.plan["resource_changes"] + [grant]}
            self.assertEqual(len(review(plan)[1]), count)

    def test_binding_metadata(self):
        change = {"actions": ["update"], "after": {"members": ["user:a@example.org"]},
                  "after_unknown": {"members": [False]}}
        grant = {"type": "google_storage_bucket_iam_binding", "change": change}
        self.plan["resource_changes"].append(grant)
        with self.assertRaises(ValueError):
            review(self.plan)
        grant["mode"] = "managed"
        self.assertEqual(review(self.plan), (1, []))
        change["after_unknown"]["members"] = [True]
        self.assertEqual(len(review(self.plan)[1]), 1)
        change["actions"] = ["unsupported"]
        with self.assertRaises(ValueError):
            review(self.plan)

    def test_embedded_policy(self):
        after = {}
        change = {"actions": ["update"], "after": after}
        self.plan["resource_changes"].append({
            "type": "google_storage_bucket_iam_policy", "mode": "managed", "change": change})
        for member, count in [("allUsers", 1), ("allAuthenticatedUsers", 1), ("user:a@example.org", 0)]:
            after["policy_data"] = json.dumps({"bindings": [{"members": [member]}]})
            self.assertEqual(len(review(self.plan)[1]), count)
        after["policy_data"] = '{"bindings":[],"bindings":[]}'
        with self.assertRaises(ValueError):
            review(self.plan)
        change["after_unknown"] = {"policy_data": True}
        self.assertEqual(len(review(self.plan)[1]), 1)

    def test_safe_update(self):
        self.assertEqual(review(self.plan), (1, []))

    def test_unknown_cannot_pass(self):
        self.change["after_unknown"] = {"force_destroy": True}
        self.assertIn("force_destroy", review(self.plan)[1][0])

    def test_each_control_required(self):
        for key in list(self.change["after"]):
            value = self.change["after"].pop(key)
            self.assertIn(key, review(self.plan)[1][0])
            self.change["after"][key] = value

    def test_replacements_and_deletion(self):
        for actions in [["delete"], ["delete", "create"], ["create", "delete"], ["forget"]]:
            self.change["actions"] = actions
            self.assertEqual(len(review(self.plan)[1]), 1)

    def test_incomplete_or_unrelated(self):
        for patch in [{"complete": False}, {"errored": True}, {"resource_changes": []},
                      {"format_version": "2.0"}]:
            with self.assertRaises(ValueError):
                review(self.plan | patch)

    def test_cli_exit_codes_and_redaction(self):
        self.change["after"]["name"] = "sensitive-name"
        for value, expected in [(json.dumps(self.plan), 0), (Path("examples/change.json").read_text(), 1),
                                ("sensitive-name", 2)]:
            run = subprocess.run([sys.executable, "review_plan.py"], input=value,
                                 text=True, capture_output=True)
            self.assertEqual(run.returncode, expected)
            self.assertNotIn("sensitive-name", run.stdout + run.stderr)

    def test_deferred_resources(self):
        self.assertEqual(review(self.plan | {"deferred_changes": []})[1], [])
        for deferred in (None, {}, [{"reason": "instance_count_unknown"}]):
            with self.assertRaises(ValueError):
                review(self.plan | {"deferred_changes": deferred})

    def test_false_like_unknown_markers(self):
        for marker in (0, "", None, []):
            self.change["after_unknown"] = {"force_destroy": marker}
            self.assertIn("force_destroy", review(self.plan)[1][0])
        self.change["after_unknown"] = {"versioning": [{"enabled": 0}]}
        self.assertIn("versioning", review(self.plan)[1][0])

    def test_padded_public_grants(self):
        entry = {"mode": "managed", "type": "google_storage_bucket_iam_member",
                 "change": {"actions": ["create"], "after": {"member": " allUsers"}}}
        self.plan["resource_changes"].append(entry)
        self.assertTrue(review(self.plan)[1])
        entry["type"] = "google_storage_bucket_iam_policy"
        policy = {"bindings": [{"members": ["allAuthenticatedUsers "]}]}
        entry["change"]["after"] = {"policy_data": json.dumps(policy)}
        with self.assertRaises(ValueError):
            review(self.plan)

    def test_inconsistent_membership_metadata(self):
        change = {"actions": ["update"], "after": {"members": ["user:a@example.org"]}}
        self.plan["resource_changes"].append({
            "mode": "managed", "type": "google_storage_bucket_iam_binding", "change": change})
        for marker in (None, 0, [], [False, False], [0]):
            change["after_unknown"] = {"members": marker}
            self.assertTrue(review(self.plan)[1])

    def test_drift_even_when_planned_controls_pass(self):
        for kind in ("google_storage_bucket", "google_storage_bucket_iam_member"):
            drift = [{"type": kind, "mode": "managed", "name": "private-name",
                      "change": {"actions": ["update"]}}]
            self.assertEqual(review(self.plan | {"resource_drift": drift}),
                             (1, ["Review out-of-band bucket or IAM change"]))
        self.assertFalse(review(self.plan | {"resource_drift": [{"type": "other"}]})[1])
        with self.assertRaises(ValueError):
            review(self.plan | {"resource_drift": None})

    def test_object_deletion_is_separate_from_force_destroy(self):
        for kind, count in [("Delete", 1), ("SetStorageClass", 0), ("Unknown", 1)]:
            self.change["after"]["lifecycle_rule"] = [{"action": [{"type": kind}]}]
            self.assertEqual(len(review(self.plan)[1]), count)
        self.change["after_unknown"] = {"lifecycle_rule": True}
        self.assertIn("unresolved lifecycle", review(self.plan)[1][0])

    def test_retention_reduction(self):
        self.change["before"] = {"retention_policy": [{"retention_period": 86400}]}
        for seconds, expected in [(None, 1), (3600, 1), (86400, 0), (90000, 0)]:
            self.change["after"]["retention_policy"] = [] if seconds is None else [{"retention_period": seconds}]
            self.assertEqual(len(review(self.plan)[1]), expected)
        self.change["after_unknown"] = {"retention_policy": True}
        self.assertIn("retention", review(self.plan)[1][0])

    def test_soft_delete_window(self):
        key = "soft_delete_policy"
        self.change["before"] = {key: [{"retention_duration_seconds": 1209600}]}
        for duration, count in [(0, 1), (604800, 1), (1209600, 0), (1814400, 0)]:
            self.change["after"][key] = [{"retention_duration_seconds": duration}]
            self.assertEqual(len(review(self.plan)[1]), count)
        self.change["after"][key] = []
        self.assertIn("soft delete", review(self.plan)[1][0])

    def test_check_status_without_private_messages(self):
        for status in ("fail", "error", "unknown", "pass"):
            checks = [{"status": status, "instances": [{"problems": [{"message": "private"}]}]}]
            issues = review(self.plan | {"checks": checks})[1]
            self.assertEqual(issues, [] if status == "pass" else ["Plan check 1: " + status])
        with self.assertRaises(ValueError):
            review(self.plan | {"checks": [{"status": "unexpected"}]})

    def test_cors_origin_review(self):
        for origin, count in [(["https://example.org"], 0), (["*"], 1)]:
            self.change["after"]["cors"] = [{"origin": origin, "method": ["GET"]}]
            self.assertEqual(len(review(self.plan)[1]), count)
        self.change["after"]["cors"] = [{"origin": "*"}]
        with self.assertRaises(ValueError):
            review(self.plan)
        self.change["after_unknown"] = {"cors": True}
        self.assertIn("unresolved CORS", review(self.plan)[1][0])

    def test_nested_known_flags_do_not_mask_actual_actions(self):
        self.change["after_unknown"] = {
            "cors": [{"origin": [False]}], "retention_policy": [{}],
            "soft_delete_policy": [{"retention_duration_seconds": False}],
            "lifecycle_rule": [{"action": [{"type": False}]}]}
        self.change["after"]["cors"] = [{"origin": ["https://example.org"]}]
        self.assertEqual(review(self.plan)[1], [])
        self.change["after"]["cors"][0]["origin"] = ["*"]
        self.assertIn("wildcard", review(self.plan)[1][0])
        self.change["after_unknown"]["cors"][0]["origin"] = [True]
        self.assertIn("unresolved", review(self.plan)[1][0])

    def test_recovery_case_cli(self):
        run = subprocess.run([sys.executable, "review_plan.py"], capture_output=True,
                             input=Path("examples/recovery.json").read_bytes())
        self.assertEqual(run.returncode, 1)
        self.assertIn(b"Issues: 2", run.stdout)
        self.assertIn(b"wildcard CORS", run.stdout)
        self.assertIn(b"retention", run.stdout)
