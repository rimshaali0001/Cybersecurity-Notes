"""Regression tests for the local IAM reviewer."""

import json
from pathlib import Path
import subprocess
import sys
import unittest

from iam_review import review, unique_object

ROOT = Path(__file__).resolve().parent


def policy(statement):
    return {"Statement": statement}


class ReviewTests(unittest.TestCase):
    def test_global_wildcards(self):
        findings = review(policy({"Effect": "Allow", "Action": "*", "Resource": "*"}))
        self.assertEqual([f.rule for f in findings], ["IAM-002", "IAM-005"])

    def test_action_and_resource_patterns(self):
        findings = review(policy({
            "Effect": "Allow", "Action": ["s3:Get*", "s3:ListBucket"],
            "Resource": ["arn:aws:s3:::example-training-bucket/*"],
        }))
        self.assertEqual([f.rule for f in findings], ["IAM-003", "IAM-006"])

    def test_exact_single_statement(self):
        self.assertEqual(review(policy({
            "Effect": "Allow", "Action": "s3:GetObject",
            "Resource": "arn:aws:s3:::example-training-bucket/sample.txt",
        })), [])

    def test_deny_statement_is_not_a_grant(self):
        self.assertEqual(review(policy({"Effect": "Deny", "Action": "*", "Resource": "*"})), [])

    def test_negative_elements_are_flagged(self):
        findings = review(policy({
            "Effect": "Allow", "NotAction": ["s3:GetObject"],
            "NotResource": ["arn:aws:s3:::example-training-bucket/sample.txt"],
        }))
        self.assertEqual([f.rule for f in findings], ["IAM-001", "IAM-004"])

    def test_condition_is_disclosed(self):
        findings = review(policy({
            "Effect": "Allow", "Action": "*", "Resource": "*",
            "Condition": {"Bool": {"aws:MultiFactorAuthPresent": "true"}},
        }))
        self.assertTrue(all("not evaluated" in f.message for f in findings))

    def test_invalid_shape(self):
        for bad in (
            None, {},
            policy({"Effect": "Allow", "Action": [], "Resource": "*"}),
            policy({"Effect": "Allow", "Action": "*", "NotAction": "*", "Resource": "*"}),
            policy({"Effect": "Allow", "Action": "*", "Resource": "*", "Principal": "*"}),
        ):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                review(bad)

    def test_duplicate_keys(self):
        with self.assertRaises(ValueError):
            json.loads('{"Effect":"Allow","Effect":"Deny"}', object_pairs_hook=unique_object)

    def test_cli_json_and_findings_exit_code(self):
        result = subprocess.run(
            [sys.executable, str(ROOT / "iam_review.py"), str(ROOT / "samples" / "broad.json"), "--json"],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(result.returncode, 2)
        self.assertEqual(json.loads(result.stdout)["finding_count"], 4)

    def test_cli_no_findings_exit_code(self):
        result = subprocess.run(
            [sys.executable, str(ROOT / "iam_review.py"), str(ROOT / "samples" / "narrow.json")],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(result.returncode, 0)
        self.assertIn("does not establish policy safety", result.stdout)

    def test_cli_missing_file(self):
        result = subprocess.run(
            [sys.executable, str(ROOT / "iam_review.py"), str(ROOT / "samples" / "absent.json")],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(result.returncode, 1)
        self.assertIn("Review failed:", result.stderr)


if __name__ == "__main__":
    unittest.main()
