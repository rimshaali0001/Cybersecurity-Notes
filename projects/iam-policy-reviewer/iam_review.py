"""Offline heuristic reviewer for AWS IAM identity-policy JSON files."""

import argparse
from dataclasses import asdict, dataclass
import json
from pathlib import Path
import sys


@dataclass(frozen=True)
class Finding:
    rule: str
    severity: str
    statement: str
    message: str
    recommendation: str


def strings(value, field):
    """Normalize a single string or a nonempty list of strings."""
    values = [value] if isinstance(value, str) else value
    if (
        not isinstance(values, list)
        or not values
        or any(not isinstance(item, str) or not item.strip() for item in values)
    ):
        raise ValueError(f"{field} must be a string or nonempty list of strings")
    return values


def statements(policy):
    """Validate a basic identity-policy shape, not the full AWS grammar."""
    if not isinstance(policy, dict):
        raise ValueError("Policy must be a JSON object")
    items = policy.get("Statement")
    if isinstance(items, dict):
        items = [items]
    if not isinstance(items, list) or not items:
        raise ValueError("Statement must be an object or a nonempty list")
    for i, item in enumerate(items, 1):
        if not isinstance(item, dict):
            raise ValueError(f"Statement {i} must be an object")
        if item.get("Effect") not in ("Allow", "Deny"):
            raise ValueError(f"Statement {i}: Effect must be Allow or Deny")
        if "Principal" in item or "NotPrincipal" in item:
            raise ValueError(f"Statement {i}: resource or trust policies are unsupported")
        if "Condition" in item and not isinstance(item["Condition"], dict):
            raise ValueError(f"Statement {i}: Condition must be an object")
        sid = item.get("Sid")
        if sid is not None and not isinstance(sid, str):
            raise ValueError(f"Statement {i}: Sid must be a string")
        for positive, negative in (("Action", "NotAction"), ("Resource", "NotResource")):
            if (positive in item) == (negative in item):
                raise ValueError(f"Statement {i}: specify exactly one of {positive} or {negative}")
            field = positive if positive in item else negative
            strings(item[field], f"Statement {i} {field}")
    return items


def has_wildcard(value):
    return "*" in value or "?" in value


def review(policy):
    """Return potential over-permission signals from Allow statements."""
    findings = []
    for index, statement in enumerate(statements(policy), 1):
        if statement["Effect"] != "Allow":
            continue

        label = f"Statement {index}"
        if statement.get("Sid"):
            label += f" ({statement['Sid']})"

        def add(rule, severity, message, recommendation):
            if statement.get("Condition"):
                message += " A Condition is present; its impact was not evaluated."
            findings.append(Finding(rule, severity, label, message, recommendation))

        if "NotAction" in statement:
            add("IAM-001", "HIGH", "Allow uses NotAction, which can include a broad complement of actions.",
                "Review the allowed set and prefer an explicit action list when appropriate.")
        else:
            actions = strings(statement["Action"], "Action")
            if "*" in actions:
                add("IAM-002", "HIGH", "Allow includes a global action wildcard.",
                    "Replace broad action access with only operations the workload needs.")
            elif any(has_wildcard(action) for action in actions):
                add("IAM-003", "MEDIUM", "Allow includes an action wildcard pattern.",
                    "Review matching operations and use specific actions where practical.")

        if "NotResource" in statement:
            add("IAM-004", "HIGH", "Allow uses NotResource, which describes resources outside an exclusion.",
                "Review the complement carefully; use explicitly scoped resources where supported.")
        else:
            resources = strings(statement["Resource"], "Resource")
            if "*" in resources:
                add("IAM-005", "MEDIUM", "Allow includes a global resource wildcard.",
                    "Scope to required resource ARNs if the service/action supports it; otherwise document why '*' is needed.")
            elif any(has_wildcard(resource) for resource in resources):
                add("IAM-006", "LOW", "Allow includes a resource wildcard pattern.",
                    "Check that the pattern limits access to the intended objects or prefixes.")

    return findings


def unique_object(pairs):
    """Prevent duplicate JSON keys from silently hiding statement fields."""
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"Duplicate JSON key: {key}")
        result[key] = value
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("policy", type=Path, help="Local identity-policy JSON file")
    parser.add_argument("--json", action="store_true", help="Write findings as JSON instead of text")
    args = parser.parse_args(argv)
    try:
        with args.policy.open(encoding="utf-8") as stream:
            policy = json.load(stream, object_pairs_hook=unique_object)
        findings = review(policy)
    except (ValueError, OSError) as error:
        print(f"Review failed: {error}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps({
            "finding_count": len(findings),
            "findings": [asdict(finding) for finding in findings],
            "scope": "heuristic review only; not effective permissions",
        }, indent=2))
    else:
        print(f"IAM policy review: {len(findings)} finding(s)")
        for finding in findings:
            print(f"[{finding.severity}] {finding.rule} | {finding.statement}")
            print(f"  {finding.message}")
            print(f"  Review: {finding.recommendation}")
        if not findings:
            print("No findings from these rules; this does not establish policy safety.")
        print("Scope: heuristic review only; not effective permissions.")
    return 2 if findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
