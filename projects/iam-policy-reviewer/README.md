# IAM Policy Risk Reviewer

An AI-assisted learning starter for an aspiring cloud security engineer: a small,
offline Python command-line tool for identifying potentially broad permissions in
AWS IAM **identity policies**. It does not log into AWS, make requests, or change
permissions. The samples are invented for training and must not be deployed.

## What it demonstrates

- Parsing real-world-style structured JSON and checking the basic policy shape.
- Recognizing broad Allow statements, wildcard scope and negative elements.
- Explaining each finding in terms of least privilege, with a suggested review.
- Unit testing and machine-readable JSON output.

## Run locally

Requires Python 3.8+ and no third-party dependencies. From this project directory:

    python iam_review.py samples/broad.json
    python iam_review.py samples/narrow.json
    python iam_review.py samples/broad.json --json
    python -m unittest -v

The first example returns four findings. A typical finding looks like:

    [HIGH] IAM-002 | Statement 1 (BroadDemo)
      Allow includes a global action wildcard.
      Review: Replace broad action access with only operations the workload needs.

Exit codes: 0 = no rule findings; 1 = invalid input or I/O error; 2 = findings.
Code 2 is expected for broad.json. No credentials or external services are needed.

## Detection rules

| Rule | Priority* | Review signal |
| --- | --- | --- |
| IAM-001 | HIGH | Allow with NotAction |
| IAM-002 | HIGH | Action includes a global wildcard |
| IAM-003 | MEDIUM | Action uses a pattern wildcard |
| IAM-004 | HIGH | Allow with NotResource |
| IAM-005 | MEDIUM | Resource includes a global wildcard |
| IAM-006 | LOW | Resource uses a scoped wildcard pattern |

*Priority is only a learning heuristic, not an AWS severity rating. Some AWS
actions require Resource to be "*"; a broad finding is a prompt for review, not
proof of a problem.

## Scope and limitations

This is a static, statement-level reviewer, not an effective-permission engine or
a substitute for IAM Access Analyzer. It does not know the purpose of a policy,
evaluate the Condition block, resolve Deny precedence, consider permissions
boundaries, SCPs, resource-based policies, or session policies. It does not check
all action names, ARN formats, all IAM grammar, or the grant implied by narrowly
named but sensitive actions. Resource and trust policies are unsupported. No
finding does **not** imply a policy is secure or valid. Use least-privilege review
and official tools for production policies. Never upload sensitive real policies
to a public repository.

References:
- [AWS IAM JSON policy elements](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements.html)
- [AWS IAM Resource element](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_resource.html)
- [AWS IAM Access Analyzer policy validation](https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-checks-validating-policies.html)

## Learning checklist

This starter was prepared with AI assistance for Rimsha Ali's learning portfolio;
it is not a claim of independently completed professional work.

- [ ] Explain why least privilege matters and what Action/Resource/Effect mean.
- [ ] Run both samples and explain each finding and the exit status.
- [ ] Change a synthetic sample to reduce its permissions; predict and verify the result.
- [ ] Add one new defensive review rule with at least two tests.
- [ ] Write a short reflection on false positives and explain how AWS Access Analyzer differs.
