# aws-security-guardrails

[![tests](https://github.com/shankarajan/aws-security-guardrails/actions/workflows/tests.yml/badge.svg)](https://github.com/shankarajan/aws-security-guardrails/actions/workflows/tests.yml)

Two layers of protection for AWS. Five service control policies (SCPs) stop the mistakes that hurt most, such as switching off logging. A small checker finds risky IAM policies in a pull request, before anyone deploys them.

**Jump to:** [Start](#start) · [Architecture](#architecture) · [Policies](#service-control-policies) · [Before and after](#before-and-after) · [What can break](#what-can-break) · [Rollout](#rollout) · [IAM checker](#iam-policy-checker) · [Permissions](#permissions) · [Limits](#limits) · [AWS documentation](#aws-documentation)

## Start

The checker requires Python 3.11 or later and has no dependencies. It works offline and needs no AWS account.

```bash
git clone https://github.com/shankarajan/aws-security-guardrails.git
cd aws-security-guardrails
python -m guardrail_check examples/risky-policy.json
```

```text
examples/risky-policy.json: 2 finding(s)
  MEDIUM DeployAccess: service-wildcard. Replace s3:* with exact actions.
  HIGH   DeployAccess: pass-any-role. Limit iam:PassRole to named role ARNs.
```

## Architecture

![Workflow from infrastructure code, through checks and service control policies, to AWS accounts](docs/architecture.svg)

Open and edit in draw.io: [architecture](https://app.diagrams.net/#Uhttps%3A%2F%2Fraw.githubusercontent.com%2Fshankarajan%2Faws-security-guardrails%2Fmain%2Fdocs%2Farchitecture.drawio) · [workflow](https://app.diagrams.net/#Uhttps%3A%2F%2Fraw.githubusercontent.com%2Fshankarajan%2Faws-security-guardrails%2Fmain%2Fdocs%2Fworkflow.drawio)

![What happens to a policy change and a request, as a flowchart](docs/workflow.svg)

An SCP never grants access. It only limits what IAM policies in member accounts can allow.

## Service control policies

| Policy | Effect | Break-glass exempt |
|---|---|---|
| [Deny leaving the organization](aws/scp/deny-leave-organization.json) | Member accounts cannot leave | No |
| [Deny root user](aws/scp/deny-root-user.json) | Blocks root user activity in member accounts | No |
| [Protect security services](aws/scp/protect-security-services.json) | CloudTrail, Config and GuardDuty cannot be switched off | Yes |
| [Protect S3 public access block](aws/scp/protect-s3-public-access-block.json) | The account-level block cannot be changed | Yes |
| [Require IMDSv2](aws/scp/require-imdsv2.json) | New EC2 instances must use IMDSv2 | For later changes only |

The exemption is a role named `SecurityBreakGlass`. Rename it to match your emergency role, and tightly control who can create or assume a role with that name.

## Before and after

| Policy | Allowed before | After |
|---|---|---|
| Deny leaving | An account administrator runs `aws organizations leave-organization` | Denied |
| Deny root user | Someone signs in as root and creates an access key | Denied |
| Protect security services | An attacker runs `aws cloudtrail stop-logging` | Denied, unless using the break-glass role |
| Protect S3 block | An administrator turns the account block off to share one bucket | Denied, unless using the break-glass role |
| Require IMDSv2 | `aws ec2 run-instances` without metadata options | Denied unless `HttpTokens=required` |

## What can break

| Policy | Check first |
|---|---|
| Deny root user | The few tasks that only the root user can do. Detach the policy for those, with approval |
| Protect security services | Automation that updates trails or GuardDuty settings, such as your landing zone roles. Add them to the exemption |
| Protect S3 block | Accounts that host public websites straight from S3, and tools that set the account-level block. Set the block **before** attaching this policy |
| Require IMDSv2 | Launch templates, Auto Scaling groups and older images or software that still use IMDSv1 |
| Deny leaving | Planned account transfers |

## Rollout

1. Turn the account-level S3 public access block on where you want it.
2. Create and test the break-glass role.
3. Search CloudTrail for recent use of the actions you are about to deny.
4. Attach one policy to a sandbox organizational unit (OU) with one test account.
5. Run normal deployments there, then test the break-glass path.
6. Expand one OU at a time. Never start at the organization root.
7. To undo, detach the policy. Nothing else needs to be restored.

```bash
aws organizations create-policy --type SERVICE_CONTROL_POLICY \
  --name require-imdsv2 --description "New instances must use IMDSv2" \
  --content file://aws/scp/require-imdsv2.json

aws organizations attach-policy --policy-id <policy-id> --target-id <sandbox-ou-id>
```

## IAM policy checker

| Rule | Severity | Finds |
|---|---|---|
| `all-actions` | High | `"Action": "*"` |
| `allow-not-action` | High | `Allow` with `NotAction`, which also grants future actions |
| `allow-not-resource` | High | `Allow` with `NotResource` |
| `pass-any-role` | High | `iam:PassRole` on every resource |
| `public-principal` | High | A public principal with no condition |
| `service-wildcard` | Medium | A whole service, such as `s3:*` |

| Exit code | Meaning |
|---|---|
| 0 | No high findings |
| 1 | At least one high finding |
| 2 | A file could not be read |

Use it in GitHub Actions:

```yaml
- uses: actions/checkout@v4
- uses: actions/checkout@v4
  with:
    repository: shankarajan/aws-security-guardrails
    path: guardrails
- run: PYTHONPATH=guardrails python3 -m guardrail_check policies/*.json
```

For production, pin the second checkout to a commit with `ref`.

## Permissions

| Task | Needs |
|---|---|
| Run the checker | Nothing in AWS |
| Create and attach SCPs | `organizations:CreatePolicy` and `organizations:AttachPolicy`, from the management account or a delegated administrator |
| Review SCPs | `organizations:DescribePolicy`, `organizations:ListPolicies` and `organizations:ListTargetsForPolicy` |

The organization must have all features enabled and the SCP policy type turned on.

## Limits

- The tests check structure. They do not deploy to AWS, so test in a sandbox OU first.
- SCPs do not apply to the management account or to service-linked roles.
- The checker looks for common high-risk patterns. It does not work out effective access. Use it alongside IAM Access Analyzer, not instead of it.
- A condition is not proof of safety. The checker sees that a condition exists, not whether it is strong enough.

## Troubleshooting

| Problem | Try |
|---|---|
| A deployment gets `AccessDenied` | Look for "explicit deny in a service control policy" in the message, then check which policies are attached |
| A policy has no effect | Confirm the account is not the management account and is inside the OU |
| `No module named guardrail_check` | Run the command from the repository folder, or set `PYTHONPATH` |

## File tree

```text
aws-security-guardrails/
├── .github/workflows/tests.yml  runs the tests on every change
├── aws/scp/                     five service control policies
├── docs/               diagrams, as images and editable draw.io files
├── examples/risky-policy.json   try the checker on this
├── guardrail_check/
│   ├── iam.py                   the rules
│   └── __main__.py              the command line
├── tests/
└── LICENSE
```

Run the tests with `python -m pip install pytest` and `python -m pytest`.

## AWS documentation

- [Service control policies](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_scps.html)
- [SCP syntax](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_scps_syntax.html)
- [Troubleshooting organization policies](https://docs.aws.amazon.com/organizations/latest/userguide/org_troubleshoot_policies.html)
- [Using AWS Organizations for security](https://docs.aws.amazon.com/prescriptive-guidance/latest/security-reference-architecture/organizations-security.html), from the AWS Security Reference Architecture
- [AWS Well-Architected](https://docs.aws.amazon.com/wellarchitected/)
- [Landing Zone Accelerator on AWS](https://github.com/awslabs/landing-zone-accelerator-on-aws)

**Working on Azure too?** See [azure-policy-guardrails](https://github.com/shankarajan/azure-policy-guardrails).

## Questions and contributions

Issues and pull requests are welcome. Please leave out account IDs, credentials and anything confidential. If this helped you, a star helps others find it.

## License and trademarks

[MIT](LICENSE). This is an independent project, not affiliated with or endorsed by Amazon Web Services. Diagrams were made with draw.io. Product names and icons belong to their owners.
