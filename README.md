# cloud-security-guardrails

[![tests](https://github.com/shankarajan/cloud-security-guardrails/actions/workflows/tests.yml/badge.svg)](https://github.com/shankarajan/cloud-security-guardrails/actions/workflows/tests.yml)

Reusable preventive guardrails for AWS and Azure, plus a small checker that finds risky AWS IAM policies before they are deployed.

```mermaid
flowchart LR
    C[Policy change] --> K[IAM checker in CI]
    K -- High finding --> F[Fix it]
    K -- Pass --> D[Deploy]
    D --> P{Organization guardrails<br/>SCP and Azure Policy}
    P -- Violates --> B[Denied or audited]
    P -- Complies --> R[Resource created]
```

## AWS service control policies

| File in `aws/scp` | Effect |
|---|---|
| `deny-leave-organization` | Member accounts cannot leave the organization |
| `deny-root-user` | Blocks root user activity in member accounts |
| `protect-security-services` | CloudTrail, Config and GuardDuty cannot be switched off |
| `protect-s3-public-access-block` | The account-level public access block cannot be changed |
| `require-imdsv2` | New EC2 instances must use IMDSv2 |

Three of these exempt a role named `SecurityBreakGlass`. Rename it to match your own emergency role, and tightly control who can create or assume a role with that name.

## Azure Policy definitions

| File in `azure/policy` | Flags |
|---|---|
| `storage-no-public-blob` | Storage accounts that allow anonymous blob access |
| `storage-https-only` | Storage accounts that accept plain HTTP |
| `nsg-no-internet-management-ports` | SSH or RDP open to the internet |
| `require-owner-tag` | Resources without an owner |

Every definition defaults to `Audit`, so you can see the impact before choosing `Deny`.

## IAM policy checker

Requires Python 3.11 or later and has no dependencies.

```bash
git clone https://github.com/shankarajan/cloud-security-guardrails.git
cd cloud-security-guardrails
python -m guardrail_check examples/risky-policy.json
```

```text
examples/risky-policy.json: 2 finding(s)
  MEDIUM DeployAccess: service-wildcard. Replace s3:* with exact actions.
  HIGH   DeployAccess: pass-any-role. Limit iam:PassRole to named role ARNs.
```

It exits with `1` on any high finding, so it can fail a pipeline.

## Rolling out safely

1. Test in a sandbox organizational unit or subscription.
2. Review what would have been blocked, using CloudTrail or Azure Policy compliance results.
3. Confirm the emergency access path works.
4. Expand one organizational unit or management group at a time.

## Limits

- The tests check structure and safe defaults. They do not deploy to AWS or Azure.
- SCPs do not apply to the management account or to service-linked roles.
- The network policy covers standalone rules with a single source prefix and ports 22 and 3389 listed exactly. It does not catch port ranges such as `20-25`, source prefix lists, or rules declared inside the network security group resource.
- The checker looks for common high-risk patterns. Use it alongside IAM Access Analyzer, not instead of it.

## Questions and contributions

Issues and pull requests are welcome. Please leave out credentials, account IDs and anything confidential. If this helped you, a star helps others find it.

## License

[MIT](LICENSE)
