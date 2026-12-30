import pytest

from guardrail_check import check_policy
from guardrail_check.__main__ import main


def rules(**statement):
    statement = {"Effect": "Allow", "Resource": "arn:aws:s3:::example/*", **statement}
    return {finding.rule for finding in check_policy({"Statement": statement})}


@pytest.mark.parametrize(
    "statement,expected",
    [
        ({"Action": "*"}, {"all-actions"}),
        ({"Action": "s3:*"}, {"service-wildcard"}),
        ({"NotAction": "iam:*"}, {"allow-not-action"}),
        ({"Action": "s3:GetObject", "NotResource": "x"}, {"allow-not-resource"}),
        ({"Action": "iam:PassRole", "Resource": "*"}, {"pass-any-role"}),
        ({"Action": "s3:GetObject", "Principal": "*"}, {"public-principal"}),
        ({"Action": "s3:GetObject", "Principal": {"AWS": ["*"]}}, {"public-principal"}),
        ({"Action": "s3:GetObject"}, set()),
        ({"Action": "*", "Effect": "Deny"}, set()),
    ],
)
def test_rules(statement, expected):
    assert rules(**statement) == expected


def test_condition_on_public_principal_is_accepted():
    condition = {"StringEquals": {"aws:PrincipalOrgID": "o-example"}}
    assert rules(Action="s3:GetObject", Principal="*", Condition=condition) == set()


def test_exit_codes(tmp_path):
    clean = tmp_path / "clean.json"
    clean.write_text('{"Statement": []}')
    broken = tmp_path / "broken.json"
    broken.write_text("{")
    assert main([str(clean)]) == 0
    assert main(["examples/risky-policy.json"]) == 1
    assert main([str(broken)]) == 2
    assert main([]) == 2
