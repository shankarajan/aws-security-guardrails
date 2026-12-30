from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Finding:
    severity: str
    statement: str
    rule: str
    advice: str


def _as_list(value) -> list:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def _is_public(principal) -> bool:
    if principal == "*":
        return True
    return isinstance(principal, dict) and "*" in _as_list(principal.get("AWS"))


def check_policy(policy: dict) -> list[Finding]:
    """Return findings for every Allow statement in an IAM policy document."""
    findings: list[Finding] = []
    for index, statement in enumerate(_as_list(policy.get("Statement")), start=1):
        if statement.get("Effect") != "Allow":
            continue
        name = statement.get("Sid") or f"statement {index}"
        actions = [action.lower() for action in _as_list(statement.get("Action"))]
        any_resource = "*" in _as_list(statement.get("Resource"))

        def add(severity: str, rule: str, advice: str) -> None:
            findings.append(Finding(severity, name, rule, advice))

        if "*" in actions or "*:*" in actions:
            add("HIGH", "all-actions", "List the exact actions needed.")
        for action in actions:
            service, _, verb = action.partition(":")
            if verb == "*" and service != "*":
                add("MEDIUM", "service-wildcard", f"Replace {action} with exact actions.")
        if "NotAction" in statement:
            add("HIGH", "allow-not-action", "Allow with NotAction grants future actions too.")
        if "NotResource" in statement:
            add("HIGH", "allow-not-resource", "Allow with NotResource grants future resources too.")
        if any_resource and {"iam:passrole", "iam:*"} & set(actions):
            add("HIGH", "pass-any-role", "Limit iam:PassRole to named role ARNs.")
        if _is_public(statement.get("Principal")) and not statement.get("Condition"):
            add("HIGH", "public-principal", "Name the principal or add a condition.")
    return findings
