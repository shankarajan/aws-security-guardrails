"""Find risky statements in AWS IAM policies."""

from .iam import Finding, check_policy

__all__ = ["Finding", "check_policy"]
