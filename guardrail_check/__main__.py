"""Usage: python -m guardrail_check policy.json [more.json ...]"""

import json
import sys
from pathlib import Path

from .iam import check_policy


def main(paths: list[str]) -> int:
    if not paths:
        print(__doc__, file=sys.stderr)
        return 2
    high = False
    for path in paths:
        try:
            policy = json.loads(Path(path).read_text(encoding="utf-8"))
        except (OSError, ValueError) as error:
            print(f"{path}: cannot read policy: {error}", file=sys.stderr)
            return 2
        findings = check_policy(policy)
        print(f"{path}: {len(findings)} finding(s)")
        for item in findings:
            print(f"  {item.severity:<6} {item.statement}: {item.rule}. {item.advice}")
            high = high or item.severity == "HIGH"
    return 1 if high else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
