"""Keep the shipped policies well formed. These tests do not deploy anything."""

import json
from pathlib import Path

import pytest

SCPS = sorted(Path("aws/scp").glob("*.json"))
README = Path("README.md").read_text(encoding="utf-8")


@pytest.mark.parametrize("path", SCPS, ids=lambda p: p.stem)
def test_scp(path):
    text = path.read_text()
    policy = json.loads(text)
    assert policy["Version"] == "2012-10-17"
    assert len(text) <= 5120
    for statement in policy["Statement"]:
        assert statement["Effect"] == "Deny"
        assert statement["Sid"].isalnum()
    assert f"aws/scp/{path.name}" in README


def test_files_were_found():
    assert SCPS
