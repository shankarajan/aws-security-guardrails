"""Keep the shipped policies well formed. These tests do not deploy anything."""

import json
from pathlib import Path

import pytest

SCPS = sorted(Path("aws/scp").glob("*.json"))
AZURE = sorted(Path("azure/policy").glob("*.json"))


@pytest.mark.parametrize("path", SCPS, ids=lambda p: p.stem)
def test_scp(path):
    text = path.read_text()
    policy = json.loads(text)
    assert policy["Version"] == "2012-10-17"
    assert len(text) <= 5120
    for statement in policy["Statement"]:
        assert statement["Effect"] == "Deny"
        assert statement["Sid"].isalnum()


@pytest.mark.parametrize("path", AZURE, ids=lambda p: p.stem)
def test_azure_policy_starts_in_audit(path):
    properties = json.loads(path.read_text())["properties"]
    assert properties["parameters"]["effect"]["defaultValue"] == "Audit"
    assert properties["policyRule"]["then"]["effect"] == "[parameters('effect')]"


def test_files_were_found():
    assert SCPS and AZURE
