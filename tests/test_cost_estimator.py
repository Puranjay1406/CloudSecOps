import os
import sys

# Ensure iac-scanner modules are importable when pytest runs from repo root
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "iac-scanner")))

from cost_estimator import (
    estimate_idle_resource_saving,
    estimate_template_cost,
)
from scanner import IaCScanner


def test_t3_micro_free_tier_fit_true():
    """Template with only a t3.micro instance returns free_tier_fit True."""
    template = {
        "Resources": {
            "WebInstance": {
                "Type": "AWS::EC2::Instance",
                "Properties": {"InstanceType": "t3.micro"},
            }
        }
    }
    result = estimate_template_cost(template)
    assert result["free_tier_fit"] is True
    assert result["estimated_monthly_cost_usd"] > 0
    assert len(result["line_items"]) == 1


def test_m5_large_not_free_tier_and_positive_cost():
    """Template with an m5.large instance returns free_tier_fit False and positive cost."""
    template = {
        "Resources": {
            "ComputeInstance": {
                "Type": "AWS::EC2::Instance",
                "Properties": {"InstanceType": "m5.large"},
            }
        }
    }
    result = estimate_template_cost(template)
    assert result["free_tier_fit"] is False
    assert result["estimated_monthly_cost_usd"] > 0


def test_nat_gateway_positive_cost():
    """Template with a NAT gateway returns a cost above 0."""
    template = {
        "Resources": {
            "NatGw": {
                "Type": "AWS::EC2::NatGateway",
                "Properties": {"SubnetId": "subnet-123"},
            }
        }
    }
    result = estimate_template_cost(template)
    assert result["estimated_monthly_cost_usd"] > 0
    assert result["free_tier_fit"] is False


def test_unknown_instance_type_does_not_crash():
    """Unknown instance type sets cost to 0 and adds 'price unknown' note without crashing."""
    template = {
        "Resources": {
            "CustomInstance": {
                "Type": "AWS::EC2::Instance",
                "Properties": {"InstanceType": "x99.superlarge"},
            }
        }
    }
    result = estimate_template_cost(template)
    assert result["estimated_monthly_cost_usd"] == 0.0
    assert any("price unknown" in item["note"] for item in result["line_items"])


def test_ref_intrinsic_does_not_crash():
    """CloudFormation Ref intrinsic value does not crash and records dynamic note."""
    template = {
        "Resources": {
            "ParamInstance": {
                "Type": "AWS::EC2::Instance",
                "Properties": {"InstanceType": {"Ref": "InstanceTypeParam"}},
            }
        }
    }
    result = estimate_template_cost(template)
    assert result["estimated_monthly_cost_usd"] == 0.0
    assert any("dynamic value" in item["note"] for item in result["line_items"])


def test_empty_resources_returns_zero_cost():
    """Template with no resources returns 0.0 cost."""
    result = estimate_template_cost({"Resources": {}})
    assert result["estimated_monthly_cost_usd"] == 0.0
    assert result["line_items"] == []


def test_scanner_includes_cost_estimate_and_preserves_keys():
    """IaCScanner.scan_dict includes cost_estimate while keeping existing output keys."""
    scanner = IaCScanner()
    result = scanner.scan_dict({
        "Resources": {
            "WebInstance": {
                "Type": "AWS::EC2::Instance",
                "Properties": {"InstanceType": "t3.micro"},
            }
        }
    })
    assert "findings" in result
    assert "summary" in result
    assert "pass" in result
    assert "cost_estimate" in result
    assert result["cost_estimate"]["free_tier_fit"] is True


def test_unknown_instance_type_saving_is_zero_with_note():
    """Unknown instance type gives 0 saving and the 'price unknown' note."""
    saving, note = estimate_idle_resource_saving("AWS::EC2::Instance", instance_type="z99.mystery")
    assert saving == 0.0
    assert note == "price unknown"


def test_rewrite_m5_large_becomes_t3_micro():
    """m5.large is rewritten to t3.micro and listed in changes."""
    import app
    client = app.app.test_client()
    tpl = (
        "AWSTemplateFormatVersion: '2010-09-09'\n"
        "Resources:\n"
        "  AppServer:\n"
        "    Type: AWS::EC2::Instance\n"
        "    Properties:\n"
        "      InstanceType: m5.large\n"
    )
    res = client.post("/api/free-tier-rewrite", json={"template": tpl})
    assert res.status_code == 200
    data = res.get_json()
    assert data["ok"] is True
    assert "InstanceType: t3.micro" in data["rewritten"]
    assert any(
        c["resource_id"] == "AppServer" and c["old"] == "m5.large" and c["new"] == "t3.micro"
        for c in data["changes"]
    )
    assert data["after"]["estimated_monthly_cost_usd"] <= data["before"]["estimated_monthly_cost_usd"]


def test_rewrite_nat_gateway_flagged_but_unchanged():
    """NAT gateway is flagged in changes without altering its template text."""
    import app
    client = app.app.test_client()
    tpl = (
        "Resources:\n"
        "  PublicNat:\n"
        "    Type: AWS::EC2::NatGateway\n"
        "    Properties:\n"
        "      SubnetId: subnet-123\n"
    )
    res = client.post("/api/free-tier-rewrite", json={"template": tpl})
    assert res.status_code == 200
    data = res.get_json()
    assert data["rewritten"] == tpl
    assert any(
        c["resource_id"] == "PublicNat" and "NAT gateway costs money every hour" in c["reason"]
        for c in data["changes"]
    )


def test_rewrite_already_free_tier_returns_no_changes():
    """Already Free-Tier-safe template returns no changes."""
    import app
    client = app.app.test_client()
    tpl = (
        "Resources:\n"
        "  Web:\n"
        "    Type: AWS::EC2::Instance\n"
        "    Properties:\n"
        "      InstanceType: t3.micro\n"
    )
    res = client.post("/api/free-tier-rewrite", json={"template": tpl})
    assert res.status_code == 200
    data = res.get_json()
    assert data["changes"] == []
    assert data["rewritten"] == tpl


def test_rewrite_preserves_comments_and_ref_lines():
    """Comments and !Ref lines remain untouched."""
    import app
    client = app.app.test_client()
    tpl = (
        "# Top-level comment\n"
        "Resources:\n"
        "  AppServer:\n"
        "    Type: AWS::EC2::Instance\n"
        "    Properties:\n"
        "      InstanceType: m5.large  # inline comment\n"
        "      SubnetId: !Ref PublicSubnet\n"
    )
    res = client.post("/api/free-tier-rewrite", json={"template": tpl})
    assert res.status_code == 200
    data = res.get_json()
    assert "# Top-level comment" in data["rewritten"]
    assert "InstanceType: t3.micro  # inline comment" in data["rewritten"]
    assert "SubnetId: !Ref PublicSubnet" in data["rewritten"]


def test_rewrite_invalid_input_returns_400():
    """Empty, invalid, or oversized input returns HTTP 400."""
    import app
    client = app.app.test_client()
    assert client.post("/api/free-tier-rewrite", json={"template": ""}).status_code == 400
    assert client.post("/api/free-tier-rewrite", json={"template": "not: [valid: yaml"}).status_code == 400
    assert client.post("/api/free-tier-rewrite", json={"template": "a" * (200 * 1024 + 1)}).status_code == 400