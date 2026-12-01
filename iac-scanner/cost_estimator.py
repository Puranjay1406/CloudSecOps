"""
Offline pre-deployment monthly cost estimator and Free Tier fit checker
for CloudFormation templates. Uses static approximate pricing only (no AWS API calls).
"""

import re

HOURS_PER_MONTH = 730

# Approximate on-demand hourly prices in USD (us-east-1 reference).
# These are estimates only and must be checked against the AWS pricing page for the target region.
HOURLY_PRICES_USD = {
    # EC2 instance types
    "t2.micro": 0.0116,
    "t3.micro": 0.0104,
    "t3.small": 0.0208,
    "t3.medium": 0.0416,
    "t3.large": 0.0832,
    "m5.large": 0.0960,
    # RDS instance classes
    "db.t3.micro": 0.0170,
    "db.t3.small": 0.0340,
    "db.t4g.micro": 0.0160,
    # Networking
    "NAT_GATEWAY": 0.0450,
}

# Approximate EBS storage prices in USD per GB-month (us-east-1 reference).
# These are estimates only and must be checked against the AWS pricing page for the target region.
EBS_GB_MONTHLY_PRICES_USD = {
    "gp2": 0.10,
    "gp3": 0.08,
}

# Instance types eligible for AWS Free Tier (e.g., 750 hrs/month within first 12 months).
# The user must confirm current AWS Free Tier terms and eligibility for their account.
FREE_TIER_TYPES = {
    "t2.micro",
    "t3.micro",
    "db.t3.micro",
    "db.t4g.micro",
}


def _is_intrinsic(value):
    """Return True if value is a CloudFormation intrinsic function dict (e.g. Ref or Fn::*)."""
    if not isinstance(value, dict):
        return False
    return "Ref" in value or any(str(k).startswith("Fn::") for k in value)


def _estimate_priced_resource(resource_id, resource_type, instance_type, note_prefix=""):
    """Compute monthly cost and line item for an EC2, RDS, or NAT Gateway resource."""
    if _is_intrinsic(instance_type):
        return {
            "resource_id": resource_id,
            "resource_type": resource_type,
            "instance_type": str(instance_type),
            "monthly_cost_usd": 0.0,
            "note": "dynamic value, not estimated",
        }, False

    if not isinstance(instance_type, str) or not instance_type:
        return {
            "resource_id": resource_id,
            "resource_type": resource_type,
            "instance_type": "",
            "monthly_cost_usd": 0.0,
            "note": "price unknown, not included",
        }, False

    hourly = HOURLY_PRICES_USD.get(instance_type)
    if hourly is None:
        return {
            "resource_id": resource_id,
            "resource_type": resource_type,
            "instance_type": instance_type,
            "monthly_cost_usd": 0.0,
            "note": "price unknown, not included",
        }, False

    monthly_cost = round(hourly * HOURS_PER_MONTH, 2)
    is_free_tier = instance_type in FREE_TIER_TYPES
    note = f"{note_prefix}Free Tier eligible (confirm terms)" if is_free_tier else f"{note_prefix}on-demand estimate"
    return {
        "resource_id": resource_id,
        "resource_type": resource_type,
        "instance_type": instance_type,
        "monthly_cost_usd": monthly_cost,
        "note": note,
    }, is_free_tier


def estimate_template_cost(template_dict):
    """
    Estimate monthly USD cost and Free Tier fit for a parsed CloudFormation template dict.
    Returns {"estimated_monthly_cost_usd": float, "free_tier_fit": bool, "line_items": [...]}.
    """
    if not isinstance(template_dict, dict):
        return {
            "estimated_monthly_cost_usd": 0.0,
            "free_tier_fit": True,
            "line_items": [],
        }

    resources = template_dict.get("Resources") or {}
    if not isinstance(resources, dict) or not resources:
        return {
            "estimated_monthly_cost_usd": 0.0,
            "free_tier_fit": True,
            "line_items": [],
        }

    line_items = []
    total_cost = 0.0
    # Free Tier fit starts True and becomes False if any priced resource is not in
    # FREE_TIER_TYPES or incurs a non-zero cost other than a free-tier instance.
    free_tier_fit = True

    for resource_id, resource in resources.items():
        if not isinstance(resource, dict):
            continue
        resource_type = resource.get("Type", "")
        props = resource.get("Properties") or {}
        if not isinstance(props, dict):
            props = {}

        if resource_type == "AWS::EC2::Instance":
            inst_type = props.get("InstanceType", "t2.micro")
            item, is_ft = _estimate_priced_resource(resource_id, resource_type, inst_type)
            line_items.append(item)
            total_cost += item["monthly_cost_usd"]
            if not is_ft:
                free_tier_fit = False

        elif resource_type == "AWS::RDS::DBInstance":
            db_class = props.get("DBInstanceClass", "")
            item, is_ft = _estimate_priced_resource(resource_id, resource_type, db_class)
            line_items.append(item)
            total_cost += item["monthly_cost_usd"]
            if not is_ft:
                free_tier_fit = False

        elif resource_type == "AWS::EC2::NatGateway":
            item, is_ft = _estimate_priced_resource(resource_id, resource_type, "NAT_GATEWAY")
            line_items.append(item)
            total_cost += item["monthly_cost_usd"]
            if not is_ft or item["monthly_cost_usd"] > 0:
                free_tier_fit = False

        elif resource_type == "AWS::EC2::EIP":
            has_assoc = "InstanceId" in props or "AllocationId" in props
            if not has_assoc:
                line_items.append({
                    "resource_id": resource_id,
                    "resource_type": resource_type,
                    "instance_type": "",
                    "monthly_cost_usd": 0.0,
                    "note": "unassociated EIP (idle EIPs may incur small hourly charges)",
                })

    return {
        "estimated_monthly_cost_usd": round(total_cost, 2),
        "free_tier_fit": free_tier_fit,
        "line_items": line_items,
    }


def estimate_idle_resource_saving(resource_type, instance_type=None, volume_type=None, size_gb=0):
    """
    Estimate potential monthly USD saving for an idle EC2 instance or orphaned EBS volume.
    Returns (saving_usd: float, note: str or None). Never calls AWS APIs or modifies resources.
    """
    if resource_type == "AWS::EC2::Instance":
        hourly = HOURLY_PRICES_USD.get(instance_type)
        if hourly is None:
            return 0.0, "price unknown"
        return round(hourly * HOURS_PER_MONTH, 2), None

    if resource_type == "AWS::EC2::Volume":
        per_gb = EBS_GB_MONTHLY_PRICES_USD.get(volume_type)
        if per_gb is None:
            return 0.0, "price unknown"
        return round(per_gb * float(size_gb or 0), 2), None

    return 0.0, "price unknown"


_INSTANCE_TYPE_RE = re.compile(r"^(\s*InstanceType:\s*)(['\"]?)([^\s'\"#]+)(\2)(.*)$")
_DB_CLASS_RE = re.compile(r"^(\s*DBInstanceClass:\s*)(['\"]?)([^\s'\"#]+)(\2)(.*)$")
_RESOURCE_KEY_RE = re.compile(r"^(\s+)([A-Za-z0-9_-]+):\s*(?:#.*)?$")


def rewrite_template_free_tier(template_text, parsed_template):
    """
    Rewrite non-Free-Tier EC2 InstanceType and RDS DBInstanceClass values in-place
    using line-level regexes so comments, formatting, and !Ref/!Sub tags are preserved.
    Flags AWS::EC2::NatGateway without modifying it.
    Returns (rewritten_text: str, changes: list[dict]).
    """
    resources = (parsed_template or {}).get("Resources") or {}
    if not isinstance(resources, dict):
        resources = {}

    resource_types = {
        rid: (res.get("Type", "") if isinstance(res, dict) else "")
        for rid, res in resources.items()
    }

    lines = template_text.splitlines(keepends=True)
    out_lines = []
    changes = []

    in_resources = False
    resources_indent = None
    resource_key_indent = None
    current_resource_id = None

    for line in lines:
        stripped = line.strip()

        # Track whether we are inside the top-level Resources block
        if not in_resources:
            if re.match(r"^Resources:\s*(?:#.*)?$", line):
                in_resources = True
                resources_indent = len(line) - len(line.lstrip())
            out_lines.append(line)
            continue

        # Exit Resources block if another top-level key appears
        if stripped and not stripped.startswith("#"):
            indent = len(line) - len(line.lstrip())
            if indent <= resources_indent and not stripped.startswith("-"):
                in_resources = False
                current_resource_id = None
                out_lines.append(line)
                continue

            # Detect resource logical IDs directly under Resources:
            key_match = _RESOURCE_KEY_RE.match(line.rstrip("\r\n"))
            if key_match:
                key_indent = len(key_match.group(1))
                key_name = key_match.group(2)
                if key_name in resource_types and (resource_key_indent is None or key_indent == resource_key_indent):
                    resource_key_indent = key_indent
                    current_resource_id = key_name
                    out_lines.append(line)
                    continue

        res_type = resource_types.get(current_resource_id, "")
        line_ending = "\r\n" if line.endswith("\r\n") else ("\n" if line.endswith("\n") else "")
        body = line[:-len(line_ending)] if line_ending else line

        if res_type == "AWS::EC2::Instance":
            m = _INSTANCE_TYPE_RE.match(body)
            if m:
                prefix, quote, old_val, _, suffix = m.groups()
                if not old_val.startswith("!") and old_val not in FREE_TIER_TYPES:
                    new_body = f"{prefix}{quote}t3.micro{quote}{suffix}"
                    out_lines.append(new_body + line_ending)
                    changes.append({
                        "resource_id": current_resource_id,
                        "field": "InstanceType",
                        "old": old_val,
                        "new": "t3.micro",
                        "reason": "not Free Tier eligible",
                    })
                    continue

        elif res_type == "AWS::RDS::DBInstance":
            m = _DB_CLASS_RE.match(body)
            if m:
                prefix, quote, old_val, _, suffix = m.groups()
                if not old_val.startswith("!") and old_val not in FREE_TIER_TYPES:
                    new_body = f"{prefix}{quote}db.t3.micro{quote}{suffix}"
                    out_lines.append(new_body + line_ending)
                    changes.append({
                        "resource_id": current_resource_id,
                        "field": "DBInstanceClass",
                        "old": old_val,
                        "new": "db.t3.micro",
                        "reason": "not Free Tier eligible",
                    })
                    continue

        out_lines.append(line)

    # Flag NAT Gateways without modifying their lines
    for rid, rtype in resource_types.items():
        if rtype == "AWS::EC2::NatGateway":
            changes.append({
                "resource_id": rid,
                "field": "Type",
                "old": "AWS::EC2::NatGateway",
                "new": "AWS::EC2::NatGateway",
                "reason": "NAT gateway costs money every hour; review whether it is needed",
            })

    return "".join(out_lines), changes