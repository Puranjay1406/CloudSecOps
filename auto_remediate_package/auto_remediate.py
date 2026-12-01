import os
import re
import boto3
from boto3.dynamodb.conditions import Key
from botocore.exceptions import ClientError
from datetime import datetime, timezone

TABLE_NAME = os.environ.get('TABLE_NAME', 'SecurityFindings')
DEFAULT_REGION = os.environ.get('AWS_DEFAULT_REGION', 'ap-south-1')

NO_AUTOMATIC_FIX = "No safe automatic fix exists for this kind of finding"


def resolve_region(session=None, region=None):
    """Region to use: the one asked for, else the connected session's own, else the default."""
    return region or getattr(session, 'region_name', None) or DEFAULT_REGION


def issue_key(issue):
    """
    The stable part of an issue text. Details in brackets change between scans
    (key age in days, CPU %, volume size), so they are left out when two findings are compared.
    """
    return re.sub(r'\s*\([^)]*\)', '', issue or '').strip().lower()


def get_clients(session=None, region=None):
    reg = resolve_region(session, region)
    source = session if session else boto3
    return (
        source.client('s3', region_name=reg),
        source.client('iam', region_name=reg),
        source.client('ec2', region_name=reg),
        source.resource('dynamodb', region_name=reg)
    )


def lambda_handler(event, context):
    """
    AWS Lambda handler for Auto-Remediate.
    Fetches open findings and applies safe automated fixes.
    """
    return run_auto_remediation()


# --- Choosing the fix ---

def apply_fix(item, s3_client, iam_client, ec2_client):
    """
    Picks the fix from the KIND of finding (resource type and issue text together),
    never from the resource type alone. Returns (fixed, message).

    fixed is True only when a change was made, or when the resource no longer exists.
    A finding with no safe automatic fix returns (False, NO_AUTOMATIC_FIX) and is left OPEN.
    """
    res_type = item.get('resource_type', '')
    res_id = item.get('resource_id', '')
    issue = (item.get('issue') or '').lower()

    if res_type == 'AWS::S3::Bucket':
        if 'encryption' in issue:
            return fix_s3_encryption(s3_client, res_id)
        if 'public access' in issue:
            return fix_s3_block_public_access(s3_client, res_id)
        if 'versioning' in issue:
            return fix_s3_versioning(s3_client, res_id)
        return False, NO_AUTOMATIC_FIX

    if res_type == 'AWS::IAM::AccessKey':
        if '90 days' not in issue:
            return False, NO_AUTOMATIC_FIX
        if ':' not in res_id:
            return False, f"Invalid IAM access key resource ID format: {res_id}"
        username, key_id = res_id.split(':', 1)
        return fix_old_iam_key(iam_client, username, key_id)

    if res_type == 'AWS::EC2::Instance':
        if 'missing required tags' in issue or 'missing tags' in issue:
            return fix_ec2_missing_tags(ec2_client, res_id)
        # A public IP or an idle instance needs a person to decide: no fix is applied.
        return False, NO_AUTOMATIC_FIX

    if res_type == 'AWS::EC2::SecurityGroup':
        if 'port 22' in issue or 'port 3389' in issue or '0.0.0.0/0' in issue:
            return fix_open_security_group(ec2_client, res_id)
        return False, NO_AUTOMATIC_FIX

    # RDS findings, unattached EBS volumes and anything else
    return False, NO_AUTOMATIC_FIX


def load_open_findings(table):
    """Every OPEN finding in the table, following DynamoDB pagination."""
    items = []
    scan_kwargs = {
        'FilterExpression': '#st = :open_status',
        'ExpressionAttributeNames': {'#st': 'status'},
        'ExpressionAttributeValues': {':open_status': 'OPEN'}
    }
    while True:
        response = table.scan(**scan_kwargs)
        items.extend(response.get('Items', []))
        start_key = response.get('LastEvaluatedKey')
        if not start_key:
            break
        scan_kwargs['ExclusiveStartKey'] = start_key
    return items


def find_finding(table, finding_id):
    """Looks a finding up by its ID (the table's partition key). Returns the item or None."""
    response = table.query(KeyConditionExpression=Key('finding_id').eq(finding_id))
    items = response.get('Items', [])
    return items[0] if items else None


# --- Bulk and single remediation ---

def run_auto_remediation(session=None):
    """
    Runs the auto-remediation engine across all open findings in DynamoDB.
    Supported 5 Safe Fixes:
      1. Enforce S3 Block Public Access (all 4 settings).
      2. Enforce S3 Default Server-Side Encryption (AES256).
      3. Inactivate IAM Access Keys older than 90 days.
      4. Apply required tags (Environment, Owner) to EC2 instances.
      5. Restrict Security Group open ingress (0.0.0.0/0) on SSH (22) and RDP (3389).
    Findings of any other kind are reported back as needing manual action.
    """
    s3_client, iam_client, ec2_client, dynamodb = get_clients(session)
    table = dynamodb.Table(TABLE_NAME)

    try:
        findings = load_open_findings(table)
    except ClientError as e:
        return {
            "statusCode": 500,
            "error": f"Failed to scan DynamoDB: {str(e)}"
        }

    remediated_findings = []
    failed_findings = []
    handled = set()

    for item in findings:
        res_id = item.get('resource_id', '')
        raw_issue = item.get('issue', '')

        # A duplicate of a finding already handled in this run
        key = (res_id, issue_key(raw_issue))
        if key in handled:
            continue
        handled.add(key)

        fixed, message = apply_fix(item, s3_client, iam_client, ec2_client)

        if fixed:
            mark_finding_remediated(
                table,
                item['finding_id'],
                item['timestamp'],
                action_taken=message,
                resource_id=res_id,
                issue=raw_issue
            )
            remediated_findings.append({
                "finding_id": item['finding_id'],
                "resource_id": res_id,
                "action": message
            })
        else:
            failed_findings.append({
                "finding_id": item.get('finding_id'),
                "resource_id": res_id,
                "reason": message
            })

    return {
        "statusCode": 200,
        "success": True,
        "message": f"Auto-Remediation engine processed {len(handled)} findings. Fixed {len(remediated_findings)} issues.",
        "remediated_count": len(remediated_findings),
        "remediated_findings": remediated_findings,
        "failed_findings": failed_findings,
        "total_scanned": len(handled)
    }


def remediate_single_finding(finding_id, session=None):
    """
    Remediates one finding by ID. When no safe automatic fix exists, or the fix fails,
    the finding stays OPEN and the reply carries step-by-step manual guidance.
    """
    s3_client, iam_client, ec2_client, dynamodb = get_clients(session)
    table = dynamodb.Table(TABLE_NAME)

    try:
        item = find_finding(table, finding_id)
    except Exception as e:
        return {"success": False, "error": f"Failed to query DynamoDB: {str(e)}"}

    if not item:
        return {"success": False, "error": f"Finding ID '{finding_id}' not found."}

    res_type = item.get('resource_type', '')
    res_id = item.get('resource_id', '')
    raw_issue = item.get('issue', '')

    fixed, message = apply_fix(item, s3_client, iam_client, ec2_client)

    if fixed:
        mark_finding_remediated(
            table,
            item['finding_id'],
            item['timestamp'],
            action_taken=message,
            resource_id=res_id,
            issue=raw_issue
        )
        return {
            "success": True,
            "message": f"Finding remediated: {message}",
            "action_taken": message,
            "finding_id": finding_id,
            "resource_id": res_id
        }

    return {
        "success": False,
        "error": f"Not fixed automatically ({res_id}). Reason: {message}",
        "can_manual_resolve": True,
        "finding_id": finding_id,
        "resource_id": res_id,
        "issue": raw_issue,
        "manual_guidance": get_manual_guidance(res_type, raw_issue, res_id)
    }


# --- Safe Fix Implementations ---
# Each returns (fixed, message). A resource that no longer exists counts as fixed (stale finding).

def fix_s3_block_public_access(s3_client, bucket_name):
    """Enforces all 4 public access block flags on S3 bucket."""
    try:
        s3_client.put_public_access_block(
            Bucket=bucket_name,
            PublicAccessBlockConfiguration={
                'BlockPublicAcls': True,
                'IgnorePublicAcls': True,
                'BlockPublicPolicy': True,
                'RestrictPublicBuckets': True
            }
        )
        return True, "Enforced S3 Block Public Access (all 4 flags enabled)"
    except ClientError as e:
        if e.response.get('Error', {}).get('Code', '') == 'NoSuchBucket':
            return True, f"Bucket '{bucket_name}' no longer exists in AWS (stale finding resolved)"
        err_msg = f"Error blocking public access on {bucket_name}: {e}"
        print(err_msg)
        return False, err_msg


def fix_s3_encryption(s3_client, bucket_name):
    """Enforces default AES256 server-side encryption on S3 bucket."""
    try:
        s3_client.put_bucket_encryption(
            Bucket=bucket_name,
            ServerSideEncryptionConfiguration={
                'Rules': [{'ApplyServerSideEncryptionByDefault': {'SSEAlgorithm': 'AES256'}}]
            }
        )
        return True, "Enforced AES256 Default Server-Side Encryption on S3 Bucket"
    except ClientError as e:
        if e.response.get('Error', {}).get('Code', '') == 'NoSuchBucket':
            return True, f"Bucket '{bucket_name}' no longer exists in AWS (stale finding resolved)"
        err_msg = f"Error applying encryption on {bucket_name}: {e}"
        print(err_msg)
        return False, err_msg


def fix_old_iam_key(iam_client, username, access_key_id):
    """Inactivates stale IAM access keys older than 90 days."""
    try:
        iam_client.update_access_key(
            UserName=username,
            AccessKeyId=access_key_id,
            Status='Inactive'
        )
        return True, f"Deactivated stale IAM Access Key {access_key_id} for user {username}"
    except ClientError as e:
        if e.response.get('Error', {}).get('Code', '') in ('NoSuchEntity', 'NoSuchEntityException'):
            return True, f"IAM key {access_key_id} or user {username} no longer exists in AWS (stale finding resolved)"
        err_msg = f"Error deactivating IAM key {access_key_id}: {e}"
        print(err_msg)
        return False, err_msg


def fix_ec2_missing_tags(ec2_client, instance_id):
    """Applies mandatory tags (Environment, Owner) to EC2 instance."""
    try:
        ec2_client.create_tags(
            Resources=[instance_id],
            Tags=[
                {'Key': 'Environment', 'Value': 'AuditRemediated'},
                {'Key': 'Owner', 'Value': 'CloudSecOpsPlatform'},
                {'Key': 'RemediatedAt', 'Value': datetime.now(timezone.utc).isoformat()}
            ]
        )
        return True, "Applied mandatory tags (Environment=AuditRemediated, Owner=CloudSecOpsPlatform)"
    except ClientError as e:
        if e.response.get('Error', {}).get('Code', '') in ('InvalidInstanceID.NotFound', 'InvalidInstanceId'):
            return True, f"EC2 Instance {instance_id} no longer exists in AWS (stale finding resolved)"
        err_msg = f"Error applying EC2 tags on {instance_id}: {e}"
        print(err_msg)
        return False, err_msg


def fix_open_security_group(ec2_client, sg_id):
    """Revokes open 0.0.0.0/0 ingress on ports 22 (SSH) and 3389 (RDP)."""
    try:
        ec2_client.revoke_security_group_ingress(
            GroupId=sg_id,
            IpPermissions=[
                {
                    'IpProtocol': 'tcp',
                    'FromPort': 22,
                    'ToPort': 22,
                    'IpRanges': [{'CidrIp': '0.0.0.0/0'}]
                },
                {
                    'IpProtocol': 'tcp',
                    'FromPort': 3389,
                    'ToPort': 3389,
                    'IpRanges': [{'CidrIp': '0.0.0.0/0'}]
                }
            ]
        )
        return True, "Revoked open public 0.0.0.0/0 ingress on ports 22 and 3389"
    except ClientError as e:
        if e.response.get('Error', {}).get('Code', '') == 'InvalidGroup.NotFound':
            return True, f"Security group '{sg_id}' no longer exists in AWS (stale finding resolved)"
        err_msg = f"Error revoking open SG ingress on {sg_id}: {e}"
        print(err_msg)
        return False, err_msg


def fix_s3_versioning(s3_client, bucket_name):
    """Enables S3 bucket object versioning."""
    try:
        s3_client.put_bucket_versioning(
            Bucket=bucket_name,
            VersioningConfiguration={'Status': 'Enabled'}
        )
        return True, f"Enabled S3 Bucket Versioning on {bucket_name}"
    except ClientError as e:
        if e.response.get('Error', {}).get('Code', '') == 'NoSuchBucket':
            return True, f"Bucket '{bucket_name}' no longer exists in AWS (stale finding resolved)"
        err_msg = f"Error enabling versioning on {bucket_name}: {e}"
        print(err_msg)
        return False, err_msg


# --- Marking findings resolved ---

def _set_resolved(table, finding_id, timestamp, action_taken, resolved_at):
    table.update_item(
        Key={'finding_id': finding_id, 'timestamp': timestamp},
        UpdateExpression="SET #st = :rem_status, #rem = :done, #act = :action, #rt = :rtime",
        ExpressionAttributeNames={
            "#st": "status",
            "#rem": "remediation_status",
            "#act": "remediation_action",
            "#rt": "remediated_at"
        },
        ExpressionAttributeValues={
            ":rem_status": "RESOLVED",
            ":done": "COMPLETED",
            ":action": action_taken,
            ":rtime": resolved_at
        }
    )


def mark_finding_remediated(table, finding_id, timestamp, action_taken="Automated Remediation Completed",
                            resource_id=None, issue=None):
    """
    Marks the finding RESOLVED in DynamoDB. When resource_id and issue are given, older
    duplicates of the same finding (same resource, same issue) that are still OPEN are
    resolved with it, so one fix does not leave copies behind.
    """
    now_iso = datetime.now(timezone.utc).isoformat()
    try:
        _set_resolved(table, finding_id, timestamp, action_taken, now_iso)
    except Exception as e:
        print(f"Error marking finding {finding_id} remediated: {e}")

    if not (resource_id and issue):
        return

    try:
        wanted = issue_key(issue)
        for other in load_open_findings(table):
            if other.get('finding_id') == finding_id or other.get('resource_id') != resource_id:
                continue
            if issue_key(other.get('issue')) == wanted:
                _set_resolved(table, other['finding_id'], other['timestamp'],
                              f"Resolved together with finding {finding_id}: {action_taken}", now_iso)
    except Exception as e:
        print(f"Notice: could not resolve duplicates for {resource_id}: {e}")


# --- Manual guidance ---

def get_manual_guidance(res_type, issue, res_id=""):
    """Step-by-step guidance for fixing a finding by hand in the AWS Console."""
    kind = (res_type or '').lower()
    iss = (issue or '').lower()

    if 'rds' in kind and 'encryption' in iss:
        steps = [
            "AWS cannot encrypt an existing unencrypted RDS database in place.",
            f"1. Take a manual snapshot of '{res_id}'.",
            "2. Copy the snapshot and enable encryption in the copy settings.",
            "3. Restore a new DB instance from the encrypted copy.",
            "4. Point the application at the new instance, then delete the old one.",
        ]
    elif 'rds' in kind:
        steps = [
            "1. Open the RDS console and choose Databases.",
            f"2. Select '{res_id}' and choose Modify.",
            "3. Under Additional configuration > Backup, set the backup retention period to 7 days or more.",
            "4. Choose Continue, pick when to apply, and choose Modify DB instance.",
            "Note: changing retention from 0 days to a higher value causes a short outage.",
        ]
    elif 'ec2::instance' in kind and 'public' in iss:
        steps = [
            f"1. Open the EC2 console, choose Instances and find '{res_id}'.",
            "2. If an Elastic IP is attached: Actions > Networking > Disassociate Elastic IP address.",
            "3. An auto-assigned public IP cannot be removed from a running instance. Move the instance to a private subnet, or restrict its security group to trusted address ranges.",
            "4. If the instance must serve the public, put a load balancer in front of it.",
        ]
    elif 'ec2::instance' in kind and 'idle' in iss:
        steps = [
            f"1. Confirm with the owner that instance '{res_id}' is no longer needed.",
            "2. If unsure, stop it first (Instance state > Stop instance). A stopped instance keeps its disk and can be started again.",
            "3. Once it is confirmed unused, terminate it and delete any volumes left behind.",
        ]
    elif 'ec2::volume' in kind:
        steps = [
            "1. Open the EC2 console and choose Volumes.",
            f"2. Find volume '{res_id}' (state: available, attached to nothing).",
            "3. If the data may be needed, create a snapshot first (Actions > Create snapshot).",
            "4. Delete the volume (Actions > Delete volume).",
        ]
    elif 's3' in kind:
        steps = [
            f"1. Open the S3 console and choose bucket '{res_id}'.",
            "2. On the Permissions tab, edit Block public access and turn all four settings on.",
            "3. On the Properties tab, check that default encryption is enabled.",
            "Caution: if this bucket hosts a public website, blocking public access takes the site offline. Put CloudFront in front of the bucket first.",
        ]
    elif 'securitygroup' in kind:
        steps = [
            "1. Open the EC2 console and choose Security Groups.",
            f"2. Select '{res_id}' and choose Edit inbound rules.",
            "3. Remove rules that allow 0.0.0.0/0 on port 22 (SSH) or 3389 (RDP), or narrow the source to your own address range.",
            "4. Save the rules. Use Systems Manager Session Manager if you need shell access.",
        ]
    elif 'iam' in kind:
        steps = [
            f"1. Open the IAM console, choose Users and select the user of key '{res_id}'.",
            "2. On the Security credentials tab, create a new access key and update the applications that use the old one.",
            "3. Make the old key inactive, check that nothing breaks, then delete it.",
        ]
    else:
        steps = [
            f"Review resource {res_id} in the AWS Management Console and correct the setting named in the finding.",
            "Run Sync Account afterwards to confirm that the finding no longer appears.",
        ]
    return "\n".join(steps)