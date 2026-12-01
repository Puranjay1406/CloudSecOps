"""
Tests for duplicate-finding handling, fix selection by kind of finding, manual guidance,
region resolution and the two offline IaC endpoints. No AWS access and no internet needed.
"""
import os
import sys
import unittest
from unittest.mock import MagicMock

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from auditor_package import auditor
from cost_analyzer_package import cost_analyzer
from auto_remediate_package import auto_remediate
from auto_remediate_package.auto_remediate import (
    NO_AUTOMATIC_FIX, apply_fix, get_manual_guidance, issue_key,
    mark_finding_remediated, remediate_single_finding, resolve_region,
)
import app as app_module


def finding(resource_id, resource_type, issue, finding_id='f-1', timestamp='2026-11-30T10:00:00', status='OPEN'):
    return {'finding_id': finding_id, 'timestamp': timestamp, 'resource_id': resource_id,
            'resource_type': resource_type, 'issue': issue, 'status': status}


class FakeBatch:
    def __init__(self, sink):
        self.sink = sink

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def put_item(self, Item):
        self.sink.append(Item)


class FakeTable:
    """A table that answers scan with pages, records writes and updates."""
    def __init__(self, pages):
        self.pages = pages
        self.written = []
        self.updates = []
        self.scan_calls = 0

    def scan(self, **kwargs):
        page = self.pages[self.scan_calls % len(self.pages)]
        self.scan_calls += 1
        return page

    def batch_writer(self):
        return FakeBatch(self.written)

    def update_item(self, **kwargs):
        self.updates.append(kwargs)

    def query(self, **kwargs):
        return {'Items': [i for page in self.pages for i in page.get('Items', [])][:1]}


class IssueKeyTests(unittest.TestCase):
    def test_details_in_brackets_are_ignored(self):
        self.assertEqual(issue_key('IAM Access key is older than 90 days (91 days old)'),
                         issue_key('IAM Access key is older than 90 days (120 days old)'))
        self.assertEqual(issue_key('EC2 Instance is idle (Average CPU 0.2% over last 7 days)'),
                         issue_key('EC2 Instance is idle (Average CPU 1.4% over last 7 days)'))

    def test_different_ports_stay_different(self):
        ssh = issue_key('Security Group (web) has SSH port 22 open to the public internet (0.0.0.0/0)')
        rdp = issue_key('Security Group (web) has RDP port 3389 open to the public internet (0.0.0.0/0)')
        self.assertNotEqual(ssh, rdp)

    def test_three_modules_agree(self):
        text = 'Unattached EBS Volume (20 GB) incurring useless storage costs'
        self.assertEqual(auditor.issue_key(text), cost_analyzer.issue_key(text))
        self.assertEqual(auditor.issue_key(text), issue_key(text))


class SaveFindingsTests(unittest.TestCase):
    def test_new_finding_is_saved(self):
        table = FakeTable([{'Items': []}])
        written = auditor.save_findings_to_dynamodb(table, [finding('b1', 'AWS::S3::Bucket', 'S3 Bucket lacks Public Access Block configuration')])
        self.assertEqual(written, 1)
        self.assertEqual(len(table.written), 1)

    def test_finding_already_open_is_not_saved_again(self):
        existing = finding('b1', 'AWS::S3::Bucket', 'S3 Bucket lacks Public Access Block configuration', 'old')
        table = FakeTable([{'Items': [existing]}])
        written = auditor.save_findings_to_dynamodb(table, [finding('b1', 'AWS::S3::Bucket', 'S3 Bucket lacks Public Access Block configuration', 'new')])
        self.assertEqual(written, 0)
        self.assertEqual(table.written, [])
        self.assertEqual(table.updates, [])

    def test_changed_detail_refreshes_the_text_only(self):
        existing = finding('alice:AKIA1', 'AWS::IAM::AccessKey', 'IAM Access key is older than 90 days (91 days old)', 'old')
        table = FakeTable([{'Items': [existing]}])
        written = auditor.save_findings_to_dynamodb(table, [finding('alice:AKIA1', 'AWS::IAM::AccessKey', 'IAM Access key is older than 90 days (95 days old)', 'new')])
        self.assertEqual(written, 0)
        self.assertEqual(len(table.updates), 1)
        self.assertEqual(table.updates[0]['Key'], {'finding_id': 'old', 'timestamp': existing['timestamp']})
        self.assertEqual(table.updates[0]['ExpressionAttributeValues'][':issue'], 'IAM Access key is older than 90 days (95 days old)')

    def test_same_finding_twice_in_one_scan_is_saved_once(self):
        table = FakeTable([{'Items': []}])
        twice = [finding('i-1', 'AWS::EC2::Instance', 'EC2 Instance is idle (Average CPU 0.2% over last 7 days)', 'a'),
                 finding('i-1', 'AWS::EC2::Instance', 'EC2 Instance is idle (Average CPU 0.3% over last 7 days)', 'b')]
        self.assertEqual(cost_analyzer.save_findings_to_dynamodb(table, twice), 1)

    def test_open_findings_are_read_across_pages(self):
        first = finding('b1', 'AWS::S3::Bucket', 'S3 Bucket lacks Public Access Block configuration', 'p1')
        second = finding('b2', 'AWS::S3::Bucket', 'S3 Bucket lacks Public Access Block configuration', 'p2')
        table = FakeTable([{'Items': [first], 'LastEvaluatedKey': {'finding_id': 'p1'}}, {'Items': [second]}])
        written = auditor.save_findings_to_dynamodb(table, [finding('b2', 'AWS::S3::Bucket', 'S3 Bucket lacks Public Access Block configuration', 'new')])
        self.assertEqual(written, 0)
        self.assertEqual(table.scan_calls, 2)

    def test_a_resolved_finding_that_comes_back_is_saved_again(self):
        # load_open_findings only returns OPEN items, so a resolved one is not in the way
        table = FakeTable([{'Items': []}])
        self.assertEqual(auditor.save_findings_to_dynamodb(table, [finding('sg-1', 'AWS::EC2::SecurityGroup', 'Security Group (x) has SSH port 22 open to the public internet (0.0.0.0/0)')]), 1)

    def test_read_failure_falls_back_to_saving(self):
        table = FakeTable([{'Items': []}])
        table.scan = MagicMock(side_effect=RuntimeError('no access'))
        self.assertEqual(auditor.save_findings_to_dynamodb(table, [finding('b1', 'AWS::S3::Bucket', 'x')]), 1)

    def test_nothing_to_save(self):
        self.assertEqual(auditor.save_findings_to_dynamodb(FakeTable([{'Items': []}]), []), 0)


class ApplyFixTests(unittest.TestCase):
    def setUp(self):
        self.s3, self.iam, self.ec2 = MagicMock(), MagicMock(), MagicMock()

    def fix(self, item):
        return apply_fix(item, self.s3, self.iam, self.ec2)

    def test_public_ip_finding_does_not_get_the_tagging_fix(self):
        fixed, message = self.fix(finding('i-1', 'AWS::EC2::Instance', 'EC2 Instance is directly exposed to public internet with a Public IP'))
        self.assertFalse(fixed)
        self.assertEqual(message, NO_AUTOMATIC_FIX)
        self.ec2.create_tags.assert_not_called()

    def test_idle_instance_is_not_touched(self):
        fixed, _ = self.fix(finding('i-1', 'AWS::EC2::Instance', 'EC2 Instance is idle (Average CPU 0.2% over last 7 days)'))
        self.assertFalse(fixed)
        self.ec2.create_tags.assert_not_called()
        self.ec2.stop_instances.assert_not_called()

    def test_missing_tags_gets_tags(self):
        fixed, _ = self.fix(finding('i-1', 'AWS::EC2::Instance', 'EC2 Instance missing required tags (Environment, Owner)'))
        self.assertTrue(fixed)
        self.ec2.create_tags.assert_called_once()

    def test_s3_encryption_and_public_access_take_different_fixes(self):
        self.assertTrue(self.fix(finding('b', 'AWS::S3::Bucket', 'S3 Bucket does not have default server-side encryption enabled'))[0])
        self.s3.put_bucket_encryption.assert_called_once()
        self.s3.put_public_access_block.assert_not_called()
        self.assertTrue(self.fix(finding('b', 'AWS::S3::Bucket', 'S3 Bucket does not have all Block Public Access settings enabled'))[0])
        self.s3.put_public_access_block.assert_called_once()
        self.assertTrue(self.fix(finding('b', 'AWS::S3::Bucket', 'S3 Bucket lacks Public Access Block configuration'))[0])
        self.assertEqual(self.s3.put_public_access_block.call_count, 2)

    def test_security_group_and_iam_key(self):
        self.assertTrue(self.fix(finding('sg-1', 'AWS::EC2::SecurityGroup', 'Security Group (web) has SSH port 22 open to the public internet (0.0.0.0/0)'))[0])
        self.ec2.revoke_security_group_ingress.assert_called_once()
        self.assertTrue(self.fix(finding('alice:AKIA1', 'AWS::IAM::AccessKey', 'IAM Access key is older than 90 days (91 days old)'))[0])
        self.iam.update_access_key.assert_called_once_with(UserName='alice', AccessKeyId='AKIA1', Status='Inactive')

    def test_rds_and_volume_findings_have_no_automatic_fix(self):
        for item in (finding('db1', 'AWS::RDS::DBInstance', 'RDS backup retention period is under 7 days'),
                     finding('db1', 'AWS::RDS::DBInstance', 'RDS instance does not have storage encryption enabled'),
                     finding('vol-1', 'AWS::EC2::Volume', 'Unattached EBS Volume (20 GB) incurring useless storage costs')):
            self.assertEqual(self.fix(item), (False, NO_AUTOMATIC_FIX))
        self.assertEqual(self.s3.mock_calls + self.iam.mock_calls + self.ec2.mock_calls, [])

    def test_bad_iam_resource_id(self):
        fixed, message = self.fix(finding('AKIA1', 'AWS::IAM::AccessKey', 'IAM Access key is older than 90 days (91 days old)'))
        self.assertFalse(fixed)
        self.assertIn('Invalid', message)


class SingleFindingTests(unittest.TestCase):
    def session_with(self, table):
        session = MagicMock()
        session.region_name = 'ap-south-1'
        session.resource.return_value.Table.return_value = table
        return session

    def test_not_found(self):
        table = FakeTable([{'Items': []}])
        result = remediate_single_finding('missing', session=self.session_with(table))
        self.assertFalse(result['success'])
        self.assertIn('not found', result['error'].lower())

    def test_no_fix_leaves_the_finding_open_and_gives_guidance(self):
        item = finding('i-1', 'AWS::EC2::Instance', 'EC2 Instance is directly exposed to public internet with a Public IP')
        table = FakeTable([{'Items': [item]}])
        result = remediate_single_finding('f-1', session=self.session_with(table))
        self.assertFalse(result['success'])
        self.assertTrue(result['can_manual_resolve'])
        self.assertIn('Elastic IP', result['manual_guidance'])
        self.assertEqual(table.updates, [])

    def test_fix_marks_the_finding_and_its_duplicates_resolved(self):
        first = finding('b1', 'AWS::S3::Bucket', 'S3 Bucket does not have default server-side encryption enabled', 'f-1')
        copy = finding('b1', 'AWS::S3::Bucket', 'S3 Bucket does not have default server-side encryption enabled', 'f-2', '2026-11-29T10:00:00')
        other = finding('b2', 'AWS::S3::Bucket', 'S3 Bucket does not have default server-side encryption enabled', 'f-3')
        table = FakeTable([{'Items': [first, copy, other]}])
        result = remediate_single_finding('f-1', session=self.session_with(table))
        self.assertTrue(result['success'])
        resolved = sorted(u['Key']['finding_id'] for u in table.updates)
        self.assertEqual(resolved, ['f-1', 'f-2'])

    def test_mark_without_resource_touches_one_record(self):
        table = FakeTable([{'Items': []}])
        mark_finding_remediated(table, 'f-9', 't', 'done')
        self.assertEqual(len(table.updates), 1)
        self.assertEqual(table.scan_calls, 0)


class GuidanceTests(unittest.TestCase):
    def test_each_kind_gets_its_own_steps(self):
        self.assertIn('snapshot', get_manual_guidance('AWS::RDS::DBInstance', 'RDS instance does not have storage encryption enabled', 'db1'))
        self.assertIn('retention', get_manual_guidance('AWS::RDS::DBInstance', 'RDS backup retention period is under 7 days', 'db1'))
        self.assertIn('Elastic IP', get_manual_guidance('AWS::EC2::Instance', 'EC2 Instance is directly exposed to public internet with a Public IP', 'i-1'))
        self.assertIn('Stop instance', get_manual_guidance('AWS::EC2::Instance', 'EC2 Instance is idle (Average CPU 0.2% over last 7 days)', 'i-1'))
        self.assertIn('Delete volume', get_manual_guidance('AWS::EC2::Volume', 'Unattached EBS Volume (20 GB)', 'vol-1'))
        self.assertIn('CloudFront', get_manual_guidance('AWS::S3::Bucket', 'S3 Bucket lacks Public Access Block configuration', 'b1'))
        self.assertIn('i-77', get_manual_guidance('AWS::Other::Thing', 'something', 'i-77'))


class RegionTests(unittest.TestCase):
    def test_order_of_preference(self):
        session = MagicMock()
        session.region_name = 'us-east-1'
        self.assertEqual(resolve_region(session, 'eu-west-1'), 'eu-west-1')
        self.assertEqual(resolve_region(session), 'us-east-1')
        self.assertEqual(resolve_region(None), auto_remediate.DEFAULT_REGION)

    def test_clients_follow_the_connected_session(self):
        session = MagicMock()
        session.region_name = 'us-east-1'
        auditor.get_clients(session)
        for call in session.client.call_args_list + session.resource.call_args_list:
            self.assertEqual(call.kwargs['region_name'], 'us-east-1')


class DashboardApiTests(unittest.TestCase):
    def setUp(self):
        self.client = app_module.app.test_client()

    def test_dedupe_keeps_the_newest_record(self):
        rows = [finding('k', 'AWS::IAM::AccessKey', 'IAM Access key is older than 90 days (91 days old)', 'a', '2026-11-01'),
                finding('k', 'AWS::IAM::AccessKey', 'IAM Access key is older than 90 days (95 days old)', 'b', '2026-11-05'),
                finding('other', 'AWS::IAM::AccessKey', 'IAM Access key is older than 90 days (95 days old)', 'c', '2026-11-05')]
        kept = app_module.dedupe_findings(rows)
        self.assertEqual(sorted(f['finding_id'] for f in kept), ['b', 'c'])

    def test_scan_iac_returns_findings_and_cost(self):
        template = "Resources:\n  Web:\n    Type: AWS::EC2::Instance\n    Properties:\n      InstanceType: m5.large\n"
        response = self.client.post('/api/scan-iac', json={'template': template})
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.json['success'])
        self.assertGreater(response.json['cost_estimate']['estimated_monthly_cost_usd'], 0)
        self.assertFalse(response.json['cost_estimate']['free_tier_fit'])

    def test_scan_iac_rejects_empty_and_oversized_input(self):
        self.assertEqual(self.client.post('/api/scan-iac', json={'template': '  '}).status_code, 400)
        self.assertEqual(self.client.post('/api/scan-iac', json={'template': 'a' * (201 * 1024)}).status_code, 400)

    def test_free_tier_rewrite_changes_the_instance_type(self):
        template = "Resources:\n  Web:\n    Type: AWS::EC2::Instance\n    Properties:\n      InstanceType: m5.large\n      SubnetId: !Ref PublicSubnet\n"
        response = self.client.post('/api/free-tier-rewrite', json={'template': template})
        self.assertEqual(response.status_code, 200)
        self.assertIn('InstanceType: t3.micro', response.json['rewritten'])
        self.assertIn('SubnetId: !Ref PublicSubnet', response.json['rewritten'])
        self.assertLess(response.json['after']['estimated_monthly_cost_usd'], response.json['before']['estimated_monthly_cost_usd'])


if __name__ == '__main__':
    unittest.main()