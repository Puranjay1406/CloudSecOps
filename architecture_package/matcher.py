"""
Entry-point matcher for the CloudSecOps architecture check.

Takes the result of the outside probe and finds the resource in the connected
AWS account that the website's hostname actually lands on. A match also proves
the site belongs to the connected account, so nothing is analyzed for sites the
user does not own.

Supported in this step: CloudFront distributions, Elastic Load Balancers
(application, network and classic) and S3 static websites. EC2 instances are
recognised through the IP fallback. Other entry types are reported as
"not supported yet".

Every AWS call here is read-only.
"""
import re

from botocore.exceptions import BotoCoreError, ClientError

# Entry types the probe can name but this step does not resolve yet.
NOT_YET_SUPPORTED = {
    'api_gateway', 'lambda_url', 's3_bucket',
    'elastic_beanstalk', 'amplify', 'global_accelerator',
}

# Network interfaces created by a load balancer are described as
# "ELB app/<name>/<id>", "ELB net/<name>/<id>" or, for classic, "ELB <name>".
ELB_INTERFACE_DESCRIPTION = re.compile(r'^ELB (?:(app|net|gwy)/([^/]+)/[0-9a-f]+|(\S+))$')

# S3 website hostnames look like "<bucket>.s3-website.<region>.amazonaws.com"
# (older regions use a dash: "<bucket>.s3-website-<region>.amazonaws.com").
S3_WEBSITE_HOSTNAME = re.compile(r'^(?P<bucket>.+)\.s3-website[.-](?P<region>[a-z0-9-]+)\.amazonaws\.com(?:\.cn)?$')

# S3 error codes that mean "this setting was never configured". That is an
# answer in itself, not a failure.
S3_NOT_CONFIGURED = {
    'NoSuchWebsiteConfiguration', 'NoSuchPublicAccessBlockConfiguration',
    'ServerSideEncryptionConfigurationNotFoundError', 'NoSuchBucketPolicy',
}
PUBLIC_ACCESS_BLOCK_FLAGS = ('BlockPublicAcls', 'IgnorePublicAcls', 'BlockPublicPolicy', 'RestrictPublicBuckets')


def _normalize(hostname):
    """Lower-cases a DNS name and removes the trailing dot and 'dualstack.' prefix."""
    name = (hostname or '').strip().rstrip('.').lower()
    if name.startswith('dualstack.'):
        name = name[len('dualstack.'):]
    return name


def _client(session, service, region=None):
    return session.client(service, region_name=region) if region else session.client(service)


def _collect(client, operation, result_path, **kwargs):
    """Runs a paginated AWS call and returns every item from every page."""
    items = []
    for page in client.get_paginator(operation).paginate(**kwargs):
        value = page
        for key in result_path:
            value = (value or {}).get(key)
        items.extend(value or [])
    return items


def _alias_matches(alias, host):
    """True if a CloudFront alternate domain name covers the host ('*.example.com' allowed)."""
    alias = _normalize(alias)
    if alias == host:
        return True
    if alias.startswith('*.'):
        return host.endswith(alias[1:]) and len(host) > len(alias) - 1
    return False


def _classify_origin(domain_name):
    domain = _normalize(domain_name)
    if '.elb.' in domain and domain.endswith('amazonaws.com'):
        return 'load_balancer'
    if re.search(r'\.s3[.-]', domain) and domain.endswith('amazonaws.com'):
        return 's3_website' if '.s3-website' in domain else 's3_bucket'
    if '.execute-api.' in domain:
        return 'api_gateway'
    if '.lambda-url.' in domain:
        return 'lambda_url'
    if domain.endswith('.elasticbeanstalk.com'):
        return 'elastic_beanstalk'
    if re.match(r'^ec2-[0-9-]+\.', domain):
        return 'ec2_instance'
    return 'custom'


def _describe_distribution(dist, reason):
    origins = []
    for origin in (dist.get('Origins') or {}).get('Items') or []:
        custom = origin.get('CustomOriginConfig') or {}
        origins.append({
            'id': origin.get('Id'),
            'domain_name': origin.get('DomainName'),
            'type': _classify_origin(origin.get('DomainName')),
            'protocol_policy': custom.get('OriginProtocolPolicy'),
            'uses_origin_access_control': bool(origin.get('OriginAccessControlId')),
        })
    certificate = dist.get('ViewerCertificate') or {}
    return {
        'matched': True,
        'type': 'cloudfront',
        'id': dist.get('Id'),
        'arn': dist.get('ARN'),
        'name': dist.get('DomainName'),
        'region': 'global',
        'match_reason': reason,
        'details': {
            'domain_name': dist.get('DomainName'),
            'aliases': (dist.get('Aliases') or {}).get('Items') or [],
            'enabled': dist.get('Enabled'),
            'status': dist.get('Status'),
            'viewer_protocol_policy': (dist.get('DefaultCacheBehavior') or {}).get('ViewerProtocolPolicy'),
            'minimum_tls_version': certificate.get('MinimumProtocolVersion'),
            'uses_default_certificate': certificate.get('CloudFrontDefaultCertificate', False),
            'web_acl_id': dist.get('WebACLId') or None,
            'http_version': dist.get('HttpVersion'),
            'price_class': dist.get('PriceClass'),
            'origins': origins,
        },
    }


def find_cloudfront_distribution(session, host, canonical_name):
    """Matches by the distribution's own domain name or by an alternate domain name."""
    client = _client(session, 'cloudfront')
    host, canonical = _normalize(host), _normalize(canonical_name)
    for dist in _collect(client, 'list_distributions', ('DistributionList', 'Items')):
        domain = _normalize(dist.get('DomainName'))
        if domain and domain in (host, canonical):
            return _describe_distribution(dist, f'Hostname resolves to distribution domain {domain}')
        for alias in (dist.get('Aliases') or {}).get('Items') or []:
            if _alias_matches(alias, host):
                return _describe_distribution(dist, f'{host} is an alternate domain name ({alias}) on the distribution')
    return None


def _describe_load_balancer(lb, region, reason):
    zones = lb.get('AvailabilityZones') or []
    return {
        'matched': True,
        'type': 'load_balancer',
        'id': lb.get('LoadBalancerName'),
        'arn': lb.get('LoadBalancerArn'),
        'name': lb.get('LoadBalancerName'),
        'region': region,
        'match_reason': reason,
        'details': {
            'load_balancer_type': lb.get('Type'),
            'scheme': lb.get('Scheme'),
            'state': (lb.get('State') or {}).get('Code'),
            'dns_name': lb.get('DNSName'),
            'vpc_id': lb.get('VpcId'),
            'availability_zones': [z.get('ZoneName') for z in zones],
            'subnets': [z.get('SubnetId') for z in zones],
            'security_groups': lb.get('SecurityGroups') or [],
            'ip_address_type': lb.get('IpAddressType'),
        },
    }


def _describe_classic_load_balancer(lb, region, reason):
    return {
        'matched': True,
        'type': 'load_balancer',
        'id': lb.get('LoadBalancerName'),
        'arn': None,
        'name': lb.get('LoadBalancerName'),
        'region': region,
        'match_reason': reason,
        'details': {
            'load_balancer_type': 'classic',
            'scheme': lb.get('Scheme'),
            'state': None,
            'dns_name': lb.get('DNSName'),
            'vpc_id': lb.get('VPCId'),
            'availability_zones': lb.get('AvailabilityZones') or [],
            'subnets': lb.get('Subnets') or [],
            'security_groups': lb.get('SecurityGroups') or [],
            'instances': [i.get('InstanceId') for i in lb.get('Instances') or []],
        },
    }


def find_load_balancer(session, region, dns_name=None, name=None):
    """Finds a load balancer by its AWS DNS name or by its name. Checks v2 types first, then classic."""
    target_dns = _normalize(dns_name)

    def is_match(lb):
        if target_dns and _normalize(lb.get('DNSName')) == target_dns:
            return f"Hostname resolves to load balancer DNS name {lb.get('DNSName')}"
        if name and lb.get('LoadBalancerName') == name:
            return f"A resolved IP address belongs to load balancer {name}"
        return None

    for lb in _collect(_client(session, 'elbv2', region), 'describe_load_balancers', ('LoadBalancers',)):
        reason = is_match(lb)
        if reason:
            return _describe_load_balancer(lb, region, reason)

    for lb in _collect(_client(session, 'elb', region), 'describe_load_balancers', ('LoadBalancerDescriptions',)):
        reason = is_match(lb)
        if reason:
            return _describe_classic_load_balancer(lb, region, reason)
    return None


def find_by_public_ip(session, region, addresses):
    """
    Looks for a network interface in the account that owns one of the site's IP
    addresses. This covers sites whose DNS uses a Route 53 alias record (which
    hides the load balancer hostname) and sites served straight from an EC2 instance.
    """
    ipv4 = [a for a in addresses if ':' not in a]
    if not ipv4:
        return None

    interfaces = _collect(
        _client(session, 'ec2', region), 'describe_network_interfaces', ('NetworkInterfaces',),
        Filters=[{'Name': 'association.public-ip', 'Values': ipv4}],
    )
    for interface in interfaces:
        public_ip = (interface.get('Association') or {}).get('PublicIp')
        description = ELB_INTERFACE_DESCRIPTION.match(interface.get('Description') or '')
        if description:
            lb_name = description.group(2) or description.group(3)
            match = find_load_balancer(session, region, name=lb_name)
            if match:
                match['match_reason'] = f'Site IP address {public_ip} belongs to load balancer {lb_name}'
                return match

        instance_id = (interface.get('Attachment') or {}).get('InstanceId')
        if instance_id:
            return {
                'matched': True,
                'type': 'ec2_instance',
                'id': instance_id,
                'arn': None,
                'name': instance_id,
                'region': region,
                'match_reason': f'Site IP address {public_ip} is attached to instance {instance_id}',
                'details': {
                    'public_ip': public_ip,
                    'network_interface_id': interface.get('NetworkInterfaceId'),
                    'subnet_id': interface.get('SubnetId'),
                    'vpc_id': interface.get('VpcId'),
                    'availability_zone': interface.get('AvailabilityZone'),
                    'security_groups': [g.get('GroupId') for g in interface.get('Groups') or []],
                },
            }
    return None


def _read_bucket_setting(call, bucket, label, unreadable):
    """
    Reads one bucket setting. Returns the AWS response, {} if the setting was
    never configured, or None if AWS refused (the reason is added to 'unreadable').
    """
    try:
        return call(Bucket=bucket)
    except ClientError as e:
        if e.response.get('Error', {}).get('Code') in S3_NOT_CONFIGURED:
            return {}
        unreadable.append(f'{label}: {_aws_error_message(e)}')
        return None


def find_s3_website(session, host, region):
    """
    Matches an S3 static website to its bucket.

    The bucket name is the first part of the website hostname. For a custom
    domain, S3 requires the bucket to be named after the domain itself, so the
    hostname is the bucket name. list_buckets only returns buckets the connected
    account owns, which is what proves ownership.
    """
    host = _normalize(host)
    parsed = S3_WEBSITE_HOSTNAME.match(host)
    bucket = parsed.group('bucket') if parsed else host
    region = parsed.group('region') if parsed else region

    client = _client(session, 's3', region)
    owned = {b.get('Name') for b in client.list_buckets().get('Buckets') or []}
    if bucket not in owned:
        return None

    unreadable = []
    website = _read_bucket_setting(client.get_bucket_website, bucket, 'Website configuration', unreadable)
    block = _read_bucket_setting(client.get_public_access_block, bucket, 'Block Public Access', unreadable)
    policy = _read_bucket_setting(client.get_bucket_policy_status, bucket, 'Bucket policy status', unreadable)
    encryption = _read_bucket_setting(client.get_bucket_encryption, bucket, 'Default encryption', unreadable)
    versioning = _read_bucket_setting(client.get_bucket_versioning, bucket, 'Versioning', unreadable)

    details = {
        'bucket': bucket,
        # S3 website endpoints only answer plain HTTP. HTTPS needs CloudFront in front.
        'endpoint_supports_https': False,
        'website_hosting_enabled': None,
        'index_document': None,
        'error_document': None,
        'redirects_all_requests_to': None,
        'public_access_block': None,
        'policy_is_public': None,
        'default_encryption': None,
        'versioning': None,
        'unreadable_settings': unreadable,
    }
    if website is not None:
        details['index_document'] = (website.get('IndexDocument') or {}).get('Suffix')
        details['error_document'] = (website.get('ErrorDocument') or {}).get('Key')
        details['redirects_all_requests_to'] = (website.get('RedirectAllRequestsTo') or {}).get('HostName')
        details['website_hosting_enabled'] = bool(details['index_document'] or details['redirects_all_requests_to'])
    if block is not None:
        settings = block.get('PublicAccessBlockConfiguration') or {}
        details['public_access_block'] = {flag: bool(settings.get(flag)) for flag in PUBLIC_ACCESS_BLOCK_FLAGS}
    if policy is not None:
        details['policy_is_public'] = bool((policy.get('PolicyStatus') or {}).get('IsPublic'))
    if encryption is not None:
        rules = (encryption.get('ServerSideEncryptionConfiguration') or {}).get('Rules') or []
        default = (rules[0].get('ApplyServerSideEncryptionByDefault') or {}) if rules else {}
        details['default_encryption'] = default.get('SSEAlgorithm') or 'none'
    if versioning is not None:
        details['versioning'] = versioning.get('Status') or 'Disabled'

    return {
        'matched': True,
        'type': 's3_website',
        'id': bucket,
        'arn': f'arn:aws:s3:::{bucket}',
        'name': bucket,
        'region': region,
        'match_reason': f'Website hostname maps to bucket {bucket}, which the connected account owns',
        'details': details,
    }


def _no_match(reason, **extra):
    result = {'matched': False, 'reason': reason}
    result.update(extra)
    return result


def _aws_error_message(error):
    if isinstance(error, ClientError):
        code = error.response.get('Error', {}).get('Code', '')
        if code in ('AccessDenied', 'AccessDeniedException', 'UnauthorizedOperation'):
            return f'Permission denied by AWS: {error.response["Error"].get("Message", code)}'
        return f'AWS error {code}: {error.response.get("Error", {}).get("Message", "")}'
    return f'AWS request failed: {error}'


def match_entry_point(probe, session, region=None):
    """
    Finds the AWS resource behind a probed website.

    probe:   the dictionary returned by probe.probe_url()
    session: a boto3 session for the connected account
    region:  the connected region; a region found in the AWS hostname wins over it

    Returns {'matched': True, 'type', 'id', 'arn', 'name', 'region', 'match_reason', 'details'}
    or      {'matched': False, 'reason', ...}.
    """
    host = probe.get('host')
    dns = probe.get('dns') or {}
    canonical = dns.get('canonical_name') or host
    addresses = dns.get('addresses') or []
    entry_type = probe.get('entry_type', 'unknown')
    lookup_region = probe.get('hostname_region') or region
    region_label = lookup_region or 'the session default'
    warnings = []

    if entry_type == 'third_party_cdn':
        return _no_match(
            'The site sits behind a third-party CDN or proxy, which hides the AWS entry point. '
            'Analyze the AWS address the CDN forwards to instead (the CloudFront or load balancer hostname).'
        )
    if entry_type == 's3_website':
        try:
            match = find_s3_website(session, host, lookup_region)
        except (ClientError, BotoCoreError) as e:
            return _no_match(_aws_error_message(e), error=True)
        if match:
            return match
        return _no_match(
            f'{host} is an S3 static website, but its bucket is not owned by the connected account. '
            'The site may belong to a different AWS account.'
        )
    if entry_type in NOT_YET_SUPPORTED:
        return _no_match(
            f'The site is served by {probe.get("entry_type_label", entry_type)}. '
            'Matching this entry type is not supported yet.',
            supported=False,
        )

    try:
        if entry_type in ('cloudfront', 'unknown'):
            match = find_cloudfront_distribution(session, host, canonical)
            if match:
                return match
            if entry_type == 'cloudfront':
                return _no_match(
                    f'{host} is served by CloudFront, but no distribution in the connected account '
                    'has that domain name. The site may belong to a different AWS account.'
                )
    except (ClientError, BotoCoreError) as e:
        if entry_type == 'cloudfront':
            return _no_match(_aws_error_message(e), error=True)
        warnings.append(f'CloudFront lookup skipped. {_aws_error_message(e)}')

    try:
        if entry_type == 'load_balancer':
            match = find_load_balancer(session, lookup_region, dns_name=canonical)
            if match:
                return match
            return _no_match(
                f'{host} is served by a load balancer ({canonical}), but none with that DNS name exists '
                f'in region {region_label} of the connected account. The site may belong to a different AWS account.'
            )

        match = find_by_public_ip(session, lookup_region, addresses)
        if match:
            return match
    except (ClientError, BotoCoreError) as e:
        return _no_match(_aws_error_message(e), error=True, warnings=warnings)

    return _no_match(
        f'No resource in the connected account (region {region_label}) owns {host} or its IP addresses. '
        'The site may be hosted in another account or region, or not on AWS.',
        warnings=warnings,
    )