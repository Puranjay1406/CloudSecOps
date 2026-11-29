"""
Architecture rules for the CloudSecOps architecture check - step 3.

Steps 1 and 2 collect facts: what the site looks like from outside, which AWS
resource is its entry point, and which resources are linked behind it. This
step judges those facts. Each rule is a small function that looks at the
result and reports faults or improvements, grouped by the pillars of the AWS
Well-Architected Framework.

Rules are not tied to one application. A rule only fires when the facts it
needs are present, so the same list works for a static site, a serverless app
or (once those collectors exist) a server-based one. To add a rule, write a
function that yields findings and add it to RULES at the bottom.

Nothing here calls AWS.
"""
import hashlib
import re
from collections import defaultdict

SECURITY = 'Security'
RELIABILITY = 'Reliability'
PERFORMANCE = 'Performance efficiency'
OPERATIONS = 'Operational excellence'

# Same penalty points as the existing CloudSecOps compliance score.
SEVERITY_PENALTY = {'CRITICAL': 20, 'HIGH': 10, 'MEDIUM': 4, 'LOW': 1}
SEVERITY_ORDER = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']
GRADES = [(90, 'A'), (75, 'B'), (60, 'C'), (40, 'D'), (0, 'F')]

# A variable NAME that suggests the value is a secret (the value itself is never read here).
SECRET_NAME = re.compile(
    r'(?:^|_)(?:SECRET|PASSWORD|PASSWD|TOKEN|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY|CREDENTIALS?)(?:_|$)', re.IGNORECASE)
OLD_TLS_VERSIONS = {'SSLv3', 'TLSv1', 'TLSv1_2016', 'TLSv1.1_2016'}
HSTS_HEADER = 'strict-transport-security'


class Context:
    """The analysis result, with a few lookups the rules share."""

    def __init__(self, result):
        self.url = result.get('url', '')
        self.probe = result.get('probe') or {}
        self.entry = result.get('entry_point') or {}
        self.entry_details = self.entry.get('details') or {}
        self.frontend = result.get('frontend') or {}
        architecture = result.get('architecture') or {}
        self.nodes = {n['id']: n for n in architecture.get('nodes') or []}
        self.edges = architecture.get('edges') or []
        self.architecture = architecture
        self.entry_label = f"{self.entry.get('type', 'site')} {self.entry.get('name', '')}".strip()

    def of_type(self, node_type):
        return [n for n in self.nodes.values() if n['type'] == node_type]

    def label(self, node_id):
        node = self.nodes.get(node_id)
        return f"{node['type']} {node['name']}" if node else node_id

    def path_to_type(self, start_id, node_type, max_hops=4):
        """
        Follows configured links (not permissions) forward from a node and returns
        the first path that reaches a node of the given type, as a list of ids.
        """
        forward = defaultdict(list)
        for edge in self.edges:
            if edge['confidence'] != 'permission':
                forward[edge['source']].append(edge['target'])
        paths, seen = [[start_id]], {start_id}
        for _ in range(max_hops):
            next_paths = []
            for path in paths:
                for target in forward[path[-1]]:
                    if target in seen:
                        continue
                    seen.add(target)
                    if self.nodes.get(target, {}).get('type') == node_type:
                        return path + [target]
                    next_paths.append(path + [target])
            paths = next_paths
        return None


def finding(rule, pillar, severity, title, resource, evidence, recommendation):
    return {'rule': rule, 'pillar': pillar, 'severity': severity, 'title': title,
            'resource': resource, 'evidence': evidence, 'recommendation': recommendation}


# --------------------------------------------------------------------------
# What the site looks like from outside
# --------------------------------------------------------------------------

def rule_no_https(ctx):
    https, http = ctx.probe.get('https') or {}, ctx.probe.get('http') or {}
    if 'status' in https or 'status' not in http:
        return
    if ctx.entry.get('type') == 's3_website':
        fix = ('Put Amazon CloudFront in front of the bucket with a free ACM certificate. '
               'S3 website addresses cannot serve HTTPS themselves.')
    else:
        fix = 'Add an HTTPS listener with an ACM certificate, then redirect HTTP to it.'
    yield finding('NO_HTTPS', SECURITY, 'HIGH', 'The site is served over plain HTTP only', ctx.entry_label,
                  f"HTTPS did not answer; HTTP answered with status {http['status']}", fix)


def rule_no_https_redirect(ctx):
    https, http = ctx.probe.get('https') or {}, ctx.probe.get('http') or {}
    if 'status' in https and http.get('redirects_to_https') is False:
        yield finding('NO_HTTPS_REDIRECT', SECURITY, 'MEDIUM', 'Visitors using http:// are not sent to HTTPS',
                      ctx.entry_label, f"HTTP answered with status {http.get('status')} and no redirect to https://",
                      'Redirect every HTTP request to HTTPS at the entry point (CloudFront viewer policy or a listener rule).')


def rule_certificate(ctx):
    tls = (ctx.probe.get('https') or {}).get('tls') or {}
    if tls.get('certificate_valid') is False:
        yield finding('CERTIFICATE_INVALID', SECURITY, 'HIGH', 'The TLS certificate does not validate', ctx.entry_label,
                      f"Validation error: {tls.get('certificate_error', 'unknown')}",
                      'Install a certificate that matches the hostname and comes from a trusted authority '
                      '(ACM issues them free).')
    days = tls.get('days_until_expiry')
    if days is not None and days < 30:
        yield finding('CERTIFICATE_EXPIRING', SECURITY, 'HIGH' if days < 7 else 'MEDIUM',
                      'The TLS certificate expires soon', ctx.entry_label,
                      f"Expires {tls.get('expires')} ({days} days left)",
                      'Renew the certificate, or move it to ACM so that renewal is automatic.')


def rule_security_headers(ctx):
    headers = ctx.probe.get('security_headers')
    if not headers:
        return
    over_http = headers.get('checked_over', 'https') == 'http'
    # HSTS only means something over HTTPS, and a missing HTTPS setup is reported on its own.
    missing = [h for h in headers.get('missing') or [] if not (over_http and h == HSTS_HEADER)]
    if missing:
        yield finding('SECURITY_HEADERS_MISSING', SECURITY, 'LOW', 'Browser security headers are missing',
                      ctx.entry_label, 'Not sent: ' + ', '.join(missing),
                      'Send these headers from the entry point, for example with a CloudFront response headers policy.')


def rule_server_banner(ctx):
    banner = ctx.probe.get('server_banner') or ''
    if re.search(r'/\d', banner):
        yield finding('SERVER_VERSION_EXPOSED', SECURITY, 'LOW', 'The server announces its software version',
                      ctx.entry_label, f"Response header 'server: {banner}'",
                      'Hide the version number so attackers cannot match it to known weaknesses.')


def rule_no_cdn(ctx):
    if ctx.entry.get('type') in ('s3_website', 'load_balancer', 'ec2_instance'):
        yield finding('NO_CDN', PERFORMANCE, 'LOW', 'No content delivery network in front of the site', ctx.entry_label,
                      f"Visitors connect straight to the {ctx.entry.get('type', '').replace('_', ' ')} in one region",
                      'Serve the site through Amazon CloudFront so pages are cached close to visitors.')


# --------------------------------------------------------------------------
# The entry point itself
# --------------------------------------------------------------------------

def rule_public_website_bucket(ctx):
    if ctx.entry.get('type') != 's3_website' or ctx.entry_details.get('policy_is_public') is not True:
        return
    yield finding('WEBSITE_BUCKET_PUBLIC', SECURITY, 'MEDIUM',
                  'Website files are served straight from a publicly readable bucket',
                  ctx.entry_label, 'The bucket policy allows public reads and Block Public Access is off',
                  'Serve the bucket through CloudFront with origin access control, then turn on Block Public Access. '
                  'Do not turn on Block Public Access first: the site would go offline.')


def rule_website_bucket_versioning(ctx):
    if ctx.entry.get('type') == 's3_website' and ctx.entry_details.get('versioning') in ('Disabled', 'Suspended'):
        yield finding('WEBSITE_BUCKET_NO_VERSIONING', RELIABILITY, 'LOW', 'An overwritten or deleted page cannot be restored',
                      ctx.entry_label, f"Bucket versioning is {ctx.entry_details['versioning'].lower()}",
                      'Turn on bucket versioning so earlier copies of every file are kept.')


def rule_website_error_page(ctx):
    details = ctx.entry_details
    if (ctx.entry.get('type') == 's3_website' and details.get('website_hosting_enabled')
            and not details.get('error_document') and not details.get('redirects_all_requests_to')):
        yield finding('WEBSITE_NO_ERROR_PAGE', OPERATIONS, 'LOW', 'Broken links show a raw S3 error page',
                      ctx.entry_label, 'No error document is configured for the website',
                      'Set an error document (for example error.html) in the bucket website settings.')


def rule_cloudfront_settings(ctx):
    if ctx.entry.get('type') != 'cloudfront':
        return
    details = ctx.entry_details
    if details.get('viewer_protocol_policy') == 'allow-all':
        yield finding('CLOUDFRONT_ALLOWS_HTTP', SECURITY, 'MEDIUM', 'CloudFront still accepts plain HTTP from visitors',
                      ctx.entry_label, "Viewer protocol policy is 'allow-all'",
                      "Set the viewer protocol policy to 'redirect-to-https'.")
    if details.get('minimum_tls_version') in OLD_TLS_VERSIONS and not details.get('uses_default_certificate'):
        yield finding('CLOUDFRONT_OLD_TLS', SECURITY, 'MEDIUM', 'CloudFront accepts outdated TLS versions',
                      ctx.entry_label, f"Minimum TLS version is {details['minimum_tls_version']}",
                      'Choose a security policy that requires TLS 1.2 or newer.')
    if not details.get('web_acl_id'):
        yield finding('CLOUDFRONT_NO_WAF', SECURITY, 'LOW', 'No web application firewall on the distribution',
                      ctx.entry_label, 'No AWS WAF web ACL is attached',
                      'Attach an AWS WAF web ACL with the managed common rule set if the site takes user input.')
    for origin in details.get('origins') or []:
        if origin.get('protocol_policy') == 'http-only':
            yield finding('CLOUDFRONT_ORIGIN_HTTP', SECURITY, 'MEDIUM', 'CloudFront talks to its origin over plain HTTP',
                          ctx.entry_label, f"Origin {origin.get('domain_name')} uses protocol policy 'http-only'",
                          "Set the origin protocol policy to 'https-only'.")


def rule_single_point_of_entry(ctx):
    if ctx.entry.get('type') == 'ec2_instance':
        yield finding('SINGLE_SERVER_ENTRY', RELIABILITY, 'HIGH', 'The site is one server with nothing in front of it',
                      ctx.entry_label, 'The hostname points straight at a single EC2 instance',
                      'Put a load balancer in front and run at least two instances in different availability zones.')
    zones = ctx.entry_details.get('availability_zones')
    if ctx.entry.get('type') == 'load_balancer' and zones is not None and len(zones) < 2:
        yield finding('LOAD_BALANCER_SINGLE_ZONE', RELIABILITY, 'HIGH', 'The load balancer runs in one availability zone',
                      ctx.entry_label, f"Availability zones: {', '.join(zones) or 'none'}",
                      'Enable at least two availability zones on the load balancer.')


# --------------------------------------------------------------------------
# The resources behind the entry point
# --------------------------------------------------------------------------

def rule_shared_function_role(ctx):
    functions_by_role = defaultdict(list)
    for node in ctx.of_type('lambda_function'):
        if node['details'].get('role'):
            functions_by_role[node['details']['role'].split('/')[-1]].append(node)
    for role, functions in sorted(functions_by_role.items()):
        if len(functions) < 2:
            continue
        ids = {f['id'] for f in functions}
        allowed = {e['target'] for e in ctx.edges if e['confidence'] == 'permission' and e['source'] in ids}
        names = ', '.join(sorted(f['name'] for f in functions))
        yield finding('SHARED_FUNCTION_ROLE', SECURITY, 'MEDIUM', 'Several functions share one IAM role',
                      f'iam_role {role}',
                      f'{len(functions)} functions use it ({names}); together it grants access to {len(allowed)} resources',
                      'Give each function its own role with only the actions and resources that function needs.')


def rule_secrets_in_environment(ctx):
    for node in ctx.of_type('lambda_function'):
        names = [n for n in node['details'].get('environment_variable_names') or [] if SECRET_NAME.search(n)]
        if names:
            yield finding('SECRET_IN_ENVIRONMENT', SECURITY, 'MEDIUM', 'A secret appears to be kept in a plain function setting',
                          ctx.label(node['id']), 'Variable names that look like secrets: ' + ', '.join(names),
                          'Store the value in AWS Secrets Manager or an SSM SecureString parameter and read it at run time.')


def rule_open_api(ctx):
    for node in ctx.of_type('api_gateway'):
        open_routes, routes = node['details'].get('routes_without_authorization', 0), node['details'].get('routes', 0)
        if not open_routes:
            continue
        evidence = f'{open_routes} of {routes} routes need no authorization'
        path = ctx.path_to_type(node['id'], 'external_service')
        if path:
            trail = ' -> '.join(ctx.nodes[p]['name'] for p in path)
            yield finding('OPEN_API_REACHES_PAID_SERVICE', SECURITY, 'HIGH',
                          'Anyone can call the API and make it use an outside service', ctx.label(node['id']),
                          f'{evidence}. Path: {trail}',
                          'Require authorization (a JWT, Cognito or IAM authorizer) on the routes that start work, '
                          'and set throttling limits. Routes that only read public data can stay open.')
        else:
            yield finding('OPEN_API', SECURITY, 'MEDIUM', 'API routes accept calls without authorization',
                          ctx.label(node['id']), evidence,
                          'Add an authorizer to routes that change data, and set throttling limits on the rest.')


def rule_open_function_url(ctx):
    for node in ctx.of_type('lambda_function'):
        if node['details'].get('function_url_auth') == 'NONE':
            yield finding('OPEN_FUNCTION_URL', SECURITY, 'MEDIUM', 'A function has a public URL with no authorization',
                          ctx.label(node['id']), f"Function URL {node['details'].get('function_url_host')} uses AuthType NONE",
                          'Use AuthType AWS_IAM, or put the function behind an API with an authorizer.')


def rule_table_deletion_protection(ctx):
    for node in ctx.of_type('dynamodb_table'):
        if node['details'].get('deletion_protection') is False:
            yield finding('TABLE_NO_DELETION_PROTECTION', RELIABILITY, 'LOW', 'A table can be deleted by accident',
                          ctx.label(node['id']), 'Deletion protection is off',
                          'Turn on deletion protection, and point-in-time recovery if the data matters.')


def rule_external_dependency(ctx):
    for node in ctx.of_type('external_service'):
        callers = sorted(ctx.nodes[e['source']]['name'] for e in ctx.edges
                         if e['target'] == node['id'] and e['source'] in ctx.nodes and e['confidence'] != 'permission')
        yield finding('EXTERNAL_DEPENDENCY', RELIABILITY, 'LOW', 'The application depends on a service outside AWS',
                      ctx.label(node['id']), f"Called by: {', '.join(callers) or 'unknown'}",
                      'Set a timeout, retry with backoff, and raise an alarm when calls fail, so an outage there is noticed.')


def rule_unconfirmed_subscription(ctx):
    for edge in ctx.edges:
        if edge['relation'] == 'delivers to' and 'not confirmed yet' in edge['evidence']:
            yield finding('SUBSCRIPTION_NOT_CONFIRMED', OPERATIONS, 'LOW', 'A notification subscriber never confirmed',
                          ctx.label(edge['source']), f"{ctx.label(edge['target'])}: {edge['evidence']}",
                          'Confirm the subscription from the e-mail AWS sent, or remove it. Nothing is delivered until then.')


def rule_disabled_schedule(ctx):
    for node in ctx.of_type('eventbridge_schedule') + ctx.of_type('eventbridge_rule'):
        if node['details'].get('state') == 'DISABLED' and node['details'].get('schedule'):
            yield finding('SCHEDULE_DISABLED', OPERATIONS, 'LOW', 'A scheduled job is switched off',
                          ctx.label(node['id']), f"Schedule {node['details']['schedule']} is DISABLED",
                          'Enable it if the job should run, or delete it if it is no longer needed.')


RULES = [
    rule_no_https, rule_no_https_redirect, rule_certificate, rule_security_headers, rule_server_banner, rule_no_cdn,
    rule_public_website_bucket, rule_website_bucket_versioning, rule_website_error_page,
    rule_cloudfront_settings, rule_single_point_of_entry,
    rule_shared_function_role, rule_secrets_in_environment, rule_open_api, rule_open_function_url,
    rule_table_deletion_protection, rule_external_dependency, rule_unconfirmed_subscription, rule_disabled_schedule,
]


# --------------------------------------------------------------------------
# Running the rules
# --------------------------------------------------------------------------

def _finding_id(url, rule, resource):
    """The same fault on the same resource always gets the same id, so a re-scan updates it instead of duplicating it."""
    return hashlib.sha1(f'{url}|{rule}|{resource}'.encode()).hexdigest()[:16]


def assess(result):
    """
    Runs every rule against an analysis result.

    Returns {'findings': [...], 'score': {...}, 'coverage_notes': [...]}.
    """
    ctx = Context(result)
    findings, notes = [], []
    for rule in RULES:
        try:
            for item in rule(ctx):
                item['id'] = _finding_id(ctx.url, item['rule'], item['resource'])
                findings.append(item)
        except Exception as e:  # one faulty rule must not hide the others
            notes.append(f'Rule {rule.__name__} could not run: {e}')
    findings.sort(key=lambda f: (SEVERITY_ORDER.index(f['severity']), f['pillar'], f['rule'], f['resource']))

    penalty = sum(SEVERITY_PENALTY[f['severity']] for f in findings)
    overall = max(0, 100 - penalty)
    by_pillar = defaultdict(lambda: {'findings': 0, 'penalty': 0})
    by_severity = defaultdict(int)
    for item in findings:
        by_pillar[item['pillar']]['findings'] += 1
        by_pillar[item['pillar']]['penalty'] += SEVERITY_PENALTY[item['severity']]
        by_severity[item['severity']] += 1

    notes += [f'Not checked: {note}' for note in ctx.architecture.get('skipped') or []]
    notes += [f'Page scan: {note}' for note in ctx.frontend.get('errors') or []]
    notes.append('Server-based parts (load balancer targets, EC2, RDS) and cost rules are not assessed yet.')

    return {
        'findings': findings,
        'score': {
            'overall': overall,
            'grade': next(grade for threshold, grade in GRADES if overall >= threshold),
            'by_severity': {s: by_severity[s] for s in SEVERITY_ORDER if by_severity[s]},
            'by_pillar': {pillar: dict(values) for pillar, values in sorted(by_pillar.items())},
        },
        'coverage_notes': notes,
    }


def describe_assessment(assessment):
    """Readable findings for the terminal. Findings from the same rule are shown together."""
    score = assessment['score']
    counts = ', '.join(f'{count} {severity.lower()}' for severity, count in score['by_severity'].items()) or 'none'
    lines = [f"Architecture score: {score['overall']} / 100 (grade {score['grade']}). Findings: {counts}."]

    grouped = defaultdict(list)
    for item in assessment['findings']:
        grouped[(item['severity'], item['pillar'], item['rule'])].append(item)
    for (severity, pillar, _), items in grouped.items():
        first = items[0]
        lines.append('')
        lines.append(f"[{severity}] {first['title']}  ({pillar})")
        for item in items:
            lines.append(f"    Where: {item['resource']}")
            lines.append(f"    Why:   {item['evidence']}")
        lines.append(f"    Fix:   {first['recommendation']}")

    if assessment['coverage_notes']:
        lines.append('')
        lines.extend(f'Note: {note}' for note in assessment['coverage_notes'])
    return '\n'.join(lines)