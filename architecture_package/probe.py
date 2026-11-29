"""
Outside probe for the CloudSecOps architecture check.

Looks at a website the way any visitor's browser would: resolves its DNS name,
makes one HTTP and one HTTPS request, and records what the answers reveal about
the AWS entry point in front of the application.

Only the Python standard library is used, so this adds no dependencies.

Safety: the URL comes from a user, and this code makes requests from the server
it runs on. To stop it being used to reach internal systems (for example the
EC2 metadata address 169.254.169.254), every resolved address must be a public
internet address, and the request is sent to the exact address that was checked.
Redirects are recorded, never followed.
"""
import http.client
import ipaddress
import re
import socket
import ssl
import time
from urllib.parse import urlsplit

DEFAULT_TIMEOUT = 8
USER_AGENT = 'CloudSecOps-ArchitectureProbe/1.0'

# Response headers a production website is expected to send.
SECURITY_HEADERS = [
    'strict-transport-security',
    'content-security-policy',
    'x-content-type-options',
    'x-frame-options',
    'referrer-policy',
]

# Response headers worth keeping in the result: they identify the entry point,
# reveal the software behind it, or are part of the security-header check.
REPORTED_HEADERS = [
    'server', 'via', 'location', 'x-powered-by', 'x-cache',
    'x-amz-cf-id', 'x-amz-cf-pop', 'x-amz-apigw-id', 'cf-ray',
]
MAX_HEADER_LENGTH = 200

# Response headers that may hold visitor session data. Never kept in results.
UNRECORDED_HEADERS = {'set-cookie', 'set-cookie2', 'authorization', 'www-authenticate', 'proxy-authenticate'}

# Hostname patterns AWS assigns to each kind of entry point.
# Order matters: the first match wins.
HOSTNAME_PATTERNS = [
    ('cloudfront', re.compile(r'\.cloudfront\.net$')),
    ('global_accelerator', re.compile(r'\.awsglobalaccelerator\.com$')),
    ('load_balancer', re.compile(r'\.elb\.(?:[a-z0-9-]+\.)?amazonaws\.com(?:\.cn)?$')),
    ('api_gateway', re.compile(r'\.execute-api\.[a-z0-9-]+\.amazonaws\.com(?:\.cn)?$')),
    ('lambda_url', re.compile(r'\.lambda-url\.[a-z0-9-]+\.on\.aws$')),
    ('s3_website', re.compile(r'(?:^|\.)s3-website[.-][a-z0-9-]+\.amazonaws\.com(?:\.cn)?$')),
    ('s3_bucket', re.compile(r'\.s3[.-](?:[a-z0-9-]+\.)?amazonaws\.com(?:\.cn)?$')),
    ('elastic_beanstalk', re.compile(r'\.elasticbeanstalk\.com$')),
    ('amplify', re.compile(r'\.amplifyapp\.com$')),
    ('ec2_instance', re.compile(r'^ec2-[0-9-]+\.(?:[a-z0-9-]+\.)?compute(?:-1)?\.amazonaws\.com(?:\.cn)?$')),
]

REGION_IN_HOSTNAME = re.compile(r'(?:^|[.-])((?:us|eu|ap|sa|ca|me|af|il|mx|cn)-(?:gov-)?[a-z]+-\d)(?:\.|$)')

ENTRY_TYPE_LABELS = {
    'cloudfront': 'Amazon CloudFront distribution',
    'global_accelerator': 'AWS Global Accelerator',
    'load_balancer': 'Elastic Load Balancer',
    'api_gateway': 'Amazon API Gateway',
    'lambda_url': 'AWS Lambda function URL',
    's3_website': 'Amazon S3 static website',
    's3_bucket': 'Amazon S3 bucket',
    'elastic_beanstalk': 'AWS Elastic Beanstalk environment',
    'amplify': 'AWS Amplify app',
    'ec2_instance': 'Amazon EC2 instance',
    'third_party_cdn': 'Third-party CDN or proxy',
    'unknown': 'Unknown',
}


class ProbeError(Exception):
    """The URL cannot be probed. The message is safe to show to the user."""


def normalize_url(raw_url):
    """Validates the URL and returns its parts. Raises ProbeError if unusable."""
    text = (raw_url or '').strip()
    if not text:
        raise ProbeError('Enter the URL of the website to analyze.')
    if '://' not in text:
        text = 'https://' + text

    parts = urlsplit(text)
    if parts.scheme not in ('http', 'https'):
        raise ProbeError('Only http and https URLs can be analyzed.')
    if parts.username or parts.password:
        raise ProbeError('URLs containing a username or password are not accepted.')

    host = (parts.hostname or '').rstrip('.').lower()
    if not host:
        raise ProbeError('The URL does not contain a hostname.')

    try:
        port = parts.port
    except ValueError:
        raise ProbeError('The URL contains an invalid port.')

    return {
        'scheme': parts.scheme,
        'host': host,
        'port': port,
        'path': parts.path or '/',
        'url': f"{parts.scheme}://{host}{':' + str(port) if port else ''}{parts.path or '/'}",
    }


def resolve_host(host):
    """
    Resolves a hostname. Returns (canonical_name, [ip addresses]).

    The canonical name is where the DNS alias chain ends. For a site that points
    at CloudFront or a load balancer with a CNAME record this is the AWS-assigned
    hostname. Route 53 "alias" records do not show up here (DNS only returns IP
    addresses for them); the matcher handles that case from inside the account.
    """
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM, flags=socket.AI_CANONNAME)
    except socket.gaierror as e:
        raise ProbeError(f'Could not resolve {host}: {e.strerror or e}')
    except UnicodeError:
        raise ProbeError(f'{host} is not a valid hostname.')

    canonical = host
    for info in infos:
        if info[3]:
            canonical = info[3].rstrip('.').lower()
            break

    addresses = []
    for info in infos:
        address = info[4][0]
        if address not in addresses:
            addresses.append(address)
    return canonical, addresses


def is_public_address(address):
    """True only for addresses reachable on the public internet."""
    try:
        return ipaddress.ip_address(address).is_global
    except ValueError:
        return False


def extract_region(hostname):
    """Returns the AWS region embedded in an AWS hostname, or None."""
    matches = REGION_IN_HOSTNAME.findall(hostname or '')
    return matches[-1] if matches else None


def classify_entry_point(host, canonical_name, headers=None):
    """
    Works out which kind of AWS entry point serves the site.

    Hostname evidence is tried first because it is exact. Response headers are
    the fallback for sites whose DNS only returns IP addresses.
    Returns (entry_type, [evidence strings]).
    """
    headers = headers or {}

    for name in (canonical_name, host):
        for entry_type, pattern in HOSTNAME_PATTERNS:
            if name and pattern.search(name):
                return entry_type, [f'DNS name {name} matches the hostname format for: {ENTRY_TYPE_LABELS[entry_type]}']

    server = headers.get('server', '').lower()
    via = headers.get('via', '').lower()

    if 'x-amz-cf-id' in headers or 'cloudfront' in via:
        return 'cloudfront', ['Response carries CloudFront headers (x-amz-cf-id / via)']
    if 'cf-ray' in headers or server == 'cloudflare':
        return 'third_party_cdn', ['Response comes from Cloudflare, which hides the AWS origin behind it']
    if server.startswith('awselb'):
        return 'load_balancer', [f"Response header 'server: {headers.get('server')}' is sent by Elastic Load Balancing"]
    if 'x-amz-apigw-id' in headers:
        return 'api_gateway', ['Response carries the API Gateway header x-amz-apigw-id']
    if server == 'amazons3':
        return 's3_website', ["Response header 'server: AmazonS3' is sent by Amazon S3"]

    return 'unknown', ['Neither the DNS name nor the response headers identify an AWS entry point']


def _summarize_headers(headers):
    """Keeps only the headers that matter to the analysis, with long values shortened."""
    summary = {}
    for name in REPORTED_HEADERS + SECURITY_HEADERS:
        if name in headers:
            value = headers[name]
            summary[name] = value if len(value) <= MAX_HEADER_LENGTH else value[:MAX_HEADER_LENGTH] + '...'
    return summary


def _open_connection(scheme, host, address, port, timeout, verify=True):
    """Opens a connection to one specific, already-checked IP address."""
    if scheme == 'http':
        return http.client.HTTPConnection(address, port, timeout=timeout), None

    context = ssl.create_default_context()
    if not verify:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE

    raw_socket = socket.create_connection((address, port), timeout=timeout)
    try:
        tls_socket = context.wrap_socket(raw_socket, server_hostname=host)
    except Exception:
        raw_socket.close()
        raise

    connection = http.client.HTTPSConnection(host, port, timeout=timeout, context=context)
    connection.sock = tls_socket
    return connection, tls_socket


def _describe_certificate(tls_socket):
    certificate = tls_socket.getpeercert() or {}
    details = {}
    not_after = certificate.get('notAfter')
    if not_after:
        expires = ssl.cert_time_to_seconds(not_after)
        details['expires'] = time.strftime('%Y-%m-%d', time.gmtime(expires))
        details['days_until_expiry'] = int((expires - time.time()) // 86400)
    for field in ('subject', 'issuer'):
        for group in certificate.get(field, ()):
            for key, value in group:
                if key in ('commonName', 'organizationName'):
                    details.setdefault(field, value)
    names = [value for kind, value in certificate.get('subjectAltName', ()) if kind == 'DNS']
    if names:
        details['covers'] = names[:10]
    return details


def fetch(scheme, host, address, port, path='/', timeout=DEFAULT_TIMEOUT, verify=True):
    """
    Sends one GET request and returns the status, headers and TLS details.
    Redirects are not followed.
    """
    connection, tls_socket = _open_connection(scheme, host, address, port, timeout, verify)
    try:
        default_port = 443 if scheme == 'https' else 80
        host_header = host if port == default_port else f'{host}:{port}'
        connection.request('GET', path, headers={
            'Host': host_header,
            'User-Agent': USER_AGENT,
            'Accept': '*/*',
            'Connection': 'close',
        })
        response = connection.getresponse()
        result = {
            'status': response.status,
            'headers': {
                name.lower(): value for name, value in response.getheaders()
                if name.lower() not in UNRECORDED_HEADERS
            },
        }
        if tls_socket is not None:
            result['tls'] = {
                'protocol': tls_socket.version(),
                'cipher': (tls_socket.cipher() or [None])[0],
                'certificate_valid': verify,
            }
            result['tls'].update(_describe_certificate(tls_socket))
        return result
    finally:
        connection.close()


def _probe_https(host, address, port, path, timeout):
    """HTTPS request. If the certificate fails validation, records why and retries without it."""
    try:
        return fetch('https', host, address, port, path, timeout, verify=True)
    except ssl.SSLCertVerificationError as e:
        reason = e.verify_message or str(e)
    try:
        result = fetch('https', host, address, port, path, timeout, verify=False)
    except Exception as e:
        return {'error': f'Certificate did not validate ({reason}) and the retry failed: {e}'}
    result['tls']['certificate_valid'] = False
    result['tls']['certificate_error'] = reason
    return result


def _probe_http(host, address, port, timeout):
    """Plain HTTP request, to see whether visitors are sent on to HTTPS."""
    result = fetch('http', host, address, port, '/', timeout)
    location = result['headers'].get('location', '')
    result['redirects_to_https'] = 300 <= result['status'] < 400 and location.lower().startswith('https://')
    result['redirect_location'] = location or None
    return result


def probe_url(raw_url, timeout=DEFAULT_TIMEOUT):
    """
    Runs the outside probe and returns a plain dictionary:
      url, host, dns, entry_type, entry_type_label, evidence, hostname_region,
      https, http, security_headers, errors
    Raises ProbeError when the URL is unusable or does not point at a public address.
    """
    target = normalize_url(raw_url)
    host = target['host']

    canonical_name, addresses = resolve_host(host)
    blocked = [a for a in addresses if not is_public_address(a)]
    if blocked or not addresses:
        raise ProbeError(
            f'{host} resolves to a non-public address ({", ".join(blocked) or "none"}). '
            'Only publicly reachable websites can be analyzed.'
        )
    address = next((a for a in addresses if ':' not in a), addresses[0])

    result = {
        'url': target['url'],
        'host': host,
        'dns': {'canonical_name': canonical_name, 'addresses': addresses},
        'https': None,
        'http': None,
        'errors': [],
    }

    https_port = target['port'] if target['scheme'] == 'https' and target['port'] else 443
    http_port = target['port'] if target['scheme'] == 'http' and target['port'] else 80

    try:
        result['https'] = _probe_https(host, address, https_port, target['path'], timeout)
        if 'error' in result['https']:
            result['errors'].append(f"HTTPS: {result['https']['error']}")
    except Exception as e:
        result['https'] = {'error': str(e)}
        result['errors'].append(f'HTTPS request failed: {e}')

    try:
        result['http'] = _probe_http(host, address, http_port, timeout)
    except Exception as e:
        result['http'] = {'error': str(e)}
        result['errors'].append(f'HTTP request failed: {e}')

    # Use the HTTPS answer when there is one; fall back to HTTP for sites that only serve HTTP.
    headers, headers_from = {}, None
    for scheme, response in (('https', result['https']), ('http', result['http'])):
        if response and 'headers' in response:
            headers, headers_from = response['headers'], scheme
            break

    entry_type, evidence = classify_entry_point(host, canonical_name, headers)
    result['entry_type'] = entry_type
    result['entry_type_label'] = ENTRY_TYPE_LABELS[entry_type]
    result['evidence'] = evidence
    result['hostname_region'] = extract_region(canonical_name)

    if headers_from:
        result['security_headers'] = {
            'checked_over': headers_from,
            'present': [h for h in SECURITY_HEADERS if h in headers],
            'missing': [h for h in SECURITY_HEADERS if h not in headers],
        }
        result['server_banner'] = headers.get('server')
    else:
        result['security_headers'] = None
        result['server_banner'] = None

    for response in (result['https'], result['http']):
        if response and 'headers' in response:
            response['headers'] = _summarize_headers(response['headers'])

    return result