"""
Page-source scan for the CloudSecOps architecture check.

A website's own HTML and JavaScript name the back-end addresses the browser
calls (an API Gateway URL, a Lambda function URL, a bucket of data files).
Those links exist nowhere in the AWS configuration, so this reads the page the
way a browser would and lists every AWS address it mentions.

Only the site's own host is contacted, on the address the probe already checked.
Scripts hosted elsewhere are not downloaded.
"""
import re
from urllib.parse import urljoin, urlsplit

from architecture_package.probe import HOSTNAME_PATTERNS, USER_AGENT, _open_connection

MAX_PAGE_BYTES = 512 * 1024
MAX_SCRIPT_BYTES = 1024 * 1024
MAX_SCRIPTS = 5
TIMEOUT = 8

SCRIPT_SRC = re.compile(r'<script[^>]+src\s*=\s*["\']([^"\']+)["\']', re.IGNORECASE)
AWS_HOST = re.compile(
    r'[a-z0-9][a-z0-9.-]*\.(?:amazonaws\.com|cloudfront\.net|on\.aws|amplifyapp\.com|elasticbeanstalk\.com)',
    re.IGNORECASE,
)

# Extra address formats that only show up inside page source.
EXTRA_PATTERNS = [
    ('appsync', re.compile(r'\.appsync-api\.[a-z0-9-]+\.amazonaws\.com$')),
    ('cognito', re.compile(r'(?:^|\.)cognito-(?:idp|identity)\.[a-z0-9-]+\.amazonaws\.com$')),
]


def classify_host(host):
    for kind, pattern in EXTRA_PATTERNS + HOSTNAME_PATTERNS:
        if pattern.search(host):
            return kind
    return 'aws_other'


def find_aws_hosts(text):
    """Returns every distinct AWS hostname mentioned in a piece of text."""
    return sorted({match.lower().strip('.') for match in AWS_HOST.findall(text or '')})


def _download(scheme, host, address, port, path, limit):
    """GETs one path from the site and returns up to 'limit' bytes of it as text."""
    connection, _ = _open_connection(scheme, host, address, port, TIMEOUT)
    try:
        default_port = 443 if scheme == 'https' else 80
        connection.request('GET', path, headers={
            'Host': host if port == default_port else f'{host}:{port}',
            'User-Agent': USER_AGENT,
            'Accept': '*/*',
            'Connection': 'close',
        })
        response = connection.getresponse()
        if response.status != 200:
            return ''
        return response.read(limit).decode('utf-8', 'replace')
    finally:
        connection.close()


def scan_frontend(probe):
    """
    probe: the dictionary returned by probe.probe_url()

    Returns {'scanned': [paths read], 'references': [{'host', 'type'}], 'errors': []}.
    'references' lists the AWS addresses found, without the site's own address.
    """
    result = {'scanned': [], 'references': [], 'errors': []}
    host = probe['host']
    target = urlsplit(probe['url'])
    addresses = (probe.get('dns') or {}).get('addresses') or []
    address = next((a for a in addresses if ':' not in a), addresses[0] if addresses else None)
    if not address:
        return result

    https_works = 'status' in (probe.get('https') or {})
    scheme = 'https' if https_works else 'http'
    port = target.port if target.port and target.scheme == scheme else (443 if scheme == 'https' else 80)
    base_url = f'{scheme}://{host}{target.path or "/"}'

    try:
        page = _download(scheme, host, address, port, target.path or '/', MAX_PAGE_BYTES)
    except Exception as e:
        result['errors'].append(f'Could not read the page: {e}')
        return result
    result['scanned'].append(target.path or '/')
    texts = [page]

    own_scripts = []
    for src in SCRIPT_SRC.findall(page):
        script = urlsplit(urljoin(base_url, src))
        if (script.hostname or '').lower() == host and script.path not in own_scripts:
            own_scripts.append(script.path)

    for path in own_scripts[:MAX_SCRIPTS]:
        try:
            texts.append(_download(scheme, host, address, port, path, MAX_SCRIPT_BYTES))
            result['scanned'].append(path)
        except Exception as e:
            result['errors'].append(f'Could not read {path}: {e}')

    hosts = set()
    for text in texts:
        hosts.update(find_aws_hosts(text))
    hosts.discard(host)
    result['references'] = [{'host': h, 'type': classify_host(h)} for h in sorted(hosts)]
    return result