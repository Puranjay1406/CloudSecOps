"""
Architecture discovery for the CloudSecOps architecture check - step 2.

Step 1 found the front door of a website. This step finds what sits behind it.
It is not built around one application design. It collects resources from the
account together with the links between them, then keeps the part that is
connected to the website's entry point. Whatever the application is made of,
its pieces are linked in one of these five ways:

  1. Request path  - CloudFront origins, API Gateway integrations
  2. Event wiring  - schedules, bucket notifications, topic subscriptions, queue triggers
  3. Configuration - resource names found in Lambda environment variables
  4. Permissions   - resources a Lambda function's role is allowed to use
  5. Page source   - AWS addresses that the website's own HTML and scripts call

Covered in this step: S3, CloudFront origins, API Gateway (REST and HTTP),
Lambda, EventBridge rules and schedules, SNS, DynamoDB, IAM role policies and
CloudFormation stacks. Server-based parts (load balancer targets, EC2, RDS)
plug into the same graph in the next step.

Every AWS call is read-only. Environment variable values are only searched for
resource names; they are never stored or returned. E-mail addresses are masked.
"""
import fnmatch
import json
import re
from collections import defaultdict
from urllib.parse import unquote

from botocore.exceptions import BotoCoreError, ClientError

from architecture_package.matcher import _aws_error_message, _client, _collect

MAX_PER_SERVICE = 200

SECRET_LIKE_NAME = re.compile(r'SECRET|PASSWORD|PASSWD|TOKEN|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY|CREDENTIAL', re.IGNORECASE)
ARN_IN_TEXT = re.compile(r'arn:aws[a-z-]*:[a-z0-9-]+:[a-z0-9-]*:\d{0,12}:[A-Za-z0-9_./:-]+')
LAMBDA_ARN = re.compile(r'arn:aws[a-z-]*:lambda:[a-z0-9-]+:\d{12}:function:[A-Za-z0-9_-]+')
URL_HOST = re.compile(r'https?://([A-Za-z0-9.-]+\.[A-Za-z]{2,})')
AWS_OWNED_HOST = re.compile(r'\.(?:amazonaws\.com|cloudfront\.net|on\.aws)$', re.IGNORECASE)

# Node type to use for an ARN that is linked to but was not collected itself.
ARN_SERVICE_TYPES = {
    'lambda': 'lambda_function', 'sns': 'sns_topic', 'sqs': 'sqs_queue', 's3': 's3_bucket',
    'dynamodb': 'dynamodb_table', 'states': 'step_function', 'events': 'eventbridge_rule',
    'scheduler': 'eventbridge_schedule', 'kinesis': 'kinesis_stream', 'ecs': 'ecs_resource',
}

# Resource types that carry a prefix inside the ARN, e.g. "table/Orders".
ARN_RESOURCE_PREFIX = re.compile(r'^(?:table|function|rule|schedule|stateMachine|topic)[/:]')


def normalize_arn(arn):
    """Reduces an ARN to the resource it belongs to (drops Lambda aliases, S3 object paths, table streams)."""
    arn = (arn or '').strip()
    parts = arn.split(':')
    service = parts[2] if len(parts) > 2 else ''
    if service == 'lambda' and len(parts) >= 7 and parts[5] == 'function':
        return ':'.join(parts[:7])
    if service == 'dynamodb':
        for marker in ('/stream/', '/index/'):
            if marker in arn:
                return arn.split(marker)[0]
    if service == 's3' and '/' in arn:
        return arn.split('/')[0]
    return arn


def mask_email(address):
    name, _, domain = (address or '').partition('@')
    return f'{name[:1]}***@{domain}' if domain else '***'


class Graph:
    """Resources (nodes) and the links between them (edges)."""

    def __init__(self):
        self.nodes = {}
        self.edges = []
        self.skipped = []
        self._edge_keys = set()

    def add_node(self, node_id, node_type, name, **details):
        node = self.nodes.get(node_id)
        if node is None:
            node = self.nodes[node_id] = {'id': node_id, 'type': node_type, 'name': name, 'details': {}}
        elif node['details'].pop('placeholder', False):
            node['type'], node['name'] = node_type, name
        node['details'].update({k: v for k, v in details.items() if v is not None and v != [] and v != {}})
        return node_id

    def add_arn(self, arn):
        """Makes sure a node exists for an ARN that something links to."""
        arn = normalize_arn(arn)
        if arn not in self.nodes:
            parts = arn.split(':')
            service = parts[2] if len(parts) > 2 else ''
            self.add_node(arn, ARN_SERVICE_TYPES.get(service, service or 'unknown'),
                          re.split(r'[:/]', arn)[-1], placeholder=True)
        return arn

    def add_edge(self, source, target, relation, evidence, confidence='confirmed'):
        """confidence: 'confirmed' (configured link), 'permission' (allowed to), 'inferred' (name found in config)."""
        key = (source, target, relation)
        if source == target or key in self._edge_keys:
            return
        self._edge_keys.add(key)
        self.edges.append({'source': source, 'target': target, 'relation': relation,
                           'evidence': evidence, 'confidence': confidence})


# --------------------------------------------------------------------------
# Collectors: one per service. Each adds nodes and the links that service holds.
# --------------------------------------------------------------------------

def collect_lambda(graph, session, region):
    """Returns {function_arn: {'env': {...}, 'role': role_arn}} for the linking steps that follow."""
    client = _client(session, 'lambda', region)
    functions = {}
    for fn in _collect(client, 'list_functions', ('Functions',))[:MAX_PER_SERVICE]:
        arn = normalize_arn(fn['FunctionArn'])
        env = (fn.get('Environment') or {}).get('Variables') or {}
        details = {
            'runtime': fn.get('Runtime'),
            'memory_mb': fn.get('MemorySize'),
            'timeout_seconds': fn.get('Timeout'),
            'role': fn.get('Role'),
            'in_vpc': bool((fn.get('VpcConfig') or {}).get('VpcId')),
            'environment_variable_names': sorted(env),
            'secret_like_variable_names': sorted(n for n in env if SECRET_LIKE_NAME.search(n)),
        }
        try:
            urls = client.list_function_url_configs(FunctionName=fn['FunctionName']).get('FunctionUrlConfigs') or []
        except (ClientError, BotoCoreError):
            urls = []
        if urls:
            details['function_url_host'] = re.sub(r'^https?://|/.*$', '', urls[0].get('FunctionUrl') or '')
            details['function_url_auth'] = urls[0].get('AuthType')
        graph.add_node(arn, 'lambda_function', fn['FunctionName'], **details)
        functions[arn] = {'env': env, 'role': fn.get('Role')}

    for mapping in _collect(client, 'list_event_source_mappings', ('EventSourceMappings',)):
        if mapping.get('EventSourceArn') and mapping.get('FunctionArn'):
            graph.add_edge(graph.add_arn(mapping['EventSourceArn']), graph.add_arn(mapping['FunctionArn']),
                           'triggers', f"Event source mapping ({mapping.get('State', 'unknown state')})")
    return functions


def collect_s3(graph, session, region):
    client = _client(session, 's3', region)
    for bucket in (client.list_buckets().get('Buckets') or [])[:MAX_PER_SERVICE]:
        bucket_id = graph.add_node(f"arn:aws:s3:::{bucket['Name']}", 's3_bucket', bucket['Name'])
        try:
            config = client.get_bucket_notification_configuration(Bucket=bucket['Name'])
        except (ClientError, BotoCoreError):
            continue
        targets = [(c.get('LambdaFunctionArn'), c) for c in config.get('LambdaFunctionConfigurations') or []]
        targets += [(c.get('TopicArn'), c) for c in config.get('TopicConfigurations') or []]
        targets += [(c.get('QueueArn'), c) for c in config.get('QueueConfigurations') or []]
        for arn, item in targets:
            if arn:
                events = ', '.join(item.get('Events') or [])
                graph.add_edge(bucket_id, graph.add_arn(arn), 'notifies', f'Bucket notification on {events}')


def collect_api_gateway(graph, session, region):
    http = _client(session, 'apigatewayv2', region)
    for api in _collect(http, 'get_apis', ('Items',))[:MAX_PER_SERVICE]:
        api_id = api['ApiId']
        routes = _collect(http, 'get_routes', ('Items',), ApiId=api_id)
        node_id = graph.add_node(
            f'arn:aws:apigateway:{region}::/apis/{api_id}', 'api_gateway', api.get('Name') or api_id,
            api_id=api_id, protocol=api.get('ProtocolType'),
            hostname=re.sub(r'^[a-z]+://', '', api.get('ApiEndpoint') or f'{api_id}.execute-api.{region}.amazonaws.com'),
            routes=len(routes),
            routes_without_authorization=sum(1 for r in routes if r.get('AuthorizationType', 'NONE') == 'NONE'),
        )
        for integration in _collect(http, 'get_integrations', ('Items',), ApiId=api_id):
            for arn in LAMBDA_ARN.findall(integration.get('IntegrationUri') or ''):
                graph.add_edge(node_id, graph.add_arn(arn), 'invokes', 'API integration')

    rest = _client(session, 'apigateway', region)
    for api in _collect(rest, 'get_rest_apis', ('items',))[:MAX_PER_SERVICE]:
        api_id = api['id']
        methods = []
        for resource in _collect(rest, 'get_resources', ('items',), restApiId=api_id, embed=['methods']):
            methods.extend((resource.get('resourceMethods') or {}).values())
        node_id = graph.add_node(
            f'arn:aws:apigateway:{region}::/restapis/{api_id}', 'api_gateway', api.get('name') or api_id,
            api_id=api_id, protocol='REST', hostname=f'{api_id}.execute-api.{region}.amazonaws.com',
            routes=len(methods),
            routes_without_authorization=sum(1 for m in methods if m.get('authorizationType', 'NONE') == 'NONE'),
        )
        for method in methods:
            for arn in LAMBDA_ARN.findall((method.get('methodIntegration') or {}).get('uri') or ''):
                graph.add_edge(node_id, graph.add_arn(arn), 'invokes', 'API integration')


def collect_dynamodb(graph, session, region):
    client = _client(session, 'dynamodb', region)
    for name in _collect(client, 'list_tables', ('TableNames',))[:MAX_PER_SERVICE]:
        table = client.describe_table(TableName=name).get('Table') or {}
        graph.add_node(
            table.get('TableArn') or f'arn:aws:dynamodb:{region}::table/{name}', 'dynamodb_table', name,
            billing_mode=(table.get('BillingModeSummary') or {}).get('BillingMode', 'PROVISIONED'),
            deletion_protection=bool(table.get('DeletionProtectionEnabled')),
            encryption=(table.get('SSEDescription') or {}).get('SSEType', 'AWS owned key'),
        )


def collect_sns(graph, session, region):
    client = _client(session, 'sns', region)
    for topic in _collect(client, 'list_topics', ('Topics',))[:MAX_PER_SERVICE]:
        graph.add_node(topic['TopicArn'], 'sns_topic', topic['TopicArn'].split(':')[-1])
    for sub in _collect(client, 'list_subscriptions', ('Subscriptions',)):
        topic_id = graph.add_arn(sub.get('TopicArn'))
        protocol, endpoint = sub.get('Protocol', ''), sub.get('Endpoint', '')
        confirmed = str(sub.get('SubscriptionArn', '')).startswith('arn:')
        evidence = f"Topic subscription ({protocol}{'' if confirmed else ', not confirmed yet'})"
        if endpoint.startswith('arn:'):
            graph.add_edge(topic_id, graph.add_arn(endpoint), 'delivers to', evidence)
        else:
            label = mask_email(endpoint) if protocol.startswith('email') else f'{protocol} endpoint'
            target = graph.add_node(f'{topic_id}#{protocol}:{label}', f'{protocol}_subscriber', label)
            graph.add_edge(topic_id, target, 'delivers to', evidence)


def collect_eventbridge_rules(graph, session, region):
    client = _client(session, 'events', region)
    for rule in _collect(client, 'list_rules', ('Rules',))[:MAX_PER_SERVICE]:
        rule_id = graph.add_node(
            rule['Arn'], 'eventbridge_rule', rule['Name'], state=rule.get('State'),
            schedule=rule.get('ScheduleExpression'), listens_for_events=bool(rule.get('EventPattern')),
        )
        for target in _collect(client, 'list_targets_by_rule', ('Targets',), Rule=rule['Name']):
            relation = 'runs on schedule' if rule.get('ScheduleExpression') else 'triggers'
            graph.add_edge(rule_id, graph.add_arn(target['Arn']), relation,
                           f"Rule target ({rule.get('ScheduleExpression') or 'event pattern'})")


def collect_scheduler(graph, session, region):
    client = _client(session, 'scheduler', region)
    for item in _collect(client, 'list_schedules', ('Schedules',))[:MAX_PER_SERVICE]:
        expression, timezone = None, None
        try:
            full = client.get_schedule(Name=item['Name'], GroupName=item.get('GroupName', 'default'))
            expression, timezone = full.get('ScheduleExpression'), full.get('ScheduleExpressionTimezone')
        except (ClientError, BotoCoreError):
            pass
        schedule_id = graph.add_node(item['Arn'], 'eventbridge_schedule', item['Name'],
                                     state=item.get('State'), schedule=expression, timezone=timezone)
        target_arn = (item.get('Target') or {}).get('Arn')
        if target_arn:
            graph.add_edge(schedule_id, graph.add_arn(target_arn), 'runs on schedule',
                           f"Schedule target ({expression or 'schedule'})")


# --------------------------------------------------------------------------
# Linkers: find links that no single service holds.
# --------------------------------------------------------------------------

def _as_list(value):
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def _policy_document(document):
    if isinstance(document, str):
        try:
            return json.loads(unquote(document))
        except ValueError:
            return {}
    return document or {}


def _role_policy_documents(iam, role_name):
    documents = []
    for name in _collect(iam, 'list_role_policies', ('PolicyNames',), RoleName=role_name):
        documents.append(_policy_document(iam.get_role_policy(RoleName=role_name, PolicyName=name).get('PolicyDocument')))
    for attached in _collect(iam, 'list_attached_role_policies', ('AttachedPolicies',), RoleName=role_name):
        policy_arn = attached.get('PolicyArn', '')
        if ':iam::aws:policy/' in policy_arn:
            continue  # AWS-managed policies are broad by design and name no specific resource
        version = iam.get_policy(PolicyArn=policy_arn)['Policy']['DefaultVersionId']
        documents.append(_policy_document(
            iam.get_policy_version(PolicyArn=policy_arn, VersionId=version)['PolicyVersion'].get('Document')))
    return documents


def _is_broad(pattern):
    """True for patterns such as '*' or 'arn:aws:s3:::*' that name no particular resource."""
    resource = pattern.split(':', 5)[5] if pattern.count(':') >= 5 else pattern
    return not re.search(r'[A-Za-z0-9]', ARN_RESOURCE_PREFIX.sub('', resource))


def link_role_permissions(graph, session, functions):
    """Links each Lambda function to the collected resources its role is allowed to use."""
    iam = _client(session, 'iam')
    documents_by_role = {}
    for function_id, info in functions.items():
        role_name = (info.get('role') or '').split('/')[-1]
        if not role_name:
            continue
        if role_name not in documents_by_role:
            try:
                documents_by_role[role_name] = _role_policy_documents(iam, role_name)
            except (ClientError, BotoCoreError) as e:
                documents_by_role[role_name] = []
                graph.skipped.append(f'Role {role_name}: {_aws_error_message(e)}')
        for document in documents_by_role[role_name]:
            for statement in _as_list(document.get('Statement')):
                if statement.get('Effect') != 'Allow':
                    continue
                actions = [a for a in _as_list(statement.get('Action')) if isinstance(a, str)]
                shown = ', '.join(actions[:3]) + (' ...' if len(actions) > 3 else '')
                for pattern in _as_list(statement.get('Resource')):
                    pattern = normalize_arn(pattern) if isinstance(pattern, str) else ''
                    if not pattern or _is_broad(pattern):
                        continue
                    for node_id in [n for n in graph.nodes if fnmatch.fnmatchcase(n, pattern)]:
                        graph.add_edge(function_id, node_id, 'is allowed to use',
                                       f'Role {role_name} allows {shown}', 'permission')


def link_environment_references(graph, functions):
    """Links Lambda functions to resources and outside services named in their environment variables."""
    by_name, by_host = {}, {}
    for node_id, node in graph.nodes.items():
        if len(node['name']) >= 3 and '#' not in node_id:
            by_name.setdefault(node['name'], node_id)
        if node['details'].get('hostname'):
            by_host[node['details']['hostname'].lower()] = node_id

    for function_id, info in functions.items():
        for variable, value in (info.get('env') or {}).items():
            value = str(value)
            evidence = f'Environment variable {variable}'
            for arn in ARN_IN_TEXT.findall(value):
                if normalize_arn(arn) in graph.nodes:
                    graph.add_edge(function_id, normalize_arn(arn), 'refers to', evidence, 'inferred')
            for name, node_id in by_name.items():
                if re.search(r'(?<![A-Za-z0-9_-])' + re.escape(name) + r'(?![A-Za-z0-9_-])', value):
                    graph.add_edge(function_id, node_id, 'refers to', evidence, 'inferred')
            for host in URL_HOST.findall(value):
                host = host.lower()
                if host in by_host:
                    graph.add_edge(function_id, by_host[host], 'calls', evidence, 'inferred')
                elif not AWS_OWNED_HOST.search(host):
                    outside = graph.add_node(f'external:{host}', 'external_service', host)
                    graph.add_edge(function_id, outside, 'calls', evidence, 'inferred')


def _node_for_host(graph, host):
    host = (host or '').lower()
    for node_id, node in graph.nodes.items():
        if host in (node['details'].get('hostname'), node['details'].get('function_url_host')):
            return node_id
    bucket = re.match(r'^(.+?)\.s3[.-]', host)
    if bucket and f'arn:aws:s3:::{bucket.group(1)}' in graph.nodes:
        return f'arn:aws:s3:::{bucket.group(1)}'
    return None


def link_frontend_references(graph, entry_id, references):
    """Links the entry point to back-end addresses found in the page source. Returns the unmatched ones."""
    unmatched = []
    for reference in references or []:
        target = _node_for_host(graph, reference.get('host'))
        if target:
            graph.add_edge(entry_id, target, 'page calls', f"Address {reference['host']} found in the page source")
        else:
            unmatched.append(reference)
    return unmatched


def link_cloudfront_origins(graph, entry_id, entry_point):
    for origin in (entry_point.get('details') or {}).get('origins') or []:
        target = _node_for_host(graph, origin.get('domain_name'))
        if target:
            graph.add_edge(entry_id, target, 'serves from', f"CloudFront origin {origin.get('domain_name')}")


def find_stack_members(graph, session, region, physical_id):
    """
    If the entry point was created by a CloudFormation stack (SAM, CDK and the
    Serverless Framework all produce one), every resource in that stack belongs
    to the same application. Returns (stack_name, {node ids}).
    """
    client = _client(session, 'cloudformation', region)
    try:
        resources = client.describe_stack_resources(PhysicalResourceId=physical_id).get('StackResources') or []
    except ClientError as e:
        if e.response.get('Error', {}).get('Code') == 'ValidationError':
            return None, set()  # not created by a stack
        raise

    lookup = {}
    for node_id, node in graph.nodes.items():
        for key in (node_id, node['name'], node['details'].get('api_id')):
            if key:
                lookup.setdefault(key, node_id)

    stack_name, members = None, set()
    for resource in resources:
        stack_name = resource.get('StackName') or stack_name
        physical = resource.get('PhysicalResourceId') or ''
        node_id = lookup.get(physical) or lookup.get(normalize_arn(physical))
        if node_id:
            graph.nodes[node_id]['details']['stack'] = resource.get('StackName')
            members.add(node_id)
    return stack_name, members


# --------------------------------------------------------------------------
# Putting it together
# --------------------------------------------------------------------------

def _entry_node(graph, entry_point):
    entry_type = entry_point.get('type')
    if entry_type == 's3_website':
        return graph.add_node(f"arn:aws:s3:::{entry_point['id']}", 's3_bucket', entry_point['name'],
                              website=True, is_entry_point=True)
    entry_id = entry_point.get('arn') or entry_point.get('id')
    return graph.add_node(entry_id, entry_type, entry_point.get('name') or entry_id, is_entry_point=True)


def _connected(graph, seeds):
    """Every node that can be reached from the seeds by following links in either direction."""
    neighbours = defaultdict(set)
    for edge in graph.edges:
        neighbours[edge['source']].add(edge['target'])
        neighbours[edge['target']].add(edge['source'])
    seen, queue = set(seeds), list(seeds)
    while queue:
        for neighbour in neighbours[queue.pop()]:
            if neighbour not in seen:
                seen.add(neighbour)
                queue.append(neighbour)
    return seen


def _safe(graph, label, step, *args):
    """Runs one step. If AWS refuses or the service is unavailable, notes it and carries on."""
    try:
        return step(graph, *args)
    except (ClientError, BotoCoreError) as e:
        graph.skipped.append(f'{label}: {_aws_error_message(e)}')
        return None


def discover_architecture(session, region, entry_point, frontend_references=None):
    """
    Maps the application behind a matched entry point.

    session:             boto3 session for the connected account
    region:              region to look in
    entry_point:         the matched result from matcher.match_entry_point()
    frontend_references: [{'host', 'type'}] from frontend_scan.scan_frontend()

    Returns {'entry', 'stack', 'nodes', 'edges', 'summary', 'not_linked',
             'unmatched_page_references', 'skipped'}.
    """
    graph = Graph()
    functions = _safe(graph, 'Lambda', collect_lambda, session, region) or {}
    _safe(graph, 'S3', collect_s3, session, region)
    _safe(graph, 'API Gateway', collect_api_gateway, session, region)
    _safe(graph, 'DynamoDB', collect_dynamodb, session, region)
    _safe(graph, 'SNS', collect_sns, session, region)
    _safe(graph, 'EventBridge rules', collect_eventbridge_rules, session, region)
    _safe(graph, 'EventBridge Scheduler', collect_scheduler, session, region)

    entry_id = _entry_node(graph, entry_point)
    _safe(graph, 'IAM role policies', link_role_permissions, session, functions)
    link_environment_references(graph, functions)
    link_cloudfront_origins(graph, entry_id, entry_point)
    unmatched = link_frontend_references(graph, entry_id, frontend_references)
    stack_name, members = _safe(graph, 'CloudFormation', find_stack_members, session, region,
                                entry_point.get('id')) or (None, set())

    selected = _connected(graph, {entry_id} | members)
    nodes = sorted((graph.nodes[n] for n in selected), key=lambda n: (n['type'], n['name']))
    edges = [e for e in graph.edges if e['source'] in selected and e['target'] in selected]

    by_type, not_linked = defaultdict(int), defaultdict(int)
    for node_id, node in graph.nodes.items():
        (by_type if node_id in selected else not_linked)[node['type']] += 1

    return {
        'entry': entry_id,
        'stack': stack_name,
        'nodes': nodes,
        'edges': edges,
        'summary': {'resources': len(nodes), 'links': len(edges), 'by_type': dict(by_type)},
        'not_linked': dict(not_linked),
        'unmatched_page_references': unmatched,
        'skipped': graph.skipped,
    }


# Order in which direct links are printed, so the output reads front to back.
RELATION_ORDER = ['page calls', 'serves from', 'invokes', 'runs on schedule', 'triggers',
                  'notifies', 'delivers to', 'calls', 'refers to']


def describe_architecture(architecture):
    """Turns the result into a few readable lines for the terminal."""
    nodes = {n['id']: n for n in architecture['nodes']}

    def label(node_id):
        return f"{nodes[node_id]['type']} {nodes[node_id]['name']}"

    direct = [e for e in architecture['edges'] if e['confidence'] != 'permission']
    permission = [e for e in architecture['edges'] if e['confidence'] == 'permission']
    direct.sort(key=lambda e: RELATION_ORDER.index(e['relation']) if e['relation'] in RELATION_ORDER else 99)

    lines = [f"Architecture found: {architecture['summary']['resources']} resources, "
             f"{len(direct)} direct links, {len(permission)} permission links."]
    if architecture.get('stack'):
        lines.append(f"CloudFormation stack: {architecture['stack']}")

    if direct:
        lines.append('Direct links:')
    for edge in direct:
        lines.append(f"  {label(edge['source'])}  --{edge['relation']}-->  {label(edge['target'])}"
                     f"   [{edge['confidence']}: {edge['evidence']}]")

    # Permissions are grouped by role, so a role shared by many functions is listed once.
    by_role = defaultdict(lambda: {'functions': set(), 'targets': set()})
    for edge in permission:
        role = (nodes[edge['source']]['details'].get('role') or 'unknown').split('/')[-1]
        by_role[role]['functions'].add(nodes[edge['source']]['name'])
        by_role[role]['targets'].add(label(edge['target']))
    if by_role:
        lines.append('Permissions:')
    for role, group in sorted(by_role.items()):
        functions = sorted(group['functions'])
        used_by = f'shared by {len(functions)} functions' if len(functions) > 1 else 'used by 1 function'
        lines.append(f"  Role {role} ({used_by}: {', '.join(functions)}) is allowed to use:")
        lines.extend(f'      {target}' for target in sorted(group['targets']))

    if not architecture['edges']:
        lines.append('  Nothing in the account is linked to this entry point yet.')
    if architecture['not_linked']:
        others = ', '.join(f'{count} {kind}' for kind, count in sorted(architecture['not_linked'].items()))
        lines.append(f'Seen in the account but not linked to this site: {others}')
    for reference in architecture['unmatched_page_references']:
        lines.append(f"Page source mentions {reference['host']} ({reference['type']}), not found in this account and region")
    for note in architecture['skipped']:
        lines.append(f'Could not check: {note}')
    return '\n'.join(lines)