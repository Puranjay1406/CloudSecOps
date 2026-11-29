"""
Architecture check for CloudSecOps.

Given the URL of a website hosted on AWS, this:
  1. probes the site from outside (DNS, TLS, redirect, security headers),
  2. finds the matching entry-point resource in the connected AWS account,
  3. reads the page source for back-end addresses the browser calls,
  4. maps the resources in the account that are linked to that entry point, and
  5. runs the architecture rules to report faults and improvements.

Nothing here changes any AWS resource.

Try it from a terminal:
    python -m architecture_package.analyzer https://www.example.com
    python -m architecture_package.analyzer https://www.example.com --profile my-profile
    python -m architecture_package.analyzer https://www.example.com --probe-only
"""
import argparse
import json
import sys
from datetime import datetime, timezone

import boto3
import botocore.session
from botocore.exceptions import ProfileNotFound

from architecture_package.discovery import describe_architecture, discover_architecture
from architecture_package.frontend_scan import scan_frontend
from architecture_package.matcher import match_entry_point
from architecture_package.probe import ProbeError, probe_url
from architecture_package.rules import assess, describe_assessment


def lambda_handler(event, context):
    """AWS Lambda handler. Expects {"url": "https://..."} in the event."""
    return run_architecture_analysis((event or {}).get('url'))


def run_architecture_analysis(url, session=None, region=None, probe_only=False, entry_only=False):
    """
    Runs the architecture check for one website URL.

    probe_only: stop after the outside probe (no AWS calls)
    entry_only: stop after finding the entry point (skip the architecture map)

    Returns a dictionary with 'success'. On success it holds 'probe',
    'entry_point', 'frontend', 'architecture' and 'assessment'.
    """
    try:
        probe = probe_url(url)
    except ProbeError as e:
        return {"statusCode": 400, "success": False, "stage": "probe", "error": str(e)}

    result = {
        "statusCode": 200,
        "success": True,
        "url": probe['url'],
        "analyzed_at": datetime.now(timezone.utc).isoformat(),
        "probe": probe,
        "entry_point": None,
        "frontend": None,
        "architecture": None,
        "assessment": None,
    }

    if probe_only:
        if probe['entry_type'] == 'unknown':
            result["message"] = "Probe completed. The entry point could not be identified from outside alone."
        else:
            result["message"] = f"Probe completed. The site appears to be served by: {probe['entry_type_label']}."
        return result

    session = session or boto3.Session()
    region = region or session.region_name
    entry_point = match_entry_point(probe, session, region)
    result["entry_point"] = entry_point

    if not entry_point.get('matched'):
        result["message"] = f"Entry point not found. {entry_point.get('reason', '')}"
        return result

    result["message"] = (
        f"Entry point found: {entry_point['type'].replace('_', ' ')} "
        f"{entry_point['name']} ({entry_point['region']})."
    )
    if entry_only:
        return result

    try:
        result["frontend"] = scan_frontend(probe)
    except Exception as e:
        result["frontend"] = {'scanned': [], 'references': [], 'errors': [f'Page scan failed: {e}']}

    # CloudFront is global, so the application's own region comes from the session.
    app_region = entry_point['region'] if entry_point.get('region') not in (None, 'global') else region
    result["architecture"] = discover_architecture(
        session, app_region, entry_point, result["frontend"]['references'])
    summary = result["architecture"]['summary']
    result["message"] += f" Architecture mapped: {summary['resources']} resources, {summary['links']} links."

    result["assessment"] = assess(result)
    score = result["assessment"]['score']
    result["message"] += f" Score {score['overall']}/100 (grade {score['grade']})."
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description='CloudSecOps architecture check.')
    parser.add_argument('url', help='URL of the website hosted on AWS')
    parser.add_argument('--profile', help='AWS CLI profile to use (default: your default credentials)')
    parser.add_argument('--region', help='AWS region of the application (default: the profile region)')
    parser.add_argument('--probe-only', action='store_true', help='Only look from outside; do not call AWS')
    parser.add_argument('--entry-only', action='store_true', help='Stop after finding the entry point')
    parser.add_argument('--summary', action='store_true', help='Print only the readable summary, not the full JSON')
    args = parser.parse_args(argv)

    session = None
    if not args.probe_only:
        try:
            session = boto3.Session(profile_name=args.profile, region_name=args.region)
        except ProfileNotFound:
            available = ', '.join(botocore.session.Session().available_profiles) or 'none'
            print(f"AWS profile '{args.profile}' was not found on this computer. Profiles found: {available}.")
            print("Use one of those names with --profile, or leave --profile out to use your default credentials.")
            return 1

    result = run_architecture_analysis(args.url, session=session, region=args.region,
                                       probe_only=args.probe_only, entry_only=args.entry_only)
    if not args.summary:
        print(json.dumps(result, indent=2, default=str))
        print()
    print(result.get('message') or result.get('error') or '')
    if result.get('architecture'):
        print(describe_architecture(result['architecture']))
    if result.get('assessment'):
        print()
        print(describe_assessment(result['assessment']))
    return 0 if result.get('success') else 1


if __name__ == '__main__':
    sys.exit(main())