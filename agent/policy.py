"""Batch evaluation through the original Java/ANTLR policy engine."""
from pathlib import Path
from http.client import HTTPConnection, HTTPException
import json
import os
import re
import subprocess

from .config import state_directory

ROOT = Path(__file__).resolve().parents[1]
CORE = ROOT / 'core'
POLICY = CORE / 'deployment.guard'
CVE = re.compile(r'CVE-[0-9]{4}-[0-9]{4,}')


def event(finding=None, *, scan_ok=True, exposed=False, **checks):
    finding = finding or {}
    identifier = finding.get('cve') or finding.get('id') or 'SCAN'
    return dict(
        cve=identifier,
        package=finding.get('package') or 'project',
        cvss=finding.get('cvss') or 0.0,
        epss=finding.get('epss') or 0.0,
        # A release candidate has no score fields. A finding with an empty score is unknown, not zero.
        cvss_known=finding.get('cvss', 0) is not None,
        epss_known=finding.get('epss', 0) is not None,
        affected=bool(finding),
        kev=finding.get('kev') is True,
        exploit=finding.get('public_exploit') is True,
        exposed=exposed,
        patch_available=bool(finding.get('fixed_versions')),
        tests_passed=checks.get('tests_passed', False),
        health_ok=checks.get('health_ok', False),
        patch_verified=checks.get('patch_verified', False),
        scan_ok=scan_ok,
        candidate_deployed=checks.get('candidate_deployed', False),
        remaining_findings=checks.get('remaining_findings', 0.0),
    )


def policy_classpath():
    if not (CORE / 'build/classes/security/PolicyCli.class').is_file():
        raise ValueError('Build the policy engine with bash scripts/build-core.sh')
    return os.pathsep.join([str(CORE / 'build/classes'), str(CORE / 'lib/*')])


def evaluate(events, policy=None):
    if policy is None:
        override = state_directory() / 'config' / 'deployment.guard'
        policy = override if override.is_file() else POLICY
    result = subprocess.run(
        ['java', '-ea', '-cp', policy_classpath(), 'security.PolicyCli', str(policy)],
        input=json.dumps(events), text=True, capture_output=True, timeout=60, check=False,
    )
    if result.returncode:
        raise ValueError('Policy evaluation failed: ' + result.stderr.splitlines()[0][:240])
    return json.loads(result.stdout)


def validate_policy(text):
    port = os.environ.get('GP_POLICY_VALIDATOR_PORT')
    if port:
        connection = HTTPConnection('127.0.0.1', int(port), timeout=10)
        try:
            connection.request('POST', '/internal/policy/validate', body=text.encode('utf-8'))
            with connection.getresponse() as reply:
                if reply.status != 200:
                    raise ValueError('Policy validation could not run')
                return json.load(reply)
        except HTTPException:
            raise ValueError('Policy validation could not run') from None
        finally:
            connection.close()
    result = subprocess.run(
        ['java', '-ea', '-Xms4m', '-Xmx24m', '-Xss384k', '-XX:+UseSerialGC', '-XX:ActiveProcessorCount=1',
         '-cp', policy_classpath(), 'security.PolicyCli', '--validate'],
        input=text, encoding='utf-8', capture_output=True, timeout=10, check=False,
    )
    if result.returncode:
        raise ValueError('Policy validation could not run')
    return json.loads(result.stdout)
