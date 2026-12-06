"""Batch evaluation through the original Java/ANTLR policy engine."""
from pathlib import Path
import json
import re
import subprocess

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
    )


def evaluate(events, policy=POLICY):
    if not (CORE / 'build/classes/security/PolicyCli.class').is_file():
        raise ValueError('Build the policy engine with bash scripts/build-core.sh')
    import os
    classpath = os.pathsep.join([str(CORE / 'build/classes'), str(CORE / 'lib/*')])
    result = subprocess.run(
        ['java', '-ea', '-cp', classpath, 'security.PolicyCli', str(policy)],
        input=json.dumps(events), text=True, capture_output=True, timeout=60, check=False,
    )
    if result.returncode:
        raise ValueError('Policy evaluation failed: ' + result.stderr.splitlines()[0][:240])
    return json.loads(result.stdout)
