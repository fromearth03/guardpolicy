"""Local and CI entry point."""
import argparse
from functools import partial
import json
import os
from pathlib import Path
import re
import sys
import subprocess
import time

from .config import effective_settings, read_settings, secret_directory, secret_record, state_directory


def cli():
    parser = argparse.ArgumentParser(prog='python -m agent')
    commands = parser.add_subparsers(required=True, dest='command')
    inventory = commands.add_parser('inventory', help='List resolved dependency versions')
    inventory.add_argument('project', type=Path)
    for name in ('scan', 'watch'):
        command = commands.add_parser(name, help='Scan the supplied project for public advisories')
        command.add_argument('project', type=Path)
        command.add_argument('--output', type=Path, default=Path('data/latest.json'))
        command.add_argument('--exposed', action='store_true')
        command.add_argument('--resolve-maven', action='store_true',
                             help='List all Maven libraries in a locked Docker container (uses the network)')
        command.add_argument('--source-report', type=Path, help='Attach a local source-review result')
        if name == 'scan':
            command.add_argument('--gate', action='store_true', help='Fail on findings or incomplete inventory')
            command.add_argument('--raw-json', action='store_true', help='Emit scanner evidence for the Java agent')
            command.add_argument('--sandbox', action='store_true', help='Scan the active sandbox with --raw-json')
            command.add_argument('--publish-live-report', action='store_true', help=argparse.SUPPRESS)
        else:
            command.add_argument('--interval', type=int)
            command.add_argument('--sandbox', action='store_true', help='Check and update a configured demo release store')
    review_scan = commands.add_parser('review-scan', help='Score C/C++ source with LineVul on CPU')
    review_scan.add_argument('project', type=Path)
    review_scan.add_argument('--out', type=Path, required=True)
    review_scan.add_argument('--spans', type=Path)
    review_scan.add_argument('--top-k', type=int, default=5)
    verify = commands.add_parser('verify', help='Gate a tested candidate against the baseline scan')
    verify.add_argument('baseline', type=Path)
    verify.add_argument('candidate', type=Path)
    verify.add_argument('--tests-passed', action='store_true')
    verify.add_argument('--health-ok', action='store_true')
    release = commands.add_parser('promote', help='Verify and activate a staged release')
    release.add_argument('store', type=Path)
    release.add_argument('candidate')
    release.add_argument('--checks', type=Path, required=True)
    repair = commands.add_parser('repair-demo', help='Update and verify real packages in a new sandbox')
    repair.add_argument('--output', type=Path, default=Path('data/auto-update'))
    repair.add_argument('--prepare-only', action='store_true', help='Create a baseline for a webhook-triggered demo')
    stage = commands.add_parser('stage-update', help='Prepare a sandbox candidate without activating it')
    stage.add_argument('store', type=Path)
    stage.add_argument('baseline')
    stage.add_argument('--allow-major-upgrade', action='store_true', help=argparse.SUPPRESS)
    session = commands.add_parser('release-session', help='Run locked release operations for the Java agent')
    session.add_argument('store', type=Path)
    session.add_argument('candidate')
    session.add_argument('baseline')
    session.add_argument('--external-checks', action='store_true', help=argparse.SUPPRESS)
    review_session = commands.add_parser('review-session', help='Resume a published LLM candidate for the Java agent')
    review_session.add_argument('store', type=Path)
    review_session.add_argument('baseline')
    listener = commands.add_parser('listen', help='Receive Dependabot webhooks for one configured repository')
    listener.add_argument('repository', help='GitHub owner/repository')
    listener.add_argument('target', type=Path, help='Project directory, or release store with --sandbox')
    listener.add_argument('--sandbox', action='store_true', help='Allow verified updates in a configured demo sandbox')
    listener.add_argument('--port', type=int, default=8766)
    listener.add_argument('--output', type=Path, default=Path('data/latest.json'))
    listener.add_argument('--alert-report', type=Path, default=Path('data/latest-alert.json'))
    listener.add_argument('--queue', type=Path, default=Path('data/alert-queue.sqlite3'))
    webhook = commands.add_parser('webhook', help='Serve the admin API and GitHub webhook')
    webhook.add_argument('--state', type=Path, default=state_directory())
    webhook.add_argument('--secrets', type=Path, default=secret_directory())
    webhook.add_argument('--port', type=int, default=8766)
    webhook.add_argument('--bind', default='127.0.0.1')
    webhook.add_argument('--repository', default=os.environ.get('GP_REPO', 'local/demo'))
    webhook.add_argument('--target', type=Path, default=Path('.'))
    webhook.add_argument('--webhook-upstream-port', type=int, help=argparse.SUPPRESS)
    dashboard = commands.add_parser('dashboard', help='Serve reports and service health locally')
    dashboard.add_argument('--report', type=Path, default=Path('data/latest.json'))
    dashboard.add_argument('--release-report', type=Path)
    dashboard.add_argument('--release-store', type=Path, help='Read the live active release and its latest decision')
    dashboard.add_argument('--health-url', help='Probe a local HTTP health endpoint')
    dashboard.add_argument('--alert-report', type=Path, default=Path('data/latest-alert.json'))
    dashboard.add_argument('--port', type=int, default=8765)
    dashboard.add_argument('--admin-upstream', help='Admin API origin (default: http://gp-agent:8766)')
    settings = commands.add_parser('scan-interval', help=argparse.SUPPRESS)
    settings.add_argument('--state', type=Path, default=state_directory())
    args = parser.parse_args()
    if getattr(args, 'resolve_maven', False):
        os.environ['GP_RESOLVE_MAVEN'] = '1'
    try:
        if args.command == 'dashboard':
            # The dashboard container has little memory, so the scanner is not loaded here.
            from .dashboard import serve
            serve(args.report, args.port, args.release_report,
                  release_store=args.release_store, health_url=args.health_url, alert_report=args.alert_report,
                  admin_upstream=args.admin_upstream)
            return 0
        from .controller import check_candidate, scan, write_report
        from .inventory import collect
        if args.command == 'review-scan':
            from .review import run_linevul
            return run_linevul(args.project, args.out, args.spans, args.top_k)
        elif args.command == 'inventory':
            print(json.dumps(collect(args.project).json(), indent=2))
        elif args.command == 'verify':
            result = check_candidate(
                json.loads(args.baseline.read_text()), json.loads(args.candidate.read_text()),
                tests_passed=args.tests_passed, health_ok=args.health_ok,
            )
            print(json.dumps(result, indent=2))
            return 0 if result['status'] == 'eligible' else 1
        elif args.command == 'promote':
            from .release import promote
            result = promote(args.store, args.candidate, args.checks)
            print(json.dumps(result, indent=2))
            return 0 if result['status'] == 'promoted' else 1
        elif args.command == 'repair-demo':
            from .sandbox_update import prepare_sandbox, repair_demo
            if args.prepare_only:
                print(json.dumps({'release_store': str(prepare_sandbox(args.output))}))
                return 0
            store, result = repair_demo(args.output)
            print(json.dumps({'release_store': str(store), **result}, indent=2))
            return 0 if result['status'] == 'promoted' else 1
        elif args.command == 'stage-update':
            from .sandbox_update import stage_sandbox
            print(json.dumps(stage_sandbox(args.store, args.baseline, json.load(sys.stdin),
                                           allow_major_upgrade=args.allow_major_upgrade)))
        elif args.command == 'release-session':
            from .java_tools import release_session
            release_session(args.store, args.candidate, args.baseline, external_checks=args.external_checks)
        elif args.command == 'review-session':
            from .java_tools import review_session
            review_session(args.store, args.baseline)
        elif args.command == 'scan' and args.raw_json:
            from .java_tools import raw_scan
            result = raw_scan(args.project, args.sandbox, publish_live_report=args.publish_live_report)
            print(json.dumps(result, allow_nan=False))
            return 1 if args.gate and result['status'] != 'clean' else 0
        elif args.command == 'scan' and args.sandbox:
            parser.error('scan --sandbox requires --raw-json')
        elif args.command == 'listen':
            from .webhook import process_alert, receive
            secret = os.environ.pop('GUARDPOLICY_WEBHOOK_SECRET', '')
            if len(secret.encode()) < 32 and len(secret_record('webhook_secret')[0].encode()) < 20:
                raise ValueError('Set GUARDPOLICY_WEBHOOK_SECRET to at least 32 bytes')
            if not re.fullmatch(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+', args.repository):
                raise ValueError('Repository must be owner/name')
            target = args.target.resolve(strict=True)
            if not target.is_dir():
                raise ValueError('Configured scan target must be a directory')
            if args.sandbox:
                from .sandbox_update import active_sandbox
                active_sandbox(target)
            receive(args.repository, secret.encode(), args.port, args.queue, target, args.sandbox,
                    partial(process_alert, target=target, sandbox=args.sandbox, output=args.output,
                            receipt_path=args.alert_report))
        elif args.command == 'webhook':
            from .webhook import process_alert, receive
            if not re.fullmatch(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+', args.repository):
                raise ValueError('Repository must be owner/name')
            target = args.target.resolve(strict=True)
            if not target.is_dir():
                raise ValueError('Configured scan target must be a directory')
            secret = os.environ.pop('GUARDPOLICY_WEBHOOK_SECRET', '').encode()
            os.environ['GP_STATE_DIR'] = str(args.state.resolve())
            os.environ['GP_SECRETS_DIR'] = str(args.secrets.resolve())
            receive(args.repository, secret, args.port, args.state / 'alert-queue.sqlite3', target, False,
                    partial(process_alert, target=target, sandbox=False, output=args.state / 'latest.json',
                            receipt_path=args.state / 'latest-alert.json'),
                    state=args.state, secrets=args.secrets, bind=args.bind,
                    webhook_upstream_port=args.webhook_upstream_port)
        elif args.command == 'scan-interval':
            print(effective_settings(args.state)['scan_interval_seconds'])
        else:
            if args.command == 'watch':
                state = state_directory()
                interval = (effective_settings(state)['scan_interval_seconds'] if args.interval is None
                            else read_settings(state).get('scan_interval_seconds', args.interval))
                if interval < 60:
                    parser.error('--interval must be at least 60 seconds')
            sandbox = args.command == 'watch' and args.sandbox
            if sandbox:
                from .sandbox_update import repair_sandbox, scan_sandbox
                store = args.project.resolve(strict=True)
            while True:
                if sandbox:
                    baseline, result = scan_sandbox(store)
                else:
                    result = scan(args.project, exposed=args.exposed)
                if args.source_report:
                    from .review import import_findings
                    result['source_review'] = import_findings(args.project, args.source_report)
                write_report(args.output, result)
                print(f"{result['timestamp']} | {result['project']} | {result['status']} | "
                      f"{result['checked_packages']} packages | {len(result['findings'])} findings", flush=True)
                if args.command == 'scan':
                    return 1 if args.gate and result['status'] != 'clean' else 0
                if sandbox and result['status'] == 'findings':
                    try:
                        decision = repair_sandbox(store, baseline, result)
                        print(f"Sandbox release: {decision['status']} | active: {decision['active']}", flush=True)
                    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
                        print(f'Sandbox update deferred: {error}', file=sys.stderr, flush=True)
                time.sleep(interval)
    except (ValueError, KeyError, OSError, RuntimeError, subprocess.SubprocessError) as error:
        print(f'GuardPolicy: {error}', file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130
    return 0


if __name__ == '__main__':
    raise SystemExit(cli())
