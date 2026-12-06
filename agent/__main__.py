"""Local and CI entry point."""
import argparse
import json
from pathlib import Path
import sys
import subprocess
import time

from .controller import scan, check_candidate, write_report
from .inventory import collect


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
        command.add_argument('--source-report', type=Path, help='Attach a local source-review result')
        if name == 'scan':
            command.add_argument('--gate', action='store_true', help='Fail on findings or incomplete inventory')
        else:
            command.add_argument('--interval', type=int, default=300)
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
    dashboard = commands.add_parser('dashboard', help='Serve reports and service health locally')
    dashboard.add_argument('--report', type=Path, default=Path('data/latest.json'))
    dashboard.add_argument('--release-report', type=Path)
    dashboard.add_argument('--release-store', type=Path, help='Read the live active release and its latest decision')
    dashboard.add_argument('--health-url', help='Probe a local HTTP health endpoint')
    dashboard.add_argument('--port', type=int, default=8765)
    args = parser.parse_args()
    try:
        if args.command == 'inventory':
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
            from .sandbox_update import repair_demo
            store, result = repair_demo(args.output)
            print(json.dumps({'release_store': str(store), **result}, indent=2))
            return 0 if result['status'] == 'promoted' else 1
        elif args.command == 'dashboard':
            from .dashboard import serve
            serve(args.report, args.port, args.release_report,
                  release_store=args.release_store, health_url=args.health_url)
        else:
            if args.command == 'watch' and args.interval < 60:
                parser.error('--interval must be at least 60 seconds')
            while True:
                result = scan(args.project, exposed=args.exposed)
                if args.source_report:
                    from .review import import_findings
                    result['source_review'] = import_findings(args.project, args.source_report)
                write_report(args.output, result)
                print(f"{result['timestamp']} | {result['project']} | {result['status']} | "
                      f"{result['checked_packages']} packages | {len(result['findings'])} findings", flush=True)
                if args.command == 'scan':
                    return 1 if args.gate and result['status'] != 'clean' else 0
                time.sleep(args.interval)
    except (ValueError, KeyError, OSError, RuntimeError, subprocess.SubprocessError) as error:
        print(f'GuardPolicy: {error}', file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130
    return 0


if __name__ == '__main__':
    raise SystemExit(cli())
