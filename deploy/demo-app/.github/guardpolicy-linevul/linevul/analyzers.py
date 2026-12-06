"""Run C/C++ static analyzers on the sources selected for LineVul."""
from collections import defaultdict
import csv
from io import StringIO
import subprocess
from xml.etree import ElementTree


def cppcheck_findings(output):
    try:
        report = ElementTree.fromstring(output)
    except ElementTree.ParseError as error:
        raise ValueError('Invalid cppcheck XML output') from error
    if report.tag != 'results' or report.get('version') != '2':
        raise ValueError('Expected cppcheck XML version 2')
    for diagnostic in report.findall('errors/error'):
        location = diagnostic.find('location')  # The first location is primary.
        if location is not None and location.get('file') and location.get('line'):
            yield location.attrib['file'], {
                'tool': 'cppcheck', 'rule_id': diagnostic.attrib['id'],
                'line': int(location.attrib['line']), 'severity': diagnostic.attrib['severity'],
                'message': diagnostic.attrib['msg'],
            }


def flawfinder_findings(output):
    rows = csv.DictReader(StringIO(output, newline=''))
    if not {'File', 'RuleId', 'Line', 'Level', 'Warning'}.issubset(rows.fieldnames or []):
        raise ValueError('Invalid flawfinder CSV columns')
    for row in rows:
        yield row['File'], {
            'tool': 'flawfinder', 'rule_id': row['RuleId'], 'line': int(row['Line']),
            'severity': row['Level'], 'message': row['Warning'],
        }


def run_analyzers(root, selected):
    """Return findings grouped by selected project-relative file."""
    sources = set()
    for file in selected:
        path = root / file
        if path.resolve() == path and path.is_file():
            sources.add(file)
    if not sources:
        return {}
    # Prefix paths so a tracked file beginning with a dash cannot become an option.
    args = ['./' + file for file in sorted(sources)]
    cppcheck = subprocess.run(
        ['cppcheck', '--enable=warning,portability', '--inline-suppr', '--xml', '--xml-version=2', *args],
        cwd=root, check=False, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
        text=True, encoding='utf-8', errors='replace',
    )
    flawfinder = subprocess.run(
        ['flawfinder', '--csv', '--minlevel=2', *args], cwd=root, check=False,
        stdout=subprocess.PIPE, text=True, encoding='utf-8', errors='replace',
    )
    for tool, result in (('cppcheck', cppcheck), ('flawfinder', flawfinder)):
        if result.returncode:
            raise ValueError(f'{tool} exited with status {result.returncode}')

    findings = defaultdict(list)
    for parsed in (cppcheck_findings(cppcheck.stderr), flawfinder_findings(flawfinder.stdout)):
        for filename, finding in parsed:
            path = (root / filename).resolve()
            if path.is_relative_to(root):
                relative = path.relative_to(root).as_posix()
                if relative in sources and finding['line'] > 0:
                    finding['message'] = finding['message'][:512]
                    findings[relative].append(finding)
    return findings
