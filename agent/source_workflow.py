"""Import one bounded source-review artifact from a verified GitHub workflow run."""
from hashlib import sha256
from io import BytesIO
import json
import math
from pathlib import PurePosixPath
from stat import S_IFMT, S_IFREG
from zipfile import BadZipFile, ZIP_DEFLATED, ZIP_STORED, ZipFile
from zlib import error as ZlibError

from .github import GitHubError
from .review import SUPPORTED

ARTIFACT = 'guardpolicy-source-review'
REPORT = 'source-review.json'
LIMIT = 512 * 1024


def read_archive(data):
    try:
        if len(data) > LIMIT:
            raise ValueError('Source review archive exceeds the size limit')
        with ZipFile(BytesIO(data)) as archive:
            entries = archive.infolist()
            if len(entries) != 1:
                raise ValueError('Expected exactly one source review in the artifact')
            entry = entries[0]
            if (entry.orig_filename != REPORT or entry.is_dir() or entry.file_size > LIMIT
                    or entry.compress_size > LIMIT or entry.flag_bits & 1
                    or entry.compress_type not in (ZIP_STORED, ZIP_DEFLATED)
                    or S_IFMT(entry.external_attr >> 16) not in (0, S_IFREG)):
                raise ValueError('Invalid source review ZIP entry')
            with archive.open(entry) as stream:
                report = stream.read(LIMIT + 1)
            if len(report) > LIMIT:
                raise ValueError('Source review exceeds the size limit')
        return json.loads(report.decode('utf-8'))
    except (BadZipFile, EOFError, OSError, RuntimeError, ZlibError) as error:
        raise ValueError('Invalid source review ZIP') from error


def source_path(filename):
    if (not isinstance(filename, str) or not filename or len(filename) > 1024
            or any(ord(char) < 32 or char == '\\' for char in filename)):
        raise ValueError('Invalid source review path')
    path = PurePosixPath(filename)
    if path.is_absolute() or '..' in path.parts or path.as_posix() != filename or path.suffix.lower() not in SUPPORTED:
        raise ValueError('Invalid source review path')
    return filename


def score(value, maximum):
    if type(value) not in (int, float) or not 0 <= value <= maximum or not math.isfinite(value):
        raise ValueError('Invalid source review score')
    return value


def line_number(value):
    if type(value) is not int or not 1 <= value <= 2**31 - 1:
        raise ValueError('Invalid source review line number')
    return value


def analyzer_findings(items, start, end):
    if not isinstance(items, list):
        raise ValueError('Invalid source analyzer findings')
    findings = []
    for item in items:
        if not isinstance(item, dict):
            raise ValueError('Invalid source analyzer finding')
        line = line_number(item.get('line'))
        if item.get('tool') not in ('cppcheck', 'flawfinder') or not start <= line <= end:
            raise ValueError('Invalid source analyzer tool or location')
        finding = {'tool': item['tool'], 'line': line}
        for key, limit in (('rule_id', 160), ('severity', 32), ('message', 512)):
            value = item.get(key)
            if not isinstance(value, str) or not value.strip() or len(value) > limit:
                raise ValueError('Invalid source analyzer finding text')
            finding[key] = value
        findings.append(finding)
    return findings


def review_report(payload, commit):
    if (not isinstance(payload, dict) or payload.get('language') != 'c-cpp'
            or payload.get('model') != 'linevul' or payload.get('commit') != commit
            or payload.get('threshold') != 0.5):
        raise ValueError('Source review does not match the expected model or commit')
    if any(not isinstance(payload.get(key), list) for key in ('files', 'functions', 'findings', 'skipped_files')):
        raise ValueError('Missing source review lists')
    files = sorted({source_path(filename) for filename in payload['files']})
    selected = set(files)
    functions, skipped = [], []
    flagged = set()
    for item in payload['functions']:
        file = source_path(item['file'])
        start, end = line_number(item['start']), line_number(item['end'])
        probability = score(item['probability'], 1)
        if (file not in selected or start > end or type(item['truncated']) is not bool
                or not isinstance(item['suspicious_lines'], list) or len(item['suspicious_lines']) > 5):
            raise ValueError('Invalid source review function')
        hints = []
        for hint in item['suspicious_lines']:
            line = line_number(hint['line'])
            text = hint.get('text', '')
            if not start <= line <= end or not isinstance(text, str) or len(text) > 240:
                raise ValueError('Invalid highlighted source line')
            hints.append({'line': line, 'score': score(hint['score'], float('inf')), 'text': text})
            if probability > 0.5:
                flagged.add((file, line, probability))
        function = {'file': file, 'start': start, 'end': end, 'probability': probability,
                    'truncated': item['truncated'], 'suspicious_lines': hints}
        if 'name' in item:
            if not isinstance(item['name'], str) or len(item['name']) > 160:
                raise ValueError('Invalid source review function name')
            function['name'] = item['name']
        if 'analyzer_findings' in item:
            function['analyzer_findings'] = analyzer_findings(item['analyzer_findings'], start, end)
        functions.append(function)
    findings = []
    for item in payload['findings']:
        file, line = source_path(item['file']), line_number(item['line'])
        confidence = score(item['confidence'], 1)
        if (file, line, confidence) not in flagged:
            raise ValueError('Source finding does not match a flagged function line')
        findings.append({'file': file, 'line': line, 'confidence': confidence, 'disposition': 'needs_review'})
    if flagged != {(item['file'], item['line'], item['confidence']) for item in findings}:
        raise ValueError('Missing flagged source finding')
    for item in payload['skipped_files']:
        file, reason = source_path(item['file']), item['reason']
        if file not in selected or not isinstance(reason, str):
            raise ValueError('Invalid skipped source file')
        skipped.append({'file': file, 'reason': reason[:240]})
    report = {'language': 'c-cpp', 'model': 'linevul', 'commit': commit, 'threshold': 0.5,
              'files': files, 'functions': functions, 'findings': findings, 'skipped_files': skipped}
    if 'other_findings' in payload:
        # Checker results outside every scored function, for example in a macro.
        items = payload['other_findings']
        checked = analyzer_findings(items, 1, 2**31 - 1)
        report['other_findings'] = [{'file': source_path(item['file']), **finding}
                                    for item, finding in zip(items, checked)]
        if any(item['file'] not in selected for item in report['other_findings']):
            raise ValueError('Invalid source analyzer file')
    return report


def import_run(github, run_id, commit):
    if type(run_id) is not int or run_id < 1:
        raise ValueError('Invalid workflow run ID')
    body = github.request(f'/actions/runs/{run_id}/artifacts', query={'name': ARTIFACT, 'per_page': 2})
    matches = [item for item in body['artifacts'] if item.get('name') == ARTIFACT and item.get('expired') is False]
    if len(matches) != 1:
        raise GitHubError('Expected one active GuardPolicy source review artifact.')
    artifact = matches[0]
    artifact_id, size = artifact['id'], artifact['size_in_bytes']
    if type(artifact_id) is not int or artifact_id < 1 or type(size) is not int or not 1 <= size <= LIMIT:
        raise GitHubError('GitHub returned invalid source review artifact metadata.')
    data = github.artifact_zip(artifact_id, LIMIT)
    digest = artifact.get('digest')
    if digest is not None and digest != 'sha256:' + sha256(data).hexdigest():
        raise GitHubError('Source review artifact digest mismatch.')
    try:
        return review_report(read_archive(data), commit)
    except (AttributeError, KeyError, OverflowError, RecursionError, TypeError, ValueError):
        raise ValueError('Invalid source review artifact or mismatched commit.') from None


def main():
    import argparse
    import sys

    from .github import GitHub

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('repository')
    parser.add_argument('run', type=int)
    parser.add_argument('commit')
    args = parser.parse_args()
    try:
        report = import_run(GitHub(args.repository), args.run, args.commit)
        result = {'report': report}
    except (GitHubError, ValueError) as error:
        result = {'error': str(error)}
    except (AttributeError, KeyError, TypeError, RecursionError):
        result = {'error': 'Invalid GitHub artifact listing.'}
    json.dump(result, sys.stdout, ensure_ascii=True, allow_nan=False, separators=(',', ':'))


if __name__ == '__main__':
    main()
