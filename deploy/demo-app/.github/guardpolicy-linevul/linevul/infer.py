"""Write a GuardPolicy C/C++ source-review report using LineVul."""
import argparse
import json
from pathlib import Path
import re
from tempfile import NamedTemporaryFile

from .model import LineVul, THRESHOLD
from .source import project_files, project_functions


def build_report(functions, skipped_files, explain, top_k, *, include_source=False):
    scored, findings = [], []
    for function in functions:
        probability, lines, truncated = explain(function, top_k)
        if include_source:
            code = function.code.split('\n')
            lines = [{**item, 'text': code[item['line'] - function.start][:240]} for item in lines]
        scored.append({
            'file': function.file, 'start': function.start, 'end': function.end,
            'probability': probability, 'suspicious_lines': lines, 'truncated': truncated,
        })
        if include_source:
            declaration = function.code.split('{', 1)[0]
            name = re.search(r'([~\w]+(?:::[~\w]+)*)\s*\(', declaration)
            if name:
                scored[-1]['name'] = name[1][:160]
        if probability > THRESHOLD:
            findings.extend({'file': function.file, 'line': item['line'], 'confidence': probability}
                            for item in lines)
    return {
        'language': 'c-cpp', 'model': 'linevul', 'threshold': THRESHOLD,
        'functions': scored, 'findings': findings, 'skipped_files': skipped_files,
    }


def write_report(path, report):
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = None
    try:
        with NamedTemporaryFile(mode='w', encoding='utf-8', dir=path.parent, delete=False) as stream:
            temporary = Path(stream.name)
            json.dump(report, stream, ensure_ascii=True, allow_nan=False, separators=(',', ':'))
            stream.write('\n')
        temporary.replace(path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('project', type=Path)
    selection = parser.add_mutually_exclusive_group()
    selection.add_argument('--spans', type=Path, help='JSON array of file/start/end objects')
    selection.add_argument('--files', type=Path, help='NUL-separated project-relative files')
    parser.add_argument('--commit', help='Git commit SHA for an automatic source review')
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--top-k', type=int, default=5)
    args = parser.parse_args()
    if args.top_k < 1:
        parser.error('--top-k must be positive')
    try:
        root = args.project.resolve(strict=True)
        files = args.files.read_text(encoding='utf-8').split('\0') if args.files is not None else None
        if args.commit and not re.fullmatch(r'[0-9a-f]{40}', args.commit):
            raise ValueError('Expected a full Git commit SHA')
        selected = project_files(root, files) if files is not None or (args.commit and not args.spans) else None
        functions, skipped = project_functions(root, args.spans, files=selected)
        explain = LineVul(explain=True).explain if functions else None
        report = build_report(functions, skipped, explain, args.top_k, include_source=bool(args.commit))
        if args.commit:
            report.update(commit=args.commit, files=selected if selected is not None else
                          sorted({function.file for function in functions}))
        write_report(args.out, report)
    except (ImportError, KeyError, OSError, RuntimeError, TypeError, ValueError) as error:
        parser.exit(2, f'LineVul: {error}\n')


if __name__ == '__main__':
    main()
