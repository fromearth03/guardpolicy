"""Write a GuardPolicy C/C++ source-review report using LineVul."""
import argparse
from pathlib import Path

from agent.controller import write_report
from .model import LineVul, THRESHOLD
from .source import project_functions


def build_report(functions, skipped_files, explain, top_k):
    scored, findings = [], []
    for function in functions:
        probability, lines, truncated = explain(function, top_k)
        scored.append({
            'file': function.file, 'start': function.start, 'end': function.end,
            'probability': probability, 'suspicious_lines': lines, 'truncated': truncated,
        })
        if probability > THRESHOLD:
            findings.extend({'file': function.file, 'line': item['line'], 'confidence': probability}
                            for item in lines)
    return {
        'language': 'c-cpp', 'model': 'linevul', 'threshold': THRESHOLD,
        'functions': scored, 'findings': findings, 'skipped_files': skipped_files,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('project', type=Path)
    parser.add_argument('--spans', type=Path, help='JSON array of file/start/end objects')
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--top-k', type=int, default=5)
    args = parser.parse_args()
    if args.top_k < 1:
        parser.error('--top-k must be positive')
    try:
        functions, skipped = project_functions(args.project, args.spans)
        explain = LineVul(explain=True).explain if functions else None
        report = build_report(functions, skipped, explain, args.top_k)
        write_report(args.out, report)
    except (ImportError, KeyError, OSError, RuntimeError, TypeError, ValueError) as error:
        parser.exit(2, f'LineVul: {error}\n')


if __name__ == '__main__':
    main()
