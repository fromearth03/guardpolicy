"""Score explicitly selected, owned C/C++ function spans for source review."""
import argparse
import json
import math
from pathlib import Path
import re

TOKEN = re.compile(r'[A-Za-z_]\w*|[^\w\s]')
SUFFIXES = {'.c', '.cc', '.cpp', '.cxx', '.h', '.hh', '.hpp', '.hxx'}


def score(lines, weights, bias):
    token_sets = [set(TOKEN.findall(line)) for line in lines]
    tokens = set().union(*token_sets)
    logit = bias + sum(weights.get(token, 0) for token in tokens)
    confidence = 1 / (1 + math.exp(-max(-100, min(100, logit))))
    # Token contribution is a review hint for the function-level model.
    focus = max(range(len(lines)), key=lambda i: sum(max(0, weights.get(token, 0)) for token in token_sets[i]))
    return confidence, focus


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--weights', type=Path, required=True)
    parser.add_argument('--project', type=Path, required=True)
    parser.add_argument('--spans', type=Path, required=True, help='JSON array of file/start/end objects')
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    artifact = json.loads(args.weights.read_text())
    weights = dict(zip(artifact['tokens'], artifact['coefficients'], strict=True))
    root = args.project.resolve(strict=True)
    findings = []
    for item in json.loads(args.spans.read_text()):
        relative = Path(item['file'])
        source = (root / relative).resolve(strict=True)
        if relative.is_absolute() or not source.is_relative_to(root) or source.suffix.lower() not in SUFFIXES:
            raise ValueError('Expected a C/C++ source file inside the selected project')
        lines = source.read_text(encoding='utf-8').splitlines()
        start, end = item['start'], item['end']
        if not 1 <= start <= end <= len(lines):
            raise ValueError('Invalid function span')
        probability, offset = score(lines[start-1:end], weights, artifact['intercept'])
        if probability >= artifact.get('threshold', 0.5):
            findings.append({'file': relative.as_posix(), 'line': start + offset, 'confidence': probability})
    result = {'language': 'c-cpp', 'model': 'guardpolicy-token-baseline', 'findings': findings}
    args.out.write_text(json.dumps(result, indent=2), encoding='utf-8')


if __name__ == '__main__':
    main()
