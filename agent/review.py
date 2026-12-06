"""Pluggable model outputs for defensive source review."""
from collections.abc import Mapping
from pathlib import Path
import json
import math
import os
import subprocess

SUPPORTED = {'.c', '.cc', '.cpp', '.cxx', '.h', '.hh', '.hpp', '.hxx'}


def run_linevul(project: Path, out: Path, spans: Path | None, top_k: int) -> int:
    root = Path(__file__).resolve().parents[1]
    executable = root / 'linevul' / '.venv' / ('Scripts/python.exe' if os.name == 'nt' else 'bin/python')
    if not executable.is_file():
        raise ValueError('Set up the LineVul virtual environment in docs/linevul.md')
    command = [str(executable), '-m', 'linevul.infer', str(project.absolute()),
               '--out', str(out.absolute()), '--top-k', str(top_k)]
    if spans is not None:
        command.extend(['--spans', str(spans.absolute())])
    return subprocess.run(command, cwd=root, check=False).returncode


def import_findings(project: Path, report: Path) -> dict:
    payload = json.loads(report.read_text())
    if payload.get('language') != 'c-cpp' or not isinstance(payload.get('model'), str):
        raise ValueError('Expected a named C/C++ review model')
    project = project.resolve(strict=True)
    checked = []
    for item in payload['findings']:
        if not isinstance(item, Mapping):
            raise ValueError('Invalid model finding')
        relative = Path(item['file'])
        source = (project / relative).resolve()
        if relative.is_absolute() or not source.is_relative_to(project) or source.suffix.lower() not in SUPPORTED:
            raise ValueError('Review finding points outside supported project files')
        confidence = item['confidence']
        line = item['line']
        if type(line) is not int or line < 1 or not isinstance(confidence, (int, float)):
            raise ValueError('Invalid source line or confidence')
        if not math.isfinite(confidence) or not 0 <= confidence <= 1:
            raise ValueError('Invalid model confidence')
        with source.open(encoding='utf-8') as stream:
            if not any(n == line for n, _ in enumerate(stream, 1)):
                raise ValueError('Review finding points beyond the end of the file')
        checked.append({
            'file': str(relative), 'line': line, 'confidence': confidence,
            'disposition': 'needs_review',
        })
    return {'language': payload['language'], 'model': payload['model'], 'findings': checked}
