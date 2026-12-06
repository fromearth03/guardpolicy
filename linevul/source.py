"""Extract ordinary C/C++ definitions by balancing braces in masked source."""
from bisect import bisect_right
from dataclasses import dataclass
import json
from pathlib import Path
import re

SUPPORTED = {'.c', '.cc', '.cpp', '.cxx', '.h', '.hh', '.hpp', '.hxx'}
LINE_COMMENT = r'//(?:\\\n|[^\n])*'
BLOCK_COMMENT = r'/\*(?:[^*]|\*(?!/))*\*/'
RAW_STRING = r'\b(?:u8|u|U|L)?R"(?P<delimiter>[^\s()\\]{0,16})\([\s\S]*?\)(?P=delimiter)"'
MACRO_RAW_STRING = RAW_STRING.replace('delimiter', 'macro_delimiter')
QUOTED = r'''"(?:\\[\s\S]|[^"\\\n])*"|'(?:\\[\s\S]|[^'\\\n])*' '''
DIRECTIVE = (
    rf'^(?:[ \t]|{BLOCK_COMMENT})*(?:\#|%:)'
    rf'(?:\\\n|{LINE_COMMENT}|{BLOCK_COMMENT}|{MACRO_RAW_STRING}|{QUOTED}|[^\n])*'
)
LEXEMES = re.compile(
    rf'(?P<noncode>{DIRECTIVE}|{LINE_COMMENT}|{BLOCK_COMMENT})|{RAW_STRING}|{QUOTED}'
    r"|\b\d[\w.]*(?:'[\w.]+)*|(?P<unterminated>/\*|\b(?:u8|u|U|L)?R\"|[\"'])",
    re.MULTILINE | re.VERBOSE,
)
MASK = re.compile(r'[^\n]')
BOUNDARY = re.compile(r'[{};]')
ACCESS = re.compile(r'(?:public|protected|private)\s*:(?!:)\s*')
FUNCTION_NAME = re.compile(r'\b[A-Za-z_]\w*\s*$')
NON_FUNCTIONS = {'alignas', 'catch', 'decltype', 'for', 'if', 'noexcept', 'requires', 'sizeof', 'switch', 'while'}
QUALIFIERS = re.compile(
    r'(?:\s*(?:const\b|volatile\b|noexcept\b(?:\s*\([^()]*\))?|override\b|final\b|&))*'
    r'(?:\s*->\s*[\w:\s<>,*&]+)?\s*'
)


@dataclass(frozen=True)
class FunctionSpan:
    file: str
    start: int
    end: int
    code: str


def mask_noncode(code):
    """Mask comments and directives while keeping code, line breaks, and offsets."""
    return LEXEMES.sub(
        lambda token: MASK.sub(' ', token[0]) if token['noncode'] else token[0], code,
    )


def _mask_lexeme(match):
    if match['unterminated']:
        raise ValueError('unterminated comment or literal')
    if match[0][0].isdigit():
        return match[0]  # C++ digit separators are part of numeric literals.
    return MASK.sub(' ', match[0])


def _is_function(header):
    depth = 0
    opening = None
    for match in re.finditer(r'[()]', header):
        if match[0] == '(':
            if depth == 0:
                opening = match.start()
            depth += 1
        elif depth == 0:
            return False
        else:
            depth -= 1
            if depth == 0:
                prefix = header[:opening].rstrip()
                name = FUNCTION_NAME.search(prefix)
                if (name and name[0] not in NON_FUNCTIONS and '=' not in prefix
                        and QUALIFIERS.fullmatch(header[match.end():])):
                    return True
    return False


def extract_functions(file: str, code: str) -> list[FunctionSpan]:
    """Return complete spans, or reject a file with unbalanced lexical structure."""
    masked = LEXEMES.sub(_mask_lexeme, code)
    newlines = [match.start() for match in re.finditer('\n', code)]
    spans = []
    depth = 0
    boundary = 0
    function_depth = None
    start = None
    for match in BOUNDARY.finditer(masked):
        position = match.start()
        if match[0] == '{':
            depth += 1
            if function_depth is None:
                header = masked[boundary:position]
                trimmed = header.lstrip()
                offset = len(header) - len(trimmed)
                access = ACCESS.match(trimmed)
                if access:
                    offset += access.end()
                    trimmed = trimmed[access.end():]
                if _is_function(trimmed):
                    function_depth = depth
                    start = boundary + offset
        elif match[0] == '}':
            if depth == 0:
                raise ValueError('unbalanced braces')
            if function_depth == depth:
                spans.append(FunctionSpan(
                    file, bisect_right(newlines, start) + 1,
                    bisect_right(newlines, position) + 1, code[start:match.end()],
                ))
                function_depth = None
            depth -= 1
        boundary = match.end()
    if depth:
        raise ValueError('unbalanced braces')
    return spans


def project_functions(project: Path, spans: Path | None = None, *, files=None):
    root = project.resolve(strict=True)
    if not root.is_dir():
        raise ValueError('Expected a C/C++ project directory')
    functions, skipped = [], []
    if spans is not None:
        items = json.loads(spans.read_text(encoding='utf-8'))
        if not isinstance(items, list):
            raise ValueError('Expected a JSON array of file/start/end spans')
        for item in items:
            if not isinstance(item, dict):
                raise ValueError('Expected a file/start/end span object')
            relative = Path(item['file'])
            source = (root / relative).resolve()
            if (relative.is_absolute() or not source.is_relative_to(root)
                    or source.suffix.lower() not in SUPPORTED or not source.is_file()):
                raise ValueError('Expected a C/C++ source file inside the selected project')
            lines = source.read_text(encoding='utf-8').split('\n')
            if lines[-1] == '':
                lines.pop()
            start, end = item['start'], item['end']
            if type(start) is not int or type(end) is not int or not 1 <= start <= end <= len(lines):
                raise ValueError(f'Invalid function span in {relative.as_posix()}')
            functions.append(FunctionSpan(relative.as_posix(), start, end, '\n'.join(lines[start - 1:end])))
        return functions, skipped

    for relative in project_files(root, files):
        source = root / relative
        try:
            if source.resolve() != source or not source.is_file():
                raise ValueError('Expected a regular source file without symlinks')
            functions.extend(extract_functions(relative, source.read_text(encoding='utf-8')))
        except (OSError, ValueError) as error:
            skipped.append({'file': relative, 'reason': str(error)})
    return functions, skipped


def project_files(root, files=None):
    if files is None:
        files = (path.relative_to(root).as_posix() for path in root.rglob('*')
                 if not path.is_symlink() and path.is_file())
    selected = set()
    for filename in files:
        path = Path(filename)
        if path.suffix.lower() not in SUPPORTED:
            continue
        if path.is_absolute() or '..' in path.parts or path.as_posix() != filename:
            raise ValueError('Expected a project-relative source path')
        selected.add(filename)
    return sorted(selected)
