"""LineVul source extraction and GuardPolicy JSON contract without model files."""
import json
from pathlib import Path
import tempfile
import unittest

from agent.controller import write_report
from agent.review import import_findings
from agent.review import SUPPORTED as REVIEW_EXTENSIONS
from linevul.infer import build_report
from linevul.model import rank_lines
from linevul.source import FunctionSpan, SUPPORTED, extract_functions, project_files, project_functions


class VendorTests(unittest.TestCase):
    def test_demo_workflow_vendors_only_the_current_inference_files(self):
        root = Path(__file__).resolve().parents[1]
        vendor = root / 'deploy/demo-app/.github/guardpolicy-linevul/linevul'
        names = {'infer.py', 'model.py', 'source.py', 'provenance.json'}
        self.assertEqual(names, {path.name for path in vendor.iterdir() if path.is_file()})
        for name in names:
            with self.subTest(name=name):
                self.assertEqual((root / 'linevul' / name).read_bytes(), (vendor / name).read_bytes())
        self.assertEqual(REVIEW_EXTENSIONS, SUPPORTED)


class ExtractorTests(unittest.TestCase):
    def test_extracts_multiline_c_with_nested_braces_and_literals(self):
        code = '''#define IGNORED \\
    }
int declaration(void);
/* { ignored comment */
static int
count(int n)
{
    const char *text = "}";
    // ignored closing brace }
    if (n) { return text[0]; }
    return '}';
}
int one(void) { return 1; } int two(void) { return 2; }
'''
        functions = extract_functions('source.c', code)
        self.assertEqual([(5, 12), (13, 13), (13, 13)], [(span.start, span.end) for span in functions])
        self.assertEqual('int one(void) { return 1; }', functions[1].code)
        self.assertEqual('int two(void) { return 2; }', functions[2].code)

    def test_extracts_cpp_methods_around_initializers_and_raw_literals(self):
        code = '''namespace sample {
struct Example {
public:
    auto value() const noexcept(true) -> int {
        auto text = R"tag(" and braces } {)tag";
        return 1'000;
    }
};
static int table[] = {1, 2};
const auto fn = [](int n) { return n; };
}
'''
        functions = extract_functions('example.hpp', code)
        self.assertEqual([(4, 7)], [(span.start, span.end) for span in functions])
        self.assertTrue(functions[0].code.startswith('auto value()'))

    def test_skips_files_with_unbalanced_braces_or_invalid_literals(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'good.cc').write_text('int f() { return 1; }\n')
            (root / 'bad.c').write_text('int f() {\n')
            (root / 'bad.h').write_text('/* missing terminator')
            (root / 'bad.cpp').write_text('int f() { return "missing terminator; }')
            (root / 'ignored.txt').write_text('int f() { return 1; }\n')
            functions, skipped = project_functions(root)
            self.assertEqual(['good.cc'], [span.file for span in functions])
            self.assertEqual(['bad.c', 'bad.cpp', 'bad.h'], [item['file'] for item in skipped])

    def test_explicit_spans_use_baseline_format_and_stay_inside_project(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            project = root / 'project'
            project.mkdir()
            (project / 'file.cpp').write_text('// header\nint f() { return 0; }\n')
            (root / 'outside.cpp').write_text('int f() { return 0; }\n')
            spans = root / 'spans.json'
            spans.write_text('[{"file":"file.cpp","start":2,"end":2}]')
            self.assertEqual(([FunctionSpan('file.cpp', 2, 2, 'int f() { return 0; }')], []),
                             project_functions(project, spans))
            spans.write_text('[{"file":"../outside.cpp","start":1,"end":1}]')
            with self.assertRaisesRegex(ValueError, 'inside the selected project'):
                project_functions(project, spans)

    def test_review_selects_changed_regular_sources(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name in ('native.cpp', 'unchanged.c', 'README.md'):
                (root / name).write_text('int f() { return 0; }')
            (root / 'link.c').symlink_to(root / 'unchanged.c')
            files = project_files(root, ['native.cpp', 'link.c', 'README.md', 'native.cpp'])
            self.assertEqual(['link.c', 'native.cpp'], files)
            functions, skipped = project_functions(root, files=files)
            self.assertEqual(['native.cpp'], [function.file for function in functions])
            self.assertEqual(['link.c'], [entry['file'] for entry in skipped])


class ReportTests(unittest.TestCase):
    def test_attention_rank_uses_physical_lines_and_ignores_special_tokens(self):
        code = 'one\n\n  two\nthree'
        ranked = rank_lines(code, 10, [(0, 0), (0, 3), (3, 5), (5, 7), (7, 10), (11, 16)],
                            [1, 0, 0, 0, 0, 0], [100.0, 1.0, 2.0, 0.5, 4.0, 1.0], 2)
        self.assertEqual([{'line': 12, 'score': 4.5}, {'line': 10, 'score': 3.0}], ranked)

    def test_per_function_report_imports_top_lines_only_over_threshold(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'source.c').write_text('int a(void) {\n return 1;\n}\nint b(void) { return 0; }\n')
            functions, skipped = project_functions(root)
            results = iter([(0.8, [{'line': 2, 'score': 4.0}, {'line': 1, 'score': 3.0}], True),
                            (0.5, [{'line': 4, 'score': 1.0}], False)])
            path = root / 'report.json'
            payload = build_report(functions, skipped, lambda span, top_k: next(results), 2)
            write_report(path, payload)
            self.assertEqual({'file': 'source.c', 'start': 4, 'end': 4, 'probability': 0.5,
                              'suspicious_lines': [{'line': 4, 'score': 1.0}], 'truncated': False},
                             json.loads(path.read_text())['functions'][1])
            self.assertTrue(payload['functions'][0]['truncated'])
            imported = import_findings(root, path)
            self.assertEqual('linevul', imported['model'])
            self.assertEqual([
                {'file': 'source.c', 'line': 2, 'confidence': 0.8, 'disposition': 'needs_review'},
                {'file': 'source.c', 'line': 1, 'confidence': 0.8, 'disposition': 'needs_review'},
            ], imported['findings'])

    def test_baseline_json_still_imports(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'source.c').write_text('int f(void) { return 0; }\n')
            path = root / 'baseline.json'
            write_report(path, {'language': 'c-cpp', 'model': 'guardpolicy-token-baseline',
                                'findings': [{'file': 'source.c', 'line': 1, 'confidence': 0.9}]})
            self.assertEqual('guardpolicy-token-baseline', import_findings(root, path)['model'])
