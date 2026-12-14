import json
import shutil
import subprocess
import unittest
from pathlib import Path


APP = Path(__file__).parents[1] / 'web' / 'app.js'
CHECK = r'''
const source = require('fs').readFileSync(process.argv[1], 'utf8');
const code = source.slice(source.indexOf('const RETRY_DELAYS'), source.indexOf('async function loadEvidence'));
const replies = {
  fine: ['ok'], dropped: ['drop', 'ok'], cut: ['cut', 'ok'], dead: ['drop', 'drop', 'drop', 'ok'],
  error: ['502', 'ok'], slow: ['timeout', 'ok'],
};
const reply = kind => {
  if (kind === 'drop') throw new TypeError('Failed to fetch');
  if (kind === 'timeout') throw new DOMException('Timed out', 'TimeoutError');
  return {ok: kind !== '502', text: async () => { if (kind === 'cut') throw new TypeError('network error'); return 'data'; }};
};
(async () => {
  const results = {};
  for (const [name, kinds] of Object.entries(replies)) {
    let requests = 0;
    const load = new Function('fetch', 'setTimeout', code + 'return fetchEvidence;')(
      async () => reply(kinds[requests++]), done => done());
    results[name] = [await load('/api/report').catch(() => 'failed'), requests];
  }
  console.log(JSON.stringify(results));
})();
'''


@unittest.skipUnless(shutil.which('node'), 'Node.js is not installed')
class DashboardRetryTest(unittest.TestCase):
    def test_only_a_dropped_connection_is_tried_again(self):
        result = subprocess.run(['node', '-e', CHECK, str(APP)], capture_output=True, text=True, timeout=30)
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertEqual({
            'fine': ['data', 1], 'dropped': ['data', 2], 'cut': ['data', 2], 'dead': ['failed', 3],
            'error': ['failed', 1], 'slow': ['failed', 1],
        }, json.loads(result.stdout))


if __name__ == '__main__':
    unittest.main()
