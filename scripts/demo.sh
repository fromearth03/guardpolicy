#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
bash scripts/build-core.sh
python3 -m agent scan fixtures/baseline
python3 -m agent scan fixtures/partial --output data/partial.json
python3 -m agent scan fixtures/candidate --output data/candidate.json --gate
store=$(mktemp -d "$PWD/data/demo-release.XXXXXXXX")
mkdir "$store/versions"
for release in baseline partial candidate; do
  cp -R "fixtures/$release" "$store/versions/"
done
ln -s versions/baseline "$store/active"
python3 - "$PWD/fixtures/check_release.py" "$store/checks.json" <<'PY'
from pathlib import Path
import json
import sys
command = [sys.executable, sys.argv[1]]
Path(sys.argv[2]).write_text(json.dumps({'test': command, 'health': command}))
PY
run_candidate() {
  local name=$1 expected=$2 result=0
  python3 -m agent promote "$store" "$name" --checks "$store/checks.json" > "$store/$expected.txt" || result=$?
  python3 - "$store/release-result.json" "$expected" "$result" <<'PY'
from pathlib import Path
import json
import sys
report = json.loads(Path(sys.argv[1]).read_text())
assert report['status'] == sys.argv[2], report
assert int(sys.argv[3]) == (0 if sys.argv[2] == 'promoted' else 1)
print(f"{report['status']}: active release is {report['active']}")
PY
}
run_candidate partial blocked
touch "$store/versions/candidate/fail-health"
run_candidate candidate rolled_back
rm "$store/versions/candidate/fail-health"
run_candidate candidate promoted
printf 'Release evidence: %s\n' "$store"
