"""Exercise the demo release store with a health failure after activation."""
from pathlib import Path
import json
import os

release = Path(os.environ['GUARDPOLICY_RELEASE'])
phase = os.environ['GUARDPOLICY_PHASE']
inventory = json.loads((release / 'bom.json').read_text())
if inventory.get('bomFormat') != 'CycloneDX' or len(inventory.get('components', [])) != 2:
    raise SystemExit(1)
if phase == 'active' and (release / 'fail-health').exists():
    raise SystemExit(1)
print(f'Demo {phase} check passed for {release.resolve().name}')
