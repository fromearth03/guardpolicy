"""Fetch the pinned, unmodified PrimeVul splits used for this project."""
from pathlib import Path
import argparse
import hashlib
import json
import shutil
from urllib.request import urlopen

REVISION = '8e3e72a59eb8c60d809a3ebd6f5096a70d76b673'
SOURCE = 'https://huggingface.co/datasets/db-d2/primevul-codebert-embeddings/resolve/' + REVISION + '/raw/'
FILES = {
    'primevul_train_paired.jsonl': 52_560_540,
    'primevul_valid.jsonl': 63_564_497,
    'primevul_test.jsonl': 66_064_689,
}


def fetch(directory: Path):
    directory.mkdir(parents=True, exist_ok=True)
    provenance = {}
    for name, size in FILES.items():
        destination = directory / name
        if not destination.is_file() or destination.stat().st_size != size:
            print(f'Downloading {name} ({size:,} bytes)', flush=True)
            partial = destination.with_suffix('.partial')
            try:
                with urlopen(SOURCE + name, timeout=30) as source, partial.open('wb') as target:
                    shutil.copyfileobj(source, target, length=1024*1024)
                if partial.stat().st_size != size:
                    raise ValueError(f'{name} has an unexpected length')
                partial.replace(destination)
            finally:
                partial.unlink(missing_ok=True)
        with destination.open('rb') as stream:
            provenance[name] = {'url': SOURCE + name, 'sha256': hashlib.file_digest(stream, 'sha256').hexdigest()}
    (directory / 'provenance.json').write_text(json.dumps(provenance, indent=2), encoding='utf-8')


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('directory', type=Path)
    fetch(parser.parse_args().directory)
