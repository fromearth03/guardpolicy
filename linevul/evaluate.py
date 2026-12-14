"""Compare LineVul and the saved GuardPolicy baseline on the same PrimeVul sample."""
import argparse
import csv
import hashlib
import json
from pathlib import Path
import random
import time

from agent.controller import write_report
from training.evaluate import independent
from .model import BLOCK_SIZE, HERE, LineVul, THRESHOLD


SEED = 7331


def sha256(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def classification_metrics(labels, decisions):
    counts = [[0, 0], [0, 0]]
    for label, decision in zip(labels, decisions, strict=True):
        counts[label][decision] += 1
    (_, fp), (fn, tp) = counts
    return {
        'precision': tp / (tp + fp) if tp + fp else 0.0,
        'recall': tp / (tp + fn) if tp + fn else 0.0,
        'f1': 2 * tp / (2 * tp + fp + fn) if tp + fp + fn else 0.0,
        'confusion_matrix': counts,
    }


def load_sample(data, baseline, baseline_metrics):
    # Recreate the exact de-duplicated test order used to write predictions.csv.
    seen = set()
    for split in ('train_split', 'validation_split'):
        if filename := baseline_metrics[split]:
            for _ in independent(data / filename, seen):
                pass
    samples = []
    threshold = baseline_metrics['threshold']
    with (baseline / 'predictions.csv').open(encoding='utf-8', newline='') as stream:
        predictions = csv.DictReader(stream)
        test = independent(data / baseline_metrics['test_split'], seen)
        for number, ((code, label), prediction) in enumerate(zip(test, predictions, strict=True), 1):
            decision = int(prediction['prediction'])
            if label != int(prediction['label']) or decision != (float(prediction['score']) >= threshold):
                raise ValueError(f'Baseline predictions do not align at held-out row {number}')
            samples.append((number, code, label, decision))
    if len(samples) != baseline_metrics['heldout_functions']:
        raise ValueError('Baseline held-out count does not match the test split')
    labels = [label for _, _, label, _ in samples]
    decisions = [decision for _, _, _, decision in samples]
    if classification_metrics(labels, decisions)['confusion_matrix'] != baseline_metrics['confusion_matrix']:
        raise ValueError('Baseline confusion matrix does not match its published metrics')

    positives = [sample for sample in samples if sample[2] == 1]
    negatives = [sample for sample in samples if sample[2] == 0]
    matched = random.Random(SEED).sample(negatives, len(positives))
    return sorted(positives + matched)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--data', type=Path, required=True, help='directory containing the PrimeVul splits')
    parser.add_argument('--baseline', type=Path, required=True, help='directory containing metrics.json and predictions.csv')
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()

    metrics_path = args.baseline / 'metrics.json'
    baseline = json.loads(metrics_path.read_text(encoding='utf-8'))
    split_names = [baseline[key] for key in ('train_split', 'validation_split', 'test_split') if baseline[key]]
    split_hashes = {name: sha256(args.data / name) for name in split_names}
    pinned = json.loads((HERE.parent / 'docs/benchmark-provenance.json').read_text(encoding='utf-8'))
    if any(pinned[name]['sha256'] != digest for name, digest in split_hashes.items()):
        raise ValueError('PrimeVul splits must match the recorded benchmark provenance')
    samples = load_sample(args.data, args.baseline, baseline)
    rows, functions, labels, baseline_decisions = zip(*samples, strict=True)
    print(f'Scoring {len(rows)} functions ({sum(labels)} positive, {len(labels) - sum(labels)} negative)', flush=True)

    started = time.monotonic()
    model = LineVul()
    decisions = []
    for index, probability in enumerate(model.probabilities(functions), 1):
        decisions.append(probability > THRESHOLD)
        if index % 100 == 0 or index == len(rows):
            print(f'Scored {index}/{len(rows)} ({time.monotonic() - started:.0f}s elapsed)', flush=True)
    provenance = json.loads((HERE / 'provenance.json').read_text(encoding='utf-8'))
    report = {
        'dataset': 'PrimeVul',
        'split': baseline['test_split'],
        'split_sha256': split_hashes,
        'sample': {
            'method': 'All held-out positives and an equal seeded sample of held-out negatives after baseline deduplication',
            'seed': SEED,
            'heldout_functions': baseline['heldout_functions'],
            'functions': len(rows), 'positives': sum(labels), 'negatives': len(labels) - sum(labels),
            'heldout_row_indices_sha256': hashlib.sha256(','.join(map(str, rows)).encode()).hexdigest(),
        },
        'confusion_matrix_order': [['TN', 'FP'], ['FN', 'TP']],
        'linevul': {
            'trained_on': 'Big-Vul', 'threshold': THRESHOLD, 'threshold_comparison': '>',
            'checkpoint_sha256': provenance['checkpoint']['sha256'],
            'device': 'cpu', 'threads': 2, 'batch_size': 4, 'max_tokens': BLOCK_SIZE,
            'versions': model.versions, 'elapsed_seconds': round(time.monotonic() - started, 2),
            **classification_metrics(labels, decisions),
        },
        'baseline': {
            'model': baseline['model'], 'trained_on': 'PrimeVul',
            'threshold': baseline['threshold'], 'threshold_comparison': '>=',
            'metrics_sha256': sha256(metrics_path),
            'predictions_sha256': sha256(args.baseline / 'predictions.csv'),
            **classification_metrics(labels, baseline_decisions),
        },
    }
    write_report(args.out, report)


if __name__ == '__main__':
    main()
