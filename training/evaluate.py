"""CPU baseline for the LineVul replication dataset.

Uses the paper's bag-of-words baseline idea with logistic regression. Evaluation
uses held-out functions. The model is a review aid for code the operator owns.
"""
import argparse
import csv
import hashlib
import json
from pathlib import Path
import re
import sys


def records(path, stream):
    if path.suffix == '.jsonl':
        for line in stream:
            row = json.loads(line)
            yield row['func'], row['target']
    else:
        rows = csv.DictReader(stream)
        if not {'processed_func', 'target'} <= set(rows.fieldnames or []):
            raise ValueError(f'{path.name}: expected processed_func and target columns')
        for row in rows:
            yield row['processed_func'], row['target']


def read(path):
    with path.open(encoding='utf-8-sig', newline='') as stream:
        for code, label in records(path, stream):
            if isinstance(code, str) and code and str(label) in {'0', '1'}:
                normalized = re.sub(r'\s+', '', code)
                yield hashlib.sha256(normalized.encode()).hexdigest(), code, int(label)


def independent(path, seen):
    for fingerprint, code, label in read(path):
        if fingerprint not in seen:
            seen.add(fingerprint)
            yield code, label


def main():
    import numpy as np
    from sklearn.feature_extraction.text import CountVectorizer
    from sklearn.linear_model import LogisticRegression
    from sklearn.metrics import average_precision_score, confusion_matrix, precision_recall_fscore_support

    parser = argparse.ArgumentParser()
    parser.add_argument('--train', type=Path, required=True)
    parser.add_argument('--validation', type=Path)
    parser.add_argument('--test', type=Path, required=True)
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    csv.field_size_limit(min(sys.maxsize, 2**31-1))
    seen = set()
    train = list(independent(args.train, seen))
    validation = list(independent(args.validation, seen)) if args.validation else []
    test = list(independent(args.test, seen))
    if len({label for _, label in train}) != 2 or len({label for _, label in test}) != 2:
        raise ValueError('Both splits must contain both labels after deduplication')
    train_code, train_labels = zip(*train)
    test_code, test_labels = zip(*test)
    vectorizer = CountVectorizer(max_features=12000, binary=True, min_df=2, lowercase=False,
                                 token_pattern=r'[A-Za-z_]\w*|[^\w\s]')
    train_vectors = vectorizer.fit_transform(train_code)
    model = LogisticRegression(class_weight='balanced', max_iter=500, random_state=7)
    model.fit(train_vectors, train_labels)
    scores = model.predict_proba(vectorizer.transform(test_code))[:, 1]
    threshold = 0.5
    if args.validation:
        negatives = [code for code, label in validation if label == 0]
        if not negatives:
            raise ValueError('The validation split requires negative examples')
        negative_scores = model.predict_proba(vectorizer.transform(negatives))[:, 1]
        # Choose on validation negatives only, breaking ties conservatively.
        threshold = float(np.nextafter(np.quantile(negative_scores, 0.95, method='higher'), np.inf))
    predictions = scores >= threshold
    precision, recall, f1, _ = precision_recall_fscore_support(
        test_labels, predictions, average='binary', zero_division=0
    )
    args.out.mkdir(parents=True, exist_ok=True)
    metrics = {
        'model': 'binary bag of tokens with logistic regression',
        'train_split': args.train.name, 'test_split': args.test.name,
        'train_functions': len(train), 'heldout_functions': len(test),
        'precision': precision, 'recall': recall, 'f1': f1,
        'average_precision': average_precision_score(test_labels, scores),
        'confusion_matrix': confusion_matrix(test_labels, predictions, labels=[0, 1]).tolist(),
        'threshold': threshold,
        'validation_functions': len(validation),
        'validation_split': args.validation.name if args.validation else None,
    }
    (args.out / 'metrics.json').write_text(json.dumps(metrics, indent=2), encoding='utf-8')
    (args.out / 'weights.json').write_text(json.dumps({
        'tokens': vectorizer.get_feature_names_out().tolist(),
        'coefficients': model.coef_[0].tolist(), 'intercept': model.intercept_[0],
        'threshold': threshold,
    }), encoding='utf-8')
    with (args.out / 'predictions.csv').open('w', newline='', encoding='utf-8') as stream:
        writer = csv.writer(stream)
        writer.writerow(['label', 'score', 'prediction'])
        writer.writerows(zip(test_labels, scores, predictions.astype(int)))
    print(json.dumps(metrics, indent=2))


if __name__ == '__main__':
    main()
