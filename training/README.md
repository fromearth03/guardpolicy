# C/C++ source review experiment

The [LineVul paper and replication package](https://github.com/awsm-research/LineVul)
include a bag-of-words baseline. Our baseline uses binary token counts and logistic
regression. It trains on the paired training split of [PrimeVul](https://github.com/DLVulDet/PrimeVul)
and evaluates on its full held-out test split. The loader also accepts the LineVul CSV
schema. The default PrimeVul downloads are about 182 MB combined. The original LineVul
train and test CSV files are about 9.8 GB combined.

The downloader pins the [benchmark mirror revision](https://huggingface.co/datasets/db-d2/primevul-codebert-embeddings/tree/8e3e72a59eb8c60d809a3ebd6f5096a70d76b673/raw)
and records file hashes. The evaluator removes exact normalized duplicates within and
across the supplied splits. The default run chooses a threshold using the validation split, targeting at most
5% false positives on validation negatives, then measures it on the held-out test
split. Precision,
recall, F1, average precision and the confusion matrix are saved. This experiment
uses a different classifier and benchmark from the original LineVul transformer.

From the repository root on Windows, with Python 3.12 installed, run:

```powershell
powershell -NoProfile -File training\run.ps1
```

Return the entire `training/artifacts` folder. It contains the weights, metrics,
predictions and Python dependency versions. Keep `training/data/provenance.json`
with the results. This baseline requires a CPU. See the [LineVul CPU experiment](../docs/linevul.md)
for inference with the released transformer and the matched PrimeVul comparison.

To review owned C/C++ functions, create a JSON array with `file` (project-relative
path), `start` and `end` (inclusive, one-based) for each function to score.

```powershell
training\.venv\Scripts\python.exe training\predict.py --weights training\artifacts\weights.json --project C:\path\to\project --spans spans.json --out source-review.json
```

Each reported line is a token contribution hint within the function. Verify the
findings during code review. Model scores have a different meaning from EPSS.
