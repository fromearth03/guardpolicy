# C/C++ model experiment

The [LineVul replication package](https://github.com/awsm-research/LineVul) documents the
published C/C++ benchmark and releases its transformer weights. Its training instructions
recommend a GPU with at least 8 GB VRAM. The exact Windows hardware and an elapsed-time
budget are needed before deciding whether to attempt transformer training.

The first experiment here trains a lightweight bag-of-tokens classifier on the paper's
dataset. The paper also evaluates a bag-of-words baseline. This implementation substitutes
logistic regression for the paper's random forest and removes exact normalized duplicates
across train and test. It does not reproduce the transformer or its line localization.
Threshold 0.5 is fixed before viewing test results. Near duplicates and project overlap
remain possible, so these are benchmark results only.

In PowerShell with Python 3.12 installed, create a project-local environment and run the
experiment using the train and test CSVs from the replication package.

```powershell
powershell -NoProfile -File training\run.ps1
```

Return `training/artifacts/metrics.json`, `weights.json`, `predictions.csv`, and `environment.txt`.
The experiment runs on CPU. A separate GPU run can evaluate the original published
checkpoint once hardware, available time and compatible dependencies are confirmed.

To review owned C/C++ functions, create a JSON array with `file` (project-relative
path), `start` and `end` (inclusive, one-based) for each function to score.

```powershell
training\.venv\Scripts\python.exe training\predict.py --weights training\artifacts\weights.json --project C:\path\to\project --spans spans.json --out source-review.json
```

Each reported line is a token contribution hint within the function. Verify the
findings during code review. Model scores have a different meaning from EPSS.
