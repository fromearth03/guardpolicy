# LineVul CPU source review

GuardPolicy uses the authors' `12heads_linevul_model.bin` checkpoint for local C/C++
source review. The [provenance record](../linevul/provenance.json) contains the exact
download URL, byte count, and SHA-256. Inference verifies the weight file before
loading it. The setup also fetches the published CodeBERT configuration and tokenizer.
[LineVul replication package](https://github.com/awsm-research/LineVul/tree/9401ec6e60b762a9308645961268203244bee048#how-to-replicate-rq1)

## Setup and scan

Run these commands from the repository root on Linux with Python 3.12 and `curl` installed.

```bash
python3.12 -m venv linevul/.venv
mkdir -p linevul/.venv/tmp linevul/models/codebert-base
TMPDIR="$PWD/linevul/.venv/tmp" linevul/.venv/bin/python -m pip --no-cache-dir install \
  'torch==2.7.1+cpu' --index-url https://download.pytorch.org/whl/cpu
TMPDIR="$PWD/linevul/.venv/tmp" linevul/.venv/bin/python -m pip --no-cache-dir install \
  'transformers==4.57.6' 'tokenizers==0.22.2'

checkpoint=linevul/models/12heads_linevul_model.bin
curl -fL -C - -o "$checkpoint.part" \
  'https://drive.usercontent.google.com/download?id=1oodyQqRb9jEcvLMVVKILmu8qHyNwd-zH&export=download&confirm=t' \
  && mv "$checkpoint.part" "$checkpoint"
codebert=https://huggingface.co/microsoft/codebert-base/resolve/3b0952feddeffad0063f274080e3c23d75e7eb39
for file in config.json merges.txt special_tokens_map.json tokenizer_config.json vocab.json; do
  curl -fL "$codebert/$file" -o "linevul/models/codebert-base/$file" || break
done

python3 -m agent review-scan fixtures/cpp-demo --out data/linevul-demo.json
python3 -m agent scan fixtures/cpp-demo --source-report data/linevul-demo.json
```

The checkpoint is about 1 GB. Scans run offline with two PyTorch threads. The
extractor balances braces after masking comments, literals, and preprocessor directives.
It scans `.c`, `.cc`, `.cpp`, `.cxx`, `.h`, `.hh`, `.hpp`, and `.hxx` recursively.
The report lists unreadable files and files with unbalanced braces or unterminated literals.
Macro-generated definitions, constructor initializer lists, and complex declarators can be
missed. Pass `--spans spans.json` with a JSON array of project-relative `file`, `start`, and
`end` entries to select functions directly. Lines are inclusive and one-based.

Each function has a vulnerable-class probability and up to five ranked source lines
(`--top-k` changes the count). The first 510 CodeBERT tokens fit alongside the two
special tokens. Longer functions are marked `truncated`. Section 3.2 of the paper
specifies summing attention across all 12 encoder blocks. GuardPolicy sums each token's
incoming attention across heads and blocks, then groups by source line using token offsets.
Special tokens and blank lines are excluded from line rankings. The replication script's
localization code uses only the first block. GuardPolicy imports ranked lines as review
findings when the function probability exceeds 0.5. Attention scores are review hints.
[LineVul paper](https://doi.org/10.1145/3524842.3528452) · [Replication code](https://github.com/awsm-research/LineVul/blob/9401ec6e60b762a9308645961268203244bee048/linevul/linevul_main.py#L705-L724)

## PrimeVul comparison

The evaluation reproduced the baseline's deduplicated test order from the three pinned
PrimeVul splits. It used all 549 remaining positives and 549 negatives sampled with
seed `7331`. Both models used those same 1,098 functions and their existing thresholds.
The baseline used its saved predictions and its validation-selected threshold of
`0.8275133712369717`. The balanced sample changes the class prevalence, which affects
precision and F1. The run took 14 minutes 47 seconds on CPU with batches of four.
[Full metrics and sample provenance](linevul-metrics.json)

| Model | Precision | Recall | F1 | TN | FP | FN | TP |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| LineVul | 0.7881 | 0.2168 | 0.3400 | 517 | 32 | 430 | 119 |
| Token baseline | 0.7312 | 0.1239 | 0.2118 | 524 | 25 | 481 | 68 |

LineVul caught 51 more vulnerable functions and raised seven more false positives.
LineVul was trained on Big-Vul and reported an F1 of 0.91 there. A drop is expected
when transferring to the different PrimeVul benchmark.
[Published Big-Vul results](https://github.com/awsm-research/LineVul/tree/9401ec6e60b762a9308645961268203244bee048#results-of-rq1)

Reproduce the comparison with the pinned splits and saved baseline artifacts.

```bash
linevul/.venv/bin/python -m linevul.evaluate \
  --data ../guardpolicy/training/data --baseline ../guardpolicy/training/artifacts \
  --out docs/linevul-metrics.json
```

## C demo

These are the probabilities and ranked lines from the `review-scan` command above.
The unchecked copy on line 6 ranked third in its function. The model missed the
overflow at the 0.5 threshold and neither function produced a dashboard finding.
The `scan` command reports `incomplete` for the demo's dependency inventory and
still attaches the source-review report.
[Demo source](../fixtures/cpp-demo/copy.c)

| Function | Source lines | Vulnerable probability | Top lines in rank order |
| --- | --- | ---: | --- |
| `copy_unchecked` | 3-8 | 0.00010558812937233597 | 3, 7, 6, 5, 4 |
| `copy_checked` | 10-18 | 0.00006150725675979629 | 10, 13, 17, 16, 14 |
