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
The ranking excludes special tokens and lines containing only whitespace, comments,
preprocessor directives, or punctuation. Lines with code and an inline comment stay
eligible. The replication script's localization code uses only the first block.
GuardPolicy imports ranked lines as review findings when the function probability
exceeds 0.5. Attention scores are review hints.
[LineVul paper](https://doi.org/10.1145/3524842.3528452) · [Replication code](https://github.com/awsm-research/LineVul/blob/9401ec6e60b762a9308645961268203244bee048/linevul/linevul_main.py#L705-L724)

## Automatic reviews on GitHub Actions

The demo app's **GuardPolicy LineVul** workflow scores C/C++ files changed by a
push to `main` or a pull request. A manual dispatch scores all tracked C/C++
files. The workflow builds and tests the C cart helper with GCC, downloads and
caches the official checkpoint by SHA-256, and checks its digest on each run.
The runner installs a CPU-only PyTorch wheel and uses the pinned CodeBERT
tokenizer revision. The standalone app vendors the inference and analyzer files under
`.github/guardpolicy-linevul/`. Update those copies along with the original
files, as checked by the Python test suite.

The artifact `guardpolicy-source-review` contains `source-review.json`. It
uses the existing report fields and adds the commit SHA, selected files,
function names where available, the text of ranked lines, and `analyzer_findings`
for each function. Each analyzer finding includes `tool`, `rule_id`, `line`,
`severity`, and `message`. The agent
receives `workflow_run` for the configured repository, verifies its HMAC
signature, and queues completed successful runs of **GuardPolicy LineVul**.
The worker lists the run's artifacts with an Actions read token, follows the
signed download redirect without the token, and reads one ZIP entry in memory.
The compressed download and expanded JSON each have a 512 KiB limit. The
importer binds the report to the signed commit SHA and validates files,
probabilities, ranked lines, and analyzer findings before passing the evidence
to the policy. Earlier reports still import with zero analyzer findings.

The job installs cppcheck 2.13.0 from Ubuntu 24.04 apt package
`2.13.0-2ubuntu3` and flawfinder 2.0.20 from pip. Both run on the same
selected C/C++ paths as LineVul. cppcheck enables warning and portability
checks, honors inline suppressions, and emits XML. flawfinder emits CSV
at risk level 2 and above. The workflow matches each diagnostic's primary
file and line to inclusive function spans. The step summary reports how
many analyzer findings matched a scored function and how many scored
functions at the review threshold had analyzer evidence.

The maximum probability is `source_score`. Rule 11 records `alert` for
the review lead at 0.5 or higher. `source_corroborated` counts analyzer
findings inside functions that individually score at least 0.5. Rule 12
records `urgent_review` when at least one finding meets that condition.
`source_checker_findings` counts all analyzer findings, including those outside every
function. Rule 19 records `manual_review` when there is one and the highest score is below 0.5.
The report continues to emit top-level ranked-line findings for probabilities
strictly above 0.5, following the existing LineVul convention. The agent
records a `SOURCE_REVIEW` decision with the run ID, commit, scores, ranked
lines, analyzer findings, matched rules, and commands.
Successful imports are deduplicated by repository and workflow run ID using
the retained decision logs. The dashboard shows the latest successful import,
including its recorded time, reviewed files, highlighted lines, and
individual analyzer findings. Each function shows a **Corroborated** badge
when the model and an analyzer agree, **Checker only** when only an analyzer reports it,
or **Model only** otherwise.

See the [deployment steps](../deploy/README.md#demonstrate-automatic-cc-review)
and [measured C baseline](../deploy/demo-app/native-demo/README.md).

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

## Limitations

Ding et al. (2024) evaluated textually similar vulnerable and patched function
pairs in PrimeVul. Code models often assigned the same label to both versions.
StarCoder2 correctly labeled both versions in 2.30% of pairs. Our LineVul
measurement for CVE-2021-37652 scored the vulnerable function at 0.9994 and
the fixed function at 0.9993. Both scores would alert the review lead.
[Ding et al., Vulnerability Detection with Code Language Models: How Far Are We?](https://arxiv.org/abs/2403.18624v2)

Corroboration prioritizes functions where a static analyzer also reports a
diagnostic. Matching by file and line range can associate a diagnostic
about a different issue in the same function. A reviewer still needs to
verify each finding and determine whether the code is vulnerable.

## C demo

These are the original probabilities and ranked lines from the `review-scan`
command above, recorded before the line eligibility filter.
The unchecked copy on line 6 ranked third in its function. The model missed the
overflow at the 0.5 threshold and neither function produced a dashboard finding.
The `scan` command reports `incomplete` for the demo's dependency inventory and
still attaches the source-review report.
[Demo source](../fixtures/cpp-demo/copy.c)

| Function | Source lines | Vulnerable probability | Top lines in rank order |
| --- | --- | ---: | --- |
| `copy_unchecked` | 3-8 | 0.00010558812937233597 | 3, 7, 6, 5, 4 |
| `copy_checked` | 10-18 | 0.00006150725675979629 | 10, 13, 17, 16, 14 |
