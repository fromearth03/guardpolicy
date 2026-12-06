param(
    [string]$Train = "training\data\primevul_train_paired.jsonl",
    [string]$Validation = "training\data\primevul_valid.jsonl",
    [string]$Test = "training\data\primevul_test.jsonl",
    [string]$Output = "training\artifacts"
)
$ErrorActionPreference = "Stop"
Set-Location (Split-Path -Parent $PSScriptRoot)
if (!(Test-Path "training\.venv\Scripts\python.exe")) {
    py -3.12 -m venv training\.venv
    if ($LASTEXITCODE -ne 0) { throw "Python 3.12 environment setup failed" }
}
$Python = "training\.venv\Scripts\python.exe"
if (!(Test-Path -LiteralPath $Train) -or !(Test-Path -LiteralPath $Test) -or !(Test-Path -LiteralPath $Validation)) {
    & $Python training\fetch_benchmark.py training\data
    if ($LASTEXITCODE -ne 0) { throw "Benchmark download failed" }
}
$env:OPENBLAS_NUM_THREADS = "1"
& $Python -m pip install -r training\requirements.txt
if ($LASTEXITCODE -ne 0) { throw "Training dependency installation failed" }
& $Python training\evaluate.py --train $Train --validation $Validation --test $Test --out $Output
if ($LASTEXITCODE -ne 0) { throw "Model training failed" }
& $Python -m pip freeze | Out-File -Encoding utf8 (Join-Path $Output "environment.txt")
