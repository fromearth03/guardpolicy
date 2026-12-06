param(
    [string]$Train = "training\data\train.csv",
    [string]$Test = "training\data\test.csv",
    [string]$Output = "training\artifacts"
)
$ErrorActionPreference = "Stop"
Set-Location (Split-Path -Parent $PSScriptRoot)
if (!(Test-Path -LiteralPath $Train) -or !(Test-Path -LiteralPath $Test)) {
    throw "Download the benchmark CSV splits and put them under training\data. See training\README.md."
}
if (!(Test-Path "training\.venv\Scripts\python.exe")) {
    py -3.12 -m venv training\.venv
    if ($LASTEXITCODE -ne 0) { throw "Python 3.12 environment setup failed" }
}
$Python = "training\.venv\Scripts\python.exe"
& $Python -m pip install -r training\requirements.txt
if ($LASTEXITCODE -ne 0) { throw "Training dependency installation failed" }
& $Python training\evaluate.py --train $Train --test $Test --out $Output
if ($LASTEXITCODE -ne 0) { throw "Model training failed" }
& $Python -m pip freeze | Out-File -Encoding utf8 (Join-Path $Output "environment.txt")
