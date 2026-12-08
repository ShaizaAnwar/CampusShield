# Run a dependency vulnerability audit and write a report.
# Requires: .venv\Scripts\python.exe -m pip install pip-audit
# Usage: powershell -ExecutionPolicy Bypass -File scripts\security\run_dependency_scan.ps1

$ErrorActionPreference = "Stop"
$repoRoot = Resolve-Path (Join-Path $PSScriptRoot "..\..")
$python = Join-Path $repoRoot ".venv\Scripts\python.exe"
if (-not (Test-Path $python)) {
    $python = "python"
}

$report = Join-Path $repoRoot "docs\security\pip_audit_report.json"
Write-Host "Running pip-audit with $python"
& $python -m pip_audit --format json --output $report
$exit = $LASTEXITCODE
if ($exit -ne 0) {
    $logger = Join-Path $PSScriptRoot "log_scan_result.py"
    & $python $logger DEPENDENCY_SCAN_FAILED --summary "Dependency audit reported vulnerable or unresolved packages."
}
Write-Host "pip-audit exit code: $exit"
Write-Host "JSON report: $report"
exit $exit
