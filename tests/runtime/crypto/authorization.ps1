$ErrorActionPreference = 'Stop'
$runner = Join-Path $PSScriptRoot '..\runtime_tests.py'
if (Get-Command py -ErrorAction SilentlyContinue) {
    & py -3 $runner authorization @args
} elseif (Get-Command python -ErrorAction SilentlyContinue) {
    & python $runner authorization @args
} else {
    Write-Error 'Python 3 is required for the shared runtime test implementation.'
    exit 2
}
exit $LASTEXITCODE
