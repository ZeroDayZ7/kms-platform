$ErrorActionPreference = 'Stop'
$runner = Join-Path $PSScriptRoot '..\runtime_tests.py'
if (Get-Command py -ErrorAction SilentlyContinue) {
    & py -3 $runner invalid-input @args
} elseif (Get-Command python -ErrorAction SilentlyContinue) {
    & python $runner invalid-input @args
} else {
    Write-Error 'Python 3 is required for the shared runtime test implementation.'
    exit 2
}
exit $LASTEXITCODE
