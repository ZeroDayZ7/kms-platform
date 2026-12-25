$ErrorActionPreference = 'Stop'
$runner = Join-Path $PSScriptRoot '..\runtime_tests.py'
$launcher = $null
$launcherArgs = @()
if (Get-Command py -CommandType Application -ErrorAction SilentlyContinue) {
    $launcher = (Get-Command py -CommandType Application).Source
    $launcherArgs = @('-3')
} elseif (Get-Command python3 -CommandType Application -ErrorAction SilentlyContinue) {
    $launcher = (Get-Command python3 -CommandType Application).Source
} elseif (Get-Command python -CommandType Application -ErrorAction SilentlyContinue) {
    $candidate = (Get-Command python -CommandType Application).Source
    $major = & $candidate -c 'import sys; print(sys.version_info.major)' 2>$null
    if ($LASTEXITCODE -eq 0 -and $major -eq '3') { $launcher = $candidate }
}
if ($null -eq $launcher) {
    Write-Error 'Python 3 is required (looked for py -3, python3, and Python 3 python).'
    exit 2
}
& $launcher @launcherArgs $runner invalid-input @args
if ($LASTEXITCODE -ne 0) {
    exit $LASTEXITCODE
}
exit 0
