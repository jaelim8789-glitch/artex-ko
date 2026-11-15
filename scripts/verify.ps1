# Local build/vet/test gate — mirrors .github/workflows/ci.yml's Go job.
# PowerShell 5.1 compatible: no `&&` (use `; if ($?) { }`), no ternary operator,
# no functions returning through the pipeline (a returned hashtable would make
# `if (-not $x)` take the wrong branch and report a false pass).
# Usage: powershell -ExecutionPolicy Bypass -File scripts\verify.ps1
$ErrorActionPreference = 'Continue'
$env:PYTHONIOENCODING = 'utf-8'

$root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
Set-Location $root

if (-not (Get-Command go -ErrorAction SilentlyContinue)) {
    Write-Host "go 가 PATH 에 없습니다. Go 1.26+ 설치 후 다시 실행하세요." -ForegroundColor Red
    exit 2
}
Write-Host ("go version: " + (go version))

$steps = @(
    @{ Name = 'go build ./...'; Cmd = 'go build ./...' },
    @{ Name = 'go vet ./...'; Cmd = 'go vet ./...' },
    @{ Name = 'go test ./agent/ ./db/ ./report/'; Cmd = 'go test ./agent/ ./db/ ./report/ -count=1' }
)

$results = @()
$failed = 0
foreach ($s in $steps) {
    Write-Host ""
    Write-Host ("==> " + $s.Name) -ForegroundColor Cyan
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    Invoke-Expression $s.Cmd
    $code = $LASTEXITCODE
    $sw.Stop()
    Write-Host ("    exit=" + $code) -ForegroundColor DarkGray
    if ($code -ne 0) { $failed = $failed + 1 }
    $label = 'PASS'
    if ($code -ne 0) { $label = 'FAIL' }
    $results = $results + [pscustomobject]@{
        Step    = $s.Name
        Exit    = $code
        Result  = $label
        Seconds = [math]::Round($sw.Elapsed.TotalSeconds, 1)
    }
}

Write-Host ""
Write-Host "===== summary =====" -ForegroundColor Cyan
$results | Format-Table -AutoSize | Out-String | Write-Host
if ($failed -eq 0) {
    Write-Host "ALL PASS" -ForegroundColor Green
    exit 0
}
Write-Host ("FAILED: " + $failed + " step(s)") -ForegroundColor Red
exit 1
