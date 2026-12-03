# check.ps1 - safe verification for RRSpoof.
# Runs only read-only actions and dry runs. Nothing on the machine is changed.
# Usage: powershell -ExecutionPolicy Bypass -File .\check.ps1
#        (or: .\check.ps1 from a PowerShell prompt in this folder)

$ErrorActionPreference = 'Continue'
$exe = Join-Path $PSScriptRoot 'RRSpoof.exe'
$pass = 0
$fail = 0

function Check($name, $mustMatch, $mustNotMatch, [scriptblock]$run, $wantExit) {
    $out = (& $run 2>&1 | Out-String)
    $code = $LASTEXITCODE
    $ok = $true
    if ($mustMatch -and $out -notmatch $mustMatch) { $ok = $false }
    if ($mustNotMatch -and $out -match $mustNotMatch) { $ok = $false }
    if ($null -ne $wantExit -and $code -ne $wantExit) { $ok = $false }
    if ($ok) {
        Write-Host ("[ OK ] {0}" -f $name) -ForegroundColor Green
        $script:pass++
    } else {
        Write-Host ("[FAIL] {0}  (exit {1})" -f $name, $code) -ForegroundColor Red
        $out.TrimEnd() -split "`r?`n" | ForEach-Object { Write-Host ("       " + $_) }
        $script:fail++
    }
}

if (-not (Test-Path $exe)) {
    Write-Host "[FAIL] RRSpoof.exe not found - run build.bat first" -ForegroundColor Red
    exit 1
}

Write-Host "RRSpoof safe check - read-only and dry runs only" -ForegroundColor Cyan
Write-Host ("binary: {0}" -f $exe)
Write-Host ""

Check 'selftest' 'selftest: PASS' $null { & $exe selftest } 0
Check 'help lists --no-driver and --driver' '--no-driver' $null { & $exe --help } 0
Check 'status is readable' 'admin:' $null { & $exe status } 0

Check 'apply --no-driver drops disk/firmware/tpm' 'disk=0 firmware=0.*tpm=0' 'disk=0 firmware=0.*tpm=1' {
    & $exe apply --no-driver --dry-run
} 0
Check 'no-driver warning is emitted' '--no-driver drops the disk' $null {
    & $exe apply --no-driver --dry-run
} 0
Check '--no-driver overrides --driver' '--no-driver overrides --driver' $null {
    & $exe apply --no-driver --driver --dry-run
} 0
Check 'cycle --dry-run writes nothing' 'cycle: dry run - nothing is written' $null {
    & $exe cycle --dry-run
} 0
Check 'restore --dry-run leaves journals alone' 'left untouched' 'restore: done' {
    & $exe restore --dry-run
} 0
Check 'preflight reports forced driver separately' '--driver was requested' $null {
    & $exe preflight --driver --no-disk --no-firmware --no-tpm
} $null

# A dry run must not touch the live MachineGuid.
$guidPath = 'HKLM:\SOFTWARE\Microsoft\Cryptography'
$before = $null
try { $before = (Get-ItemProperty -Path $guidPath -Name MachineGuid -ErrorAction Stop).MachineGuid } catch { }
if ($before) {
    $null = & $exe apply --dry-run 2>&1
    try { $after = (Get-ItemProperty -Path $guidPath -Name MachineGuid -ErrorAction Stop).MachineGuid } catch { $after = $before }
    if ($before -eq $after) {
        Write-Host "[ OK ] dry run did not change MachineGuid" -ForegroundColor Green
        $pass++
    } else {
        Write-Host "[FAIL] MachineGuid changed during a dry run" -ForegroundColor Red
        $fail++
    }
} else {
    Write-Host "[SKIP] MachineGuid is not readable here" -ForegroundColor Yellow
}

Write-Host ""
if ($fail -eq 0) {
    Write-Host ("RESULT: PASS ({0} checks)" -f $pass) -ForegroundColor Green
    exit 0
} else {
    Write-Host ("RESULT: FAIL ({0} passed, {1} failed)" -f $pass, $fail) -ForegroundColor Red
    exit 1
}
