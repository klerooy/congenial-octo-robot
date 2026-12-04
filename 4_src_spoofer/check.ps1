# check.ps1 - safe verification for the driverless RRSpoof build.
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
Check 'help lists new vector flags' '--no-extra' $null { & $exe --help } 0
Check 'help lists trace/hostname flags' '--no-traces[\s\S]*--no-hostname' $null { & $exe --help } 0
Check 'status is driverless' 'driver: driverless build' $null { & $exe status } 0
Check 'status journals include extra and hostname' 'extra=.*hostname=' $null { & $exe status } 0

Check '--no-driver keeps every vector (inert flag)' 'disk=1 firmware=1.*tpm=1' $null {
    & $exe apply --no-driver --dry-run
} 0
Check '--no-driver does not warn about dropping vectors' $null 'drops the disk' {
    & $exe apply --no-driver --dry-run
} 0
Check '--driver is accepted and inert' 'driverless' $null {
    & $exe apply --driver --dry-run
} 0
Check '--no-extra disables only extra' 'extra=0 traces=1 hostname=1' $null {
    & $exe apply --no-extra --dry-run
} 0
Check '--no-traces disables only traces' 'extra=1 traces=0 hostname=1' $null {
    & $exe apply --no-traces --dry-run
} 0
Check '--no-hostname disables only hostname' 'extra=1 traces=1 hostname=0' $null {
    & $exe apply --no-hostname --dry-run
} 0
Check 'apply dry run plans hostname rotation' 'hostname: .* -> ' $null {
    & $exe apply --dry-run
} 0
Check 'apply dry run plans trace cleanup' 'traces: would clean' $null {
    & $exe apply --dry-run
} 0
Check 'apply dry run plans volume rotation' 'volume [A-Z]: serial [0-9A-F]+ -> [0-9A-F]+' $null {
    & $exe apply --dry-run
} 0
Check 'binary has no driver payload' 'no driver payload' $null {
    $s = [Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes($exe))
    if ($s -match 'kd2|spoof_drv|kernel-mode') { 'driver payload present' }
    else { 'no driver payload' }
} 0
Check 'cycle --dry-run writes nothing' 'cycle: dry run - nothing is written' $null {
    & $exe cycle --dry-run
} 0
Check 'restore --dry-run leaves journals alone' 'left untouched' 'restore: done' {
    & $exe restore --dry-run
} 0
Check 'preflight is driverless' 'preflight: vectors .* \(driverless\)' $null {
    & $exe preflight --no-disk --no-firmware --no-tpm --no-bios-registry
} $null
Check 'stat reports no kernel hook' 'no kernel hook' $null { & $exe stat } 0
Check 'dump reports no kernel hook' 'no kernel hook' $null { & $exe dump } 0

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
