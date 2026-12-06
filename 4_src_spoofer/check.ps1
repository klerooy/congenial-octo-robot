# check.ps1 - safe verification for the RRSpoof build (driverless + kernel).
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
Check 'selftest covers gpt layout' 'gpt selftest: crc and GUID derivation ok' $null { & $exe selftest } 0
Check 'selftest covers pnp layout' 'pnp selftest: property blob layout ok' $null { & $exe selftest } 0
Check 'selftest covers registry string encoding' 'reg selftest: REG_SZ is UTF-16LE' $null { & $exe selftest } 0
Check 'help lists new vector flags' '--no-extra' $null { & $exe --help } 0
Check 'help lists gpt and pnp vectors' '--pnp[\s\S]*--gpt' $null { & $exe --help } 0
Check 'help lists park mode' '--park[\s\S]*--no-park' $null { & $exe --help } 0
Check 'help lists the driver scan' 'drivers     read-only' $null { & $exe --help } 0
Check 'help lists trace/hostname flags' '--no-traces[\s\S]*--no-hostname' $null { & $exe --help } 0
Check 'help lists gameids flag' '--no-gameids' $null { & $exe --help } 0
Check 'help lists the audit action' 'audit       read-only' $null { & $exe --help } 0
Check 'audit computes the Unity device id' 'SHA1\(board\+bios\+os\)\s+= [0-9a-f]{40}' $null {
    & $exe audit
} 0
Check 'audit reads the game-side caches' 'game-side identity caches' $null {
    & $exe audit
} 0
Check 'audit matches the Unity id from Sentry' 'Sentry device_unique_identifier.*(matches WMI|none)' $null {
    & $exe audit
} 0
Check 'status reports driver state' 'driver: (not loaded|kernel image loaded)' $null { & $exe status } 0
Check 'status journals include extra and hostname' 'extra=.*hostname=' $null { & $exe status } 0
Check 'residual report is read-only' 'residual: report complete' $null {
    & $exe residual --no-disk --no-gpu
} 0
Check 'residual reports firmware identifiers' 'residual: firmware BIOS' $null {
    & $exe residual --no-disk --no-gpu
} 0
Check 'driver scan is read-only' 'drivers: (RUNNING|scan complete)' $null {
    & $exe drivers
} 0
Check 'help lists heal and consistency' 'consistency[\s\S]*heal' $null { & $exe --help } 0
Check 'consistency reports registry vs hardware' 'consistency: registry view vs raw hardware' $null {
    & $exe consistency
} $null
Check 'heal dry run plans hardware rebuild' 'heal: revert non-derivable vectors' $null {
    & $exe heal --dry-run
} $null
Check 'heal dry run does not write' 'heal: .*mismatch' $null {
    & $exe heal --dry-run
} $null
Check 'preflight includes consistency report' 'consistency: registry view vs raw hardware' $null {
    & $exe preflight --no-disk --no-firmware --no-tpm --no-bios-registry
} $null
Check 'stealth skips the cpu name mirror' 'extra: stealth - ProcessorNameString mirror skipped' $null {
    & $exe apply --stealth --dry-run
} 0

Check '--no-driver keeps every vector (inert flag)' 'disk=1 firmware=1.*tpm=1' $null {
    & $exe apply --no-driver --dry-run
} 0
Check '--no-driver does not warn about dropping vectors' $null 'drops the disk' {
    & $exe apply --no-driver --dry-run
} 0
Check '--driver selects kernel mode' '\(kernel\)' $null {
    & $exe apply --driver --dry-run
} 0
Check '--kernel selects kernel mode' '\(kernel\)' $null {
    & $exe apply --kernel --dry-run
} 0
Check 'help lists --kernel' '--kernel' $null { & $exe --help } 0
Check '--no-extra disables only extra' 'extra=0 traces=1 gameids=1 hostname=1' $null {
    & $exe apply --no-extra --dry-run
} 0
Check '--no-traces disables only traces' 'extra=1 traces=0 gameids=1 hostname=1' $null {
    & $exe apply --no-traces --dry-run
} 0
Check '--no-gameids disables only gameids' 'traces=1 gameids=0 hostname=1' $null {
    & $exe apply --no-gameids --dry-run
} 0
Check '--no-hostname disables only hostname' 'traces=1 gameids=1 hostname=0' $null {
    & $exe apply --no-hostname --dry-run
} 0
Check 'apply dry run plans hostname rotation' 'hostname: .* -> ' $null {
    & $exe apply --dry-run
} 0
Check 'apply dry run plans trace cleanup' 'traces: would clean' $null {
    & $exe apply --dry-run
} 0
Check 'apply dry run plans gameid reset' 'gameids: would reset' $null {
    & $exe apply --dry-run
} 0
Check 'apply dry run plans volume rotation' 'volume [A-Z]: serial [0-9A-F]+ -> [0-9A-F]+' $null {
    & $exe apply --dry-run
} 0
Check 'binary carries the kernel loader' 'kernel loader present' $null {
    $s = [Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes($exe))
    if ($s -match 'spoof_drv' -and $s -match 'RTCore64') { 'kernel loader present' }
    else { 'kernel loader strings missing' }
} 0
Check 'driver image is staged for the loader' 'staged' $null {
    $sys = Join-Path $PSScriptRoot 'res\spoof_drv.sys'
    if (Test-Path $sys) { 'staged' } else { 'missing res\spoof_drv.sys' }
} 0
Check 'driver records the park trail' 'park trail present' $null {
    $src = Join-Path $PSScriptRoot 'driver\spoof_drv.c'
    $s = Get-Content $src -Raw
    if ($s -match 'note_driver_state' -and $s -match 'MarkEntry' -and
        $s -match 'MarkRan' -and $s -match 'MarkDone') { 'park trail present' }
    else { 'park trail missing' }
} 0
Check 'cycle --dry-run writes nothing' 'cycle: dry run - nothing is written' $null {
    & $exe cycle --dry-run
} 0
Check 'restore --dry-run leaves journals alone' 'left untouched' 'restore: done' {
    & $exe restore --dry-run
} 0
Check 'preflight runs registry-only' 'preflight: vectors .* \(registry-only\)' $null {
    & $exe preflight --no-driver --no-disk --no-firmware --no-tpm --no-bios-registry
} $null
$driverLoaded = ((& $exe status 2>&1 | Out-String) -match 'driver: kernel image loaded')
if ($driverLoaded) {
    Check 'stat reports kernel counters' 'disk: armed=' $null { & $exe stat } 0
    Check 'dump reports kernel hook state' 'dump: ' $null { & $exe dump } $null
} else {
    Check 'stat reports no kernel image' 'no kernel image loaded' $null { & $exe stat } 1
    Check 'dump reports no kernel image' 'no kernel image loaded' $null { & $exe dump } 1
}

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

# Audit and dry runs must not materialise %ProgramData%\RRSpoof.  If it
# already exists from a real apply, they must at least leave it in place.
$pd = Join-Path $env:ProgramData 'RRSpoof'
$hadPd = Test-Path $pd
$null = & $exe audit 2>&1
$null = & $exe apply --dry-run 2>&1
$hasPd = Test-Path $pd
if ($hadPd -eq $hasPd) {
    Write-Host "[ OK ] audit/dry run does not create or remove ProgramData state" -ForegroundColor Green
    $pass++
} else {
    Write-Host "[FAIL] audit/dry run changed ProgramData state" -ForegroundColor Red
    $fail++
}

Write-Host ""
if ($fail -eq 0) {
    Write-Host ("RESULT: PASS ({0} checks)" -f $pass) -ForegroundColor Green
    exit 0
} else {
    Write-Host ("RESULT: FAIL ({0} passed, {1} failed)" -f $pass, $fail) -ForegroundColor Red
    exit 1
}
