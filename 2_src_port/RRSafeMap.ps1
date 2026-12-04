<#
RRSafeMap.ps1 - map rr_int.dll without a kernel driver.

The handle decides everything. EAC strips PROCESS_VM_OPERATION from every
handle opened after it protects the game, and the kernel enforces the mask on
every call, so a late OpenProcess can read but never allocate: measured on
this machine as OpenProcess ok, VirtualAllocEx error 5. The handle has to be
taken while the process is still unprotected, and the map has to wait until
the loader has populated the PEB and the game is at a scene.

So this script starts `rr_probe hoard`, which does both: it waits for
ROB RUN.exe, opens the handle the moment the process appears, then waits for a
hub or battle marker and maps through QueueUserAPC.

Start it BEFORE the game, then launch ROB RUN through Steam:

    powershell -ExecutionPolicy Bypass -File RRSafeMap.ps1

RRTool.exe -Driverless does the same and also starts the game for you.

Exit codes: 0 mapped, 2 no game within 180 s, 3 handle without write access
(the game was already protected), 4 map failed.
#>
[CmdletBinding()]
param(
    [string]$Dll,
    [int]$HubSec = 180
)

$ErrorActionPreference = 'Stop'
$Root = $PSScriptRoot
if (-not $Dll) { $Dll = Join-Path $Root 'payload\rr_int.dll' }
$Probe = Join-Path $Root 'rr_probe.exe'
$Log = Join-Path $env:LOCALAPPDATA 'RobRun\rr_int.log'

if (-not (Test-Path -LiteralPath $Probe)) {
    Write-Host 'rr_probe.exe is missing beside this script' -ForegroundColor Red
    exit 1
}
if (-not (Test-Path -LiteralPath $Dll)) {
    Write-Host "payload not found: $Dll" -ForegroundColor Red
    exit 1
}

$running = Get-Process 'ROB RUN' -ErrorAction SilentlyContinue | Select-Object -First 1
if ($running) {
    Write-Host ("note: the game is already running (pid {0}); the handle will be late" -f $running.Id) -ForegroundColor Yellow
}

& $Probe hoard $Dll $HubSec
$code = $LASTEXITCODE
Write-Host ''
if ($code -eq 0) {
    Write-Host "mapped. F1 opens the menu; the payload log is $Log"
} else {
    Write-Host "not mapped (exit $code); see the line above" -ForegroundColor Red
}
exit $code
