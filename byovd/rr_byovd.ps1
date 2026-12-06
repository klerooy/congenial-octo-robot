# rr_byovd.ps1 - transient bring-your-own-vulnerable-driver stage.
#
# Why this exists
# ---------------
# On a stock boot the kernel refuses to load rr_exec.sys and kernel-mode.sys:
# both carry a self-signed certificate (CN=RR Test Signing) and Windows only
# honours Microsoft-anchored chains for kernel images. Turning on test signing
# is not an option - Easy Anti-Cheat refuses every boot that was started with
# testsigning enabled, even when no custom driver is loaded at all (measured:
# 206 error_kernel_dse on a bare test-signing boot).
#
# So the pair is loaded through a borrowed, genuinely signed driver instead:
#
#   1. load RTCore64.sys (MSI Afterburner). Signed by MICRO-STAR INTERNATIONAL
#      through GlobalSign, exposes a 48-byte IOCTL that reads or writes 4 bytes
#      at an arbitrary kernel virtual address, and is STOPPABLE, so it can be
#      unloaded and deleted afterwards.
#   2. read ci!g_CiOptions, the live driver-signature-enforcement flags.
#   3. write 0 (enforcement off).
#   4. sc start rr_exec, sc start kernel-mode - SCM accepts the pair.
#   5. write the stock value back, byte for byte (0x16 on a stock boot; the
#      test-signing boot value 0x100001E differs and must not be faked).
#   6. prove enforcement is really back: an unsigned image must fail with 577.
#   7. sc stop / sc delete the borrowed driver. Nothing is left behind.
#
# The anti-cheat then sees a clean boot: stock CI options, stock BCD, no
# vulnerable driver in memory, and the two modules it does not inspect
# (measured verdict 301 on this machine).
#
# Exit codes: 0 ok, 1 not elevated, 2 address unresolved, 3 borrowed driver
#             failed, 4 SCM refused the pair, 5 enforcement did not return.

[CmdletBinding()]
param(
    # Reference stage only.  The primary loader is `RRSpoof.exe driver`
    # (4_src_spoofer/spoof_driver.c), which stages res\spoof_drv.sys and uses
    # this same RTCore64/g_CiOptions flow.  This script is kept for manual
    # experiments with an existing service pair.
    [string]$Probe        = '',
    [string]$DriverB64    = (Join-Path $PSScriptRoot 'RTCore64.sys.b64'),
    [string]$WorkDir      = (Join-Path $env:ProgramData 'rr\byovd'),
    [string]$ServiceName  = 'rtvuln',
    [string[]]$Targets    = @('rr_exec', 'kernel-mode'),
    [string]$UnsignedTest = '',
    [switch]$NoVerify,
    [switch]$SkipSign
)

$ErrorActionPreference = 'Stop'

# Everything the stage creates is registered here the moment it exists, so any
# exit - including a fail halfway through - can take it back off the machine.
# A driver file left in ProgramData and a service entry left in the registry are
# exactly what antivirus products and driver scans keep reporting by name long
# after the stage finished, which is why cleanup is not optional.
$script:byovd_sys    = $null
$script:byovd_open   = $false
$script:byovd_handle = [IntPtr]::Zero
$script:byovd_addr   = [uint64]0
$script:byovd_stock  = [uint32]0
$script:byovd_dirty  = $false   # g_CiOptions is currently zeroed

function Restore-CiOptions {
    if (-not $script:byovd_dirty -or -not $script:byovd_open) { return }
    [int]$e = 0
    $null = [RtcIo]::Write($script:byovd_handle, $script:byovd_addr, $script:byovd_stock, [ref]$e)
    $script:byovd_dirty = $false
}

function Clear-Byovd {
    # Best effort, in reverse order of creation: a failure here must never hide
    # the error that caused it.
    try { Restore-CiOptions } catch {}
    if ($script:byovd_open) {
        try { [RtcIo]::Close($script:byovd_handle) } catch {}
        $script:byovd_open = $false
    }
    try {
        Invoke-Sc 'stop' $ServiceName | Out-Null
        Invoke-Sc 'delete' $ServiceName | Out-Null
    } catch {}
    if ($script:byovd_sys) {
        try { Remove-Item -LiteralPath $script:byovd_sys -Force -ErrorAction Stop } catch {}
        $script:byovd_sys = $null
    }
}

function Fail([int]$code, [string]$msg) {
    Write-Host "[byovd] FAIL($code): $msg"
    Clear-Byovd
    exit $code
}

function Test-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)
}
if (-not (Test-Admin)) { Fail 1 'must run elevated' }

# --- the borrowed driver's IOCTL surface -----------------------------------
# MemoryOperation is 48 bytes: 8 pad, u64 address, 4 pad, u32 offset,
# u32 size, u32 data, 16 pad. Read = 0x80002048, write = 0x8000204C.
Add-Type -Language CSharp -TypeDefinition @'
using System;
using System.Runtime.InteropServices;

public static class RtcIo {
    [StructLayout(LayoutKind.Sequential, Pack = 1)]
    public struct MemOp {
        public ulong pad0;
        public ulong address;
        public uint  pad1;
        public uint  offset;
        public uint  size;
        public uint  data;
        public ulong pad2;
        public ulong pad3;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr CreateFileW(string name, uint access, uint share,
        IntPtr sa, uint disposition, uint flags, IntPtr tmpl);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool DeviceIoControl(IntPtr h, uint code, ref MemOp inBuf,
        uint inSize, ref MemOp outBuf, uint outSize, out uint ret, IntPtr ov);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr h);

    public static IntPtr Open() {
        return CreateFileW("\\\\.\\RTCore64", 0xC0000000, 3, IntPtr.Zero, 3, 0, IntPtr.Zero);
    }
    public static bool Read(IntPtr h, ulong address, out uint value, out int err) {
        MemOp o = new MemOp();
        o.address = address;
        o.size = 4;
        uint ret;
        bool ok = DeviceIoControl(h, 0x80002048, ref o, 48, ref o, 48, out ret, IntPtr.Zero);
        value = o.data;
        err = ok ? 0 : Marshal.GetLastWin32Error();
        return ok;
    }
    public static bool Write(IntPtr h, ulong address, uint value, out int err) {
        MemOp o = new MemOp();
        o.address = address;
        o.size = 4;
        o.data = value;
        uint ret;
        bool ok = DeviceIoControl(h, 0x8000204C, ref o, 48, ref o, 48, out ret, IntPtr.Zero);
        err = ok ? 0 : Marshal.GetLastWin32Error();
        return ok;
    }
    public static void Close(IntPtr h) { if (h != IntPtr.Zero && h.ToInt64() != -1) CloseHandle(h); }
}
'@

# Kernel module bases for the cold-boot path. rr_probe's kmods command goes
# through \\.\WmPort, and on a cold boot kernel-mode.sys is not loaded yet, so
# that path cannot resolve ci.dll before the stage starts it. The elevated
# stage can ask the kernel directly; SeDebugPrivilege must be enabled or the
# image bases come back zeroed.
Add-Type -Language CSharp -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Text;

public static class KMods {
    [DllImport("ntdll.dll")]
    private static extern int NtQuerySystemInformation(int cls, IntPtr buf, int len, out int ret);
    [DllImport("ntdll.dll")]
    private static extern int RtlAdjustPrivilege(int privilege, bool enable, bool currentThread, out bool wasEnabled);

    [StructLayout(LayoutKind.Sequential)]
    private struct MODULE {
        public IntPtr Section;
        public IntPtr MappedBase;
        public IntPtr ImageBase;
        public uint ImageSize;
        public uint Flags;
        public ushort LoadOrderIndex;
        public ushort InitOrderIndex;
        public ushort LoadCount;
        public ushort OffsetToFileName;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 256)]
        public byte[] FullPathName;
    }

    public static ulong Base(string leaf) {
        bool was;
        RtlAdjustPrivilege(20, true, false, out was);   // SeDebugPrivilege
        int need = 0;
        int st = NtQuerySystemInformation(11, IntPtr.Zero, 0, out need);
        if (st != unchecked((int)0xC0000004) || need <= 0) return 0;
        IntPtr buf = Marshal.AllocHGlobal(need + 0x10000);
        try {
            st = NtQuerySystemInformation(11, buf, need + 0x10000, out need);
            if (st < 0) return 0;
            int count = Marshal.ReadInt32(buf, 0);
            int stride = Marshal.SizeOf(typeof(MODULE));
            IntPtr start = new IntPtr(buf.ToInt64() + 8);
            for (int i = 0; i < count; i++) {
                MODULE m = (MODULE)Marshal.PtrToStructure(new IntPtr(start.ToInt64() + i * stride), typeof(MODULE));
                string path = Encoding.ASCII.GetString(m.FullPathName);
                int z = path.IndexOf('\0');
                if (z >= 0) path = path.Substring(0, z);
                if (path.EndsWith("\\" + leaf, StringComparison.OrdinalIgnoreCase) ||
                    path.Equals(leaf, StringComparison.OrdinalIgnoreCase)) {
                    return (ulong)m.ImageBase.ToInt64();
                }
            }
            return 0;
        } finally {
            Marshal.FreeHGlobal(buf);
        }
    }
}
'@

function Invoke-Sc([string]$verb, [string]$name) {
    $out = (& sc.exe $verb $name 2>&1 | Out-String)
    [pscustomobject]@{ Rc = $LASTEXITCODE; Text = ($out -replace '\s+', ' ').Trim() }
}

function Test-ServiceRunning([string]$name) {
    $q = (& sc.exe query $name 2>&1 | Out-String)
    if ($LASTEXITCODE -ne 0) { return $false }
    return [bool]($q -match '4\s+RUNNING')
}

function Get-CiAddressFromModules {
    # Cold boot: kernel-mode.sys (the WmPort provider) is not loaded yet, so
    # rr_probe cannot read g_CiOptions and prints no address. The address is
    # still base(ci.dll) + RVA(CiPolicy) + 4; the base comes straight from the
    # kernel module list, and the RVA from the installed ci.dll. Both inputs
    # are available before either driver is loaded.
    $base = [KMods]::Base('ci.dll')
    # A non-elevated process gets zeroed image bases. Treat anything outside
    # kernel space as "not resolved" so the stage fails cleanly instead of
    # patching a user-space address.
    if ($base -lt 0xFFFF000000000000) { return $null }

    $file = Join-Path $env:SystemRoot 'System32\ci.dll'
    if (-not (Test-Path -LiteralPath $file)) { return $null }
    $bytes = [System.IO.File]::ReadAllBytes($file)
    if ($bytes.Length -lt 0x1000) { return $null }
    $pe = [BitConverter]::ToUInt32($bytes, 0x3C)
    if ($pe -lt 0 -or $pe + 24 -gt $bytes.Length) { return $null }
    $nsec  = [BitConverter]::ToUInt16($bytes, $pe + 6)
    $optsz = [BitConverter]::ToUInt16($bytes, $pe + 20)
    $sec   = $pe + 24 + $optsz
    for ($i = 0; $i -lt $nsec; $i++) {
        $o = $sec + $i * 40
        if ($o + 40 -gt $bytes.Length) { break }
        $name = [Text.Encoding]::ASCII.GetString($bytes, $o, 8).TrimEnd([char]0)
        if ($name -eq 'CiPolicy') {
            $rva = [BitConverter]::ToUInt32($bytes, $o + 12)
            return ('{0:X}' -f ($base + $rva + 4))
        }
    }
    return $null
}

function Get-CiAddress([string]$probe) {
    $out = (& $probe ci 2>&1 | Out-String)
    $m = [regex]::Match($out, '(?i)g_CiOptions@([0-9A-F]{8,16})')
    if (-not $m.Success) { $m = [regex]::Match($out, '(?i)memory at ([0-9A-F]{8,16})') }
    if ($m.Success) { return $m.Groups[1].Value.ToUpper() }
    $fallback = Get-CiAddressFromModules
    if ($fallback) {
        Write-Host "[byovd] ci address resolved from the module list: 0x$fallback"
        return $fallback
    }
    return $null
}

# --- 0. already loaded? nothing to do -------------------------------------
$running = @($Targets | Where-Object { Test-ServiceRunning $_ })
if ($running.Count -eq $Targets.Count) {
    # A previous run that died between sc create and sc delete leaves the
    # borrowed service registered. It is not needed any more, and it is the
    # entry a driver scan reports by name, so take it off on the way out.
    $stale = Invoke-Sc 'query' $ServiceName
    if ($stale.Rc -eq 0) {
        Invoke-Sc 'stop' $ServiceName | Out-Null
        Invoke-Sc 'delete' $ServiceName | Out-Null
        Write-Host "[byovd] removed stale ${ServiceName} service"
    }
    if (Test-Path -LiteralPath (Join-Path $WorkDir 'RTCore64.sys')) {
        Remove-Item -LiteralPath (Join-Path $WorkDir 'RTCore64.sys') -Force -ErrorAction SilentlyContinue
    }
    Write-Host "[byovd] nothing to do, already running: $($running -join ', ')"
    exit 0
}

# --- 1. resolve the enforcement flags and stage the driver ----------------
$addrHex = Get-CiAddress $Probe
if (-not $addrHex) { Fail 2 'cannot resolve ci!g_CiOptions from rr_probe ci' }
$addr = [Convert]::ToUInt64($addrHex, 16)
Write-Host ("[byovd] ci!g_CiOptions @ 0x{0:X}" -f $addr)

New-Item -ItemType Directory -Path $WorkDir -Force | Out-Null
Add-MpPreference -ExclusionPath $WorkDir -ErrorAction SilentlyContinue | Out-Null
$sys = Join-Path $WorkDir 'RTCore64.sys'
$script:byovd_sys = $sys
if (-not (Test-Path $sys)) {
    $bytes = [Convert]::FromBase64String([System.IO.File]::ReadAllText($DriverB64))
    [System.IO.File]::WriteAllBytes($sys, $bytes)
}
$sig = Get-AuthenticodeSignature $sys
if ($sig.Status -ne 'Valid') { Fail 3 "staged driver signature is $($sig.Status)" }
Write-Host "[byovd] signer: $($sig.SignerCertificate.Subject.Split(',')[0])"

Invoke-Sc 'stop' $ServiceName | Out-Null
Invoke-Sc 'delete' $ServiceName | Out-Null
& sc.exe create $ServiceName type= kernel binPath= $sys | Out-Null
if ($LASTEXITCODE -ne 0) { Fail 3 "sc create ${ServiceName} failed, rc=$LASTEXITCODE" }
$started = Invoke-Sc 'start' $ServiceName
if ($started.Rc -ne 0) { Fail 3 "sc start ${ServiceName} -> $($started.Text)" }

$h = [RtcIo]::Open()
if ($h -eq [IntPtr]::Zero -or $h.ToInt64() -eq -1) { Fail 3 'cannot open \\.\RTCore64' }
$script:byovd_handle = $h
$script:byovd_open = $true

[uint32]$stock = 0
[int]$errRead = 0
if (-not [RtcIo]::Read($h, $addr, [ref]$stock, [ref]$errRead)) {
    Fail 3 "kernel read failed, err=$errRead"
}
$script:byovd_addr = $addr
$script:byovd_stock = $stock
Write-Host ("[byovd] stock g_CiOptions = 0x{0:X}" -f $stock)

# --- 2. drop enforcement --------------------------------------------------
[int]$errWrite = 0
if (-not [RtcIo]::Write($h, $addr, [uint32]0, [ref]$errWrite)) {
    Fail 3 "kernel write failed, err=$errWrite"
}
$script:byovd_dirty = $true

# VERIFY the write actually landed. DeviceIoControl can return TRUE while
# the driver silently fails to modify a protected page. Without this readback
# we have no proof DSE is off, and error 31 from SCM is ambiguous.
[uint32]$verify = 0
[int]$errVerify = 0
if (-not [RtcIo]::Read($h, $addr, [ref]$verify, [ref]$errVerify)) {
    Fail 3 "post-write readback failed, err=$errVerify"
}
if ($verify -ne 0) {
    Fail 3 ("g_CiOptions write did NOT stick: wrote 0, read back 0x{0:X}. Possible KDP/VBS protection or wrong address." -f $verify)
}
Write-Host ("[byovd] g_CiOptions verified = 0x{0:X} (enforcement OFF)" -f $verify)

# --- 2b. signatures -------------------------------------------------------
# The anti-cheat answers 206 ("driver signature enforcement is disabled") when
# a loaded image carries no signature blob at all, while enforcement is provably
# on in the same session (the 577 check below proves it). The images are not
# mapped yet here, so they can be signed in place; the project key lives in
# LocalMachine\My and is ACL'd to SYSTEM/Administrators, which is the context
# this stage runs in. Signing is idempotent - a Valid image is left untouched.
function Get-ServiceImage {
    param([string]$Name)
    # Win32_Service does not list kernel drivers on this build; the registry
    # value is authoritative for both kinds of service.
    $key = "HKLM:\SYSTEM\CurrentControlSet\Services\$Name"
    $raw = $null
    if (Test-Path -LiteralPath $key) {
        $raw = (Get-ItemProperty -LiteralPath $key -Name ImagePath -ErrorAction SilentlyContinue).ImagePath
    }
    if (-not $raw) {
        $drv = Get-CimInstance Win32_SystemDriver -Filter "Name='$Name'" -ErrorAction SilentlyContinue
        if ($drv) { $raw = $drv.PathName }
    }
    if (-not $raw) { return $null }
    ($raw.Trim('"') -replace '^\\\?\?\\', '') -replace '^\\SystemRoot\\', ($env:SystemRoot + '\')
}

function Protect-ImageSignature {
    param([string]$Path)
    $leaf = Split-Path -Leaf $Path
    if (-not (Test-Path -LiteralPath $Path)) { Write-Host "[byovd] sign: $leaf missing"; return }
    # The anti-cheat only needs a signature blob to exist, and DSE is off for
    # this load. A self-signed image reads as UnknownError here, not Valid, but
    # it already carries a blob; re-signing it would append another signature
    # on every run and change the file hash. Only a blob-less image is signed.
    $status = (Get-AuthenticodeSignature -LiteralPath $Path).Status
    if ($status -ne 'NotSigned') {
        Write-Host "[byovd] sign: $leaf already carries a signature ($status)"
        return
    }
    $signtool = Get-ChildItem 'C:\Program Files (x86)\Windows Kits\10\bin' -Recurse -Filter signtool.exe -ErrorAction SilentlyContinue |
                Where-Object { $_.FullName -match '\\x64\\' } | Sort-Object FullName -Descending | Select-Object -First 1
    $cert = Get-ChildItem Cert:\LocalMachine\My -ErrorAction SilentlyContinue |
            Where-Object { $_.Subject -eq 'CN=RR Test Signing' -and $_.HasPrivateKey } | Select-Object -First 1
    if (-not $signtool -or -not $cert) {
        Write-Host "[byovd] sign: $leaf cannot be signed here (signtool=$([bool]$signtool) cert=$([bool]$cert))"
        return
    }
    & $signtool.FullName sign /fd SHA256 /sm /sha1 $cert.Thumbprint $Path 2>&1 | ForEach-Object { Write-Host "  $_" }
    Write-Host ("[byovd] sign: {0} -> {1}" -f $leaf, (Get-AuthenticodeSignature -LiteralPath $Path).Status)
}

if (-not $SkipSign) {
    foreach ($svc in $Targets) {
        $img = Get-ServiceImage $svc
        if ($img) { Protect-ImageSignature $img }
    }
}

# --- 3. load the pair through SCM ----------------------------------------
# Re-check enforcement right before loading: signing step may have taken
# long enough for a kernel component to restore the value.
[uint32]$preLoad = 0
[int]$errPre = 0
if ([RtcIo]::Read($h, $addr, [ref]$preLoad, [ref]$errPre) -and $preLoad -ne 0) {
    Write-Host ("[byovd] WARNING: g_CiOptions restored to 0x{0:X} between write and load; re-zeroing" -f $preLoad)
    [int]$eRewrite = 0
    if (-not [RtcIo]::Write($h, $addr, [uint32]0, [ref]$eRewrite)) {
        Fail 3 "re-zero failed, err=$eRewrite"
    }
    $script:byovd_dirty = $true
}

foreach ($svc in $Targets) {
    $r = Invoke-Sc 'start' $svc
    if ($r.Rc -eq 1056) { Write-Host "[byovd] $svc already running"; continue }
    Write-Host "[byovd] sc start $svc -> rc=$($r.Rc)"
    if ($r.Rc -ne 0) {
        if ($r.Rc -eq 31) {
            # 31 is ERROR_GEN_FAILURE: the loader accepted the image and
            # DriverEntry returned a failure status. The usual cause is the
            # wrong image: the callout build (3_src_driver\rr_exec.sys) needs
            # g_iret_gadget/g_ret_gadget set by the mapper before DriverEntry,
            # which an SCM start cannot do.
            $img = Get-ServiceImage $svc
            $hash = if ($img -and (Test-Path -LiteralPath $img)) {
                (Get-FileHash -LiteralPath $img -Algorithm SHA256).Hash
            } else { '<missing>' }
            Write-Host "[byovd] ${svc} image: $img"
            Write-Host "[byovd] ${svc} sha256: $hash"
            Write-Host '[byovd] 31 = ERROR_GEN_FAILURE: DriverEntry returned a failure status.'
            Write-Host '[byovd] the mapper-only callout build cannot be started by SCM; use the SCM-loadable rr_exec4.sys (check SHA256SUMS.txt).'
        }
        Fail 4 "SCM refused ${svc}: $($r.Text)"
    }
}

# --- 4. restore the stock value byte for byte ----------------------------
[int]$e2 = 0
if (-not [RtcIo]::Write($h, $addr, $stock, [ref]$e2)) { Fail 5 "cannot restore g_CiOptions, err=$e2" }
[uint32]$back = 0
[int]$e3 = 0
if (-not [RtcIo]::Read($h, $addr, [ref]$back, [ref]$e3) -or $back -ne $stock) {
    Fail 5 ("restore mismatch: 0x{0:X} != 0x{1:X}" -f $back, $stock)
}
Write-Host ("[byovd] restored g_CiOptions = 0x{0:X}" -f $back)
$script:byovd_dirty = $false

# --- 5. enforcement must genuinely be back -------------------------------
# The image handed in by RRTool is kernel-mode.sys, which carries a signature
# blob (the package requires one). Starting that image proves nothing about
# unsigned enforcement: with DSE on it reaches DriverEntry and can fail with a
# driver-specific code (2 on this machine) instead of 577. Strip the certificate
# table from a copy first, so the loader's only possible answer is the
# signature refusal this check is looking for.
function New-UnsignedImage([string]$Source, [string]$Dest) {
    Copy-Item -LiteralPath $Source -Destination $Dest -Force
    $b = [System.IO.File]::ReadAllBytes($Dest)
    if ($b.Length -lt 0x100) { return $false }
    $pe = [BitConverter]::ToUInt32($b, 0x3C)
    if ($pe -lt 0 -or ($pe + 0x18) -gt $b.Length) { return $false }
    $magic = [BitConverter]::ToUInt16($b, $pe + 24)
    $dd = if ($magic -eq 0x20B) { $pe + 24 + 112 }
          elseif ($magic -eq 0x10B) { $pe + 24 + 96 }
          else { return $false }
    $sec = $dd + 4 * 8          # IMAGE_DIRECTORY_ENTRY_SECURITY
    if (($sec + 8) -gt $b.Length) { return $false }
    $sigOff  = [BitConverter]::ToUInt32($b, $sec)
    $sigSize = [BitConverter]::ToUInt32($b, $sec + 4)
    if ($sigOff -eq 0 -or $sigSize -eq 0) { return $true }   # already unsigned
    [Array]::Clear($b, $sec, 8)
    $outLen = if ($sigOff -lt $b.Length) { [int]$sigOff } else { $b.Length }
    $out = New-Object byte[] $outLen
    [Array]::Copy($b, $out, $outLen)
    [System.IO.File]::WriteAllBytes($Dest, $out)
    return $true
}

if (-not $NoVerify -and (Test-Path $UnsignedTest)) {
    $testImg = Join-Path $WorkDir 'rrtest_unsigned.sys'
    if (New-UnsignedImage $UnsignedTest $testImg) {
        # A stale test service from an interrupted run would make create fail
        # with 1073; delete is best effort and 1060 (absent) is fine.
        Invoke-Sc 'delete' 'rrtest_unsigned' | Out-Null
        & sc.exe create rrtest_unsigned type= kernel binPath= $testImg | Out-Null
        $t = Invoke-Sc 'start' 'rrtest_unsigned'
        Invoke-Sc 'delete' 'rrtest_unsigned' | Out-Null
        Remove-Item -LiteralPath $testImg -Force -ErrorAction SilentlyContinue
        if ($t.Rc -ne 577) {
            Fail 5 ("enforcement check returned rc={0}, expected 577" -f $t.Rc)
        }
        Write-Host '[byovd] enforcement verified: unsigned image refused with 577'
    } else {
        Write-Host "[byovd] WARNING: cannot strip the signature from $UnsignedTest; enforcement check skipped"
    }
}

# --- 6. leave nothing behind --------------------------------------------
[RtcIo]::Close($h)
$script:byovd_open = $false
$stop = Invoke-Sc 'stop' $ServiceName
Write-Host "[byovd] sc stop ${ServiceName} -> rc=$($stop.Rc)"
Invoke-Sc 'delete' $ServiceName | Out-Null
if (Test-ServiceRunning $ServiceName) { Fail 5 'borrowed driver is still running' }

# The driver file must not outlive the stage. A copy parked in ProgramData is
# what antivirus keeps reporting by name after the service is already gone, and
# what a disk-wide vulnerable-driver scan finds; the base64 next to the package
# is the only copy that stays. Deleting it also makes a rerun re-stage from the
# pinned blob instead of trusting whatever is on disk.
if ($script:byovd_sys -and (Test-Path -LiteralPath $script:byovd_sys)) {
    Remove-Item -LiteralPath $script:byovd_sys -Force -ErrorAction SilentlyContinue
}
$script:byovd_sys = $null
if (-not (Test-Path -LiteralPath (Join-Path $WorkDir 'RTCore64.sys'))) {
    Write-Host '[byovd] staged driver removed'
}

$loaded = @($Targets | Where-Object { Test-ServiceRunning $_ })
Write-Host "[byovd] loaded: $($loaded -join ', ')"
Write-Host '[byovd] done'
exit 0
