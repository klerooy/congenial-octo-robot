@echo off
setlocal
set "VSLANG=1033"
cd /d "%~dp0"
if not defined OUT set "OUT=RRSpoof.exe"

set "VS="
for %%P in (
    "C:\Program Files\Microsoft Visual Studio\18\Insiders"
    "C:\Program Files\Microsoft Visual Studio\18\Community"
    "C:\Program Files\Microsoft Visual Studio\18\Professional"
    "C:\Program Files\Microsoft Visual Studio\2022\Community"
    "C:\Program Files\Microsoft Visual Studio\2022\Professional"
    "C:\Program Files\Microsoft Visual Studio\2022\Enterprise"
    "C:\Program Files\Microsoft Visual Studio\2022\BuildTools"
) do if not defined VS if exist "%%~P\VC\Auxiliary\Build\vcvars64.bat" set "VS=%%~P"
if not defined VS ( echo [ERROR] vcvars64.bat not found & exit /b 1 )
call "%VS%\VC\Auxiliary\Build\vcvars64.bat" >nul
if errorlevel 1 ( echo VCVARS_FAIL & exit /b 1 )
if not exist obj mkdir obj

set "SRC=spoof_core.c spoof_disk.c spoof_smbios.c spoof_biosreg.c spoof_nic.c spoof_gpu.c spoof_monitor.c spoof_winid.c spoof_volume.c spoof_tpm.c spoof_engine.c spoof_cli.c spoof_gui.c spoof_driver.c spoof_autostart.c spoof_main.c"
set "LIBS=user32.lib gdi32.lib advapi32.lib setupapi.lib iphlpapi.lib bcrypt.lib uuid.lib cfgmgr32.lib ole32.lib ws2_32.lib"

echo [1/3] user-mode compile
cl /nologo /c /O2 /MT /W3 /D_WIN32_WINNT=0x0A00 ^
   /Fo:obj\ %SRC% || goto fail

if not exist res\spoof_drv.sys goto no_res
if not exist res\kd2.exe goto no_res
echo [2/3] resources
rc /nologo /fo obj\spoof.res spoof.rc || goto fail
goto link

:no_res
echo [2/3] resources SKIPPED (res\spoof_drv.sys or res\kd2.exe missing)

:link
echo [3/3] link
if exist obj\spoof.res (
  link /nologo /SUBSYSTEM:CONSOLE /MACHINE:X64 /OPT:REF ^
       /OUT:%OUT% obj\*.obj obj\spoof.res %LIBS% || goto fail
) else (
  link /nologo /SUBSYSTEM:CONSOLE /MACHINE:X64 /OPT:REF ^
       /OUT:%OUT% obj\*.obj %LIBS% || goto fail
)
echo BUILD_OK ^> %OUT%
exit /b 0
:fail
echo BUILD_FAIL
exit /b 1
