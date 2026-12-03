@echo off
setlocal
set "VSLANG=1033"
cd /d "%~dp0"
if not defined OUT set "OUT=spoof_drv.sys"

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

echo [1/5] kernel exports
dumpbin /nologo /exports "%SystemRoot%\System32\ntoskrnl.exe" > nt_exports.txt || goto fail
python "..\..\3_src_driver\make_importlib.py" nt_exports.txt ntoskrnl.def || goto fail
lib /nologo /def:ntoskrnl.def /machine:x64 /out:ntoskrnl.lib || goto fail

echo [2/5] compile
cl /nologo /c /O2 /GS- /Gm- /Zl /W3 /D_AMD64_ /DAMD64 ^
   /Fo:spoof_drv.obj spoof_drv.c || goto fail

echo [3/5] link
link /nologo /DRIVER /SUBSYSTEM:NATIVE /MACHINE:X64 /ENTRY:DriverEntry ^
     /NODEFAULTLIB /ALIGN:0x1000 /FIXED:NO /BASE:0x140500000 /OPT:NOREF /OPT:NOICF ^
     /INCLUDE:__ImageBase ^
     /OUT:%OUT% spoof_drv.obj ntoskrnl.lib || goto fail

echo [4/5] verify imports
dumpbin /nologo /imports %OUT% | findstr /i "ntoskrnl" >nul || goto fail

echo [5/5] stage for the embedded build
if not exist "..\res" mkdir "..\res"
copy /y %OUT% "..\res\spoof_drv.sys" >nul || goto fail
echo BUILD_OK ^> %OUT%
exit /b 0
:fail
echo BUILD_FAIL
exit /b 1
