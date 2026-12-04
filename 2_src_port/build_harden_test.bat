@echo off
setlocal
cd /d "%~dp0"

set "VS="
for %%P in (
    "C:\Program Files\Microsoft Visual Studio\18\Insiders"
    "C:\Program Files\Microsoft Visual Studio\18\Community"
    "C:\Program Files\Microsoft Visual Studio\18\Professional"
    "C:\Program Files\Microsoft Visual Studio\2022\Community"
    "C:\Program Files\Microsoft Visual Studio\2022\Professional"
    "C:\Program Files\Microsoft Visual Studio\2022\BuildTools"
) do if not defined VS if exist "%%~P\VC\Auxiliary\Build\vcvars64.bat" set "VS=%%~P"
if not defined VS ( echo VCVARS_FAIL & exit /b 1 )
call "%VS%\VC\Auxiliary\Build\vcvars64.bat" >nul
if errorlevel 1 ( echo VCVARS_FAIL & exit /b 1 )

cl /nologo /O2 /W3 /MT /D_CRT_SECURE_NO_WARNINGS rr_harden_test.c rr_safemap.c ^
   /Fe:rr_harden_test.exe /link kernel32.lib advapi32.lib user32.lib ntdll.lib || goto fail
del /q *.obj >nul 2>&1
echo BUILD_OK  -^>  rr_harden_test.exe
exit /b 0

:fail
echo BUILD_FAIL
exit /b 1
