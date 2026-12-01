@echo off
rem ---------------------------------------------------------------------------------
rem  build.cmd - builds TgcDriver.sys directly with cl/link against the WDK.
rem
rem  Why: WDK 10.0.26100 ships MSBuild tasks for VS 2022 only
rem  (Microsoft.DriverKit.Build.Tasks.17.0.dll), so TgcDriver.vcxproj cannot build
rem  under VS 2026 / MSBuild 18 until a WDK with VS 2026 support is installed.
rem
rem  usage:  build.cmd [debug|release] [analyze]
rem  output: driver\bin\<config>\TgcDriver.sys (+ .pdb)
rem ---------------------------------------------------------------------------------
setlocal
set CONFIG=%~1
if "%CONFIG%"=="" set CONFIG=debug
set ANALYZE=%~2

if defined VCINSTALLDIR goto :haveVs
for /f "usebackq delims=" %%i in (`"%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do set VSROOT=%%i
if not defined VSROOT ( echo Visual Studio with C++ tools not found & exit /b 1 )
call "%VSROOT%\VC\Auxiliary\Build\vcvars64.bat" >nul 2>nul
:haveVs
where cl >nul 2>nul || ( echo cl.exe not on PATH after vcvars64 & exit /b 1 )

set K=%ProgramFiles(x86)%\Windows Kits\10
set V=10.0.26100.0
if not exist "%K%\Include\%V%\km\fltKernel.h" ( echo WDK %V% kernel headers not found & exit /b 1 )

set SRC=%~dp0
set OUT=%~dp0bin\%CONFIG%
if not exist "%OUT%" mkdir "%OUT%"
pushd "%OUT%"
del /q *.obj TgcDriver.sys TgcDriver.pdb 2>nul

set INC=/I"%K%\Include\%V%\km" /I"%K%\Include\%V%\km\crt" /I"%K%\Include\%V%\shared"
rem NTDDI 0x0A000008 = Windows 10 2004 (minimum for ExAllocatePool2)
set DEFS=/D_AMD64_ /DAMD64 /D_WIN64 /DNTDDI_VERSION=0x0A000008 /D_WIN32_WINNT=0x0A00 /DWINVER=0x0A00 /DWINNT=1
rem C4324 comes from the WDK headers themselves (the WDK build disables it too)
set CFLAGS=/nologo /c /kernel /W4 /WX /Zi /GS /Gy /Zp8 /GR- /Zc:wchar_t /Zc:forScope /TC /FS /wd4324
if /i "%CONFIG%"=="release" ( set CFLAGS=%CFLAGS% /O2 /DDBG=0 ) else ( set CFLAGS=%CFLAGS% /Od /DDBG=1 )
rem C6320: EXCEPTION_EXECUTE_HANDLER around ProbeForRead/Write is intentional
rem   (WDK headers are included with <> and excluded from analysis; our own "" headers are analysed)
if /i "%ANALYZE%"=="analyze" set CFLAGS=%CFLAGS% /analyze /analyze:WX- /wd6320 /external:anglebrackets /external:W0 /analyze:external-

cl %CFLAGS% %INC% %DEFS% "%SRC%main.c" "%SRC%queue.c" "%SRC%proctrack.c" "%SRC%comm.c" "%SRC%process.c" ^
   "%SRC%objcb.c" "%SRC%fileflt.c" "%SRC%registry.c" "%SRC%network.c" || ( popd & exit /b 2 )

set L=%K%\Lib\%V%\km\x64
rem /INTEGRITYCHECK is mandatory for PsSetCreateProcessNotifyRoutineEx and ObRegisterCallbacks
link /nologo /DRIVER /SUBSYSTEM:NATIVE,10.00 /ENTRY:GsDriverEntry /INTEGRITYCHECK /NODEFAULTLIB /MACHINE:X64 ^
  /DEBUG /RELEASE /OPT:REF /OPT:ICF /MERGE:_TEXT=.text;_PAGE=PAGE /SECTION:INIT,d /OUT:TgcDriver.sys ^
  main.obj queue.obj proctrack.obj comm.obj process.obj objcb.obj fileflt.obj registry.obj network.obj ^
  "%L%\BufferOverflowFastFailK.lib" "%L%\ntoskrnl.lib" "%L%\hal.lib" "%L%\fltMgr.lib" "%L%\fwpkclnt.lib" "%L%\ndis.lib" ^
  || ( popd & exit /b 3 )
del /q *.obj 2>nul
popd
echo Built %OUT%\TgcDriver.sys
endlocal
