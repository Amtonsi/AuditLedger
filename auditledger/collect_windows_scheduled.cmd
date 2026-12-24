@echo off
setlocal DisableDelayedExpansion
rem Запускайте локально под учётной записью, назначенной этой задаче. Храните отдельный каталог вывода для каждого узла.
if /i "%~1"=="wsh" goto setup
if /i "%~1"=="powershell" goto setup
if /i "%~1"=="powershell-gzip" goto setup
goto usage

:setup
if "%~2"=="" goto usage
set "MODE=%~1"
set "DESTINATION=%~f2"
if not exist "%DESTINATION%\." (
    echo Snapshot output folder is missing or inaccessible. 1>&2
    exit /b 3
)
set "RUN_ID=%RANDOM%-%RANDOM%-%RANDOM%"
set "STAGE=%DESTINATION%\snapshot-%RUN_ID%.pending"
set "RUN_LOG=%DESTINATION%\snapshot-%RUN_ID%.log"
set "SNAPSHOT_NAME=snapshot.json"
set "COMPRESSION="
if /i "%MODE%"=="powershell-gzip" (
    set "SNAPSHOT_NAME=snapshot.json.gz"
    set "COMPRESSION=-Gzip"
)
if /i "%MODE%"=="wsh" goto legacy

"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -NonInteractive -File "%~dp0collect_windows_snapshot.ps1" -Output "%STAGE%" %COMPRESSION% > "%RUN_LOG%" 2>&1
set "STATUS=%ERRORLEVEL%"
goto finish

:legacy
"%SystemRoot%\System32\cscript.exe" //B //NoLogo "%~dp0windows_legacy_inventory.js" --snapshot --files --output "%STAGE%" > "%RUN_LOG%" 2>&1
set "STATUS=%ERRORLEVEL%"

:finish
if not "%STATUS%"=="0" goto publish_log
if not exist "%STAGE%" (
    set "STATUS=4"
    goto publish_log
)
move /y "%STAGE%" "%DESTINATION%\%SNAPSHOT_NAME%" >> "%RUN_LOG%" 2>&1
set "STATUS=%ERRORLEVEL%"

:publish_log
>> "%RUN_LOG%" echo Collector exit code: %STATUS%
move /y "%RUN_LOG%" "%DESTINATION%\snapshot.log" >nul 2>&1
if errorlevel 1 if "%STATUS%"=="0" set "STATUS=5"
exit /b %STATUS%

:usage
echo Usage: collect_windows_scheduled.cmd wsh^|powershell^|powershell-gzip "C:\Path\To\ThisHost" 1>&2
exit /b 2
