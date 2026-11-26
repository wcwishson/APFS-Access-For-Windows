@echo off
setlocal
set "APP_DIR=%~dp0artifacts\publish\click-run"
if /I not "%APFSACCESS_VISIBLE_CONSOLE%"=="1" if exist "%APP_DIR%\Run_APFS_Access_Silent.vbs" (
  wscript.exe "%APP_DIR%\Run_APFS_Access_Silent.vbs"
  exit /b %ERRORLEVEL%
)
if /I not "%APFSACCESS_VISIBLE_CONSOLE%"=="1" if /I not "%APFSACCESS_LAUNCHED_MINIMIZED%"=="1" (
  set "APFSACCESS_LAUNCHED_MINIMIZED=1"
  start "" /min "%~f0" %*
  exit /b
)
cd /d "%~dp0"
set "APP_DIR=%~dp0artifacts\publish\click-run"
if not exist "%APP_DIR%\ApfsAccess.Tray.exe" (
  echo APFS Access app is not published yet.
  echo Build it with:
  echo   pwsh -NoProfile -File .\build\publish.ps1 -Configuration Release -Runtime win-x64 -SMBLibrarySourceRoot ^<path-to-SMBLibrary^>
  if /I not "%APFSACCESS_NONINTERACTIVE%"=="1" pause
  exit /b 1
)
start "" /D "%APP_DIR%" "%APP_DIR%\ApfsAccess.Tray.exe"
