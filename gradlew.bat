@echo off
setlocal
where gradle >nul 2>nul
if %ERRORLEVEL% EQU 0 (
  gradle %*
  exit /b %ERRORLEVEL%
)
echo Gradle 8.14.8 is not installed. Run this project from Android Studio or install Gradle 8.14.8 and retry.
exit /b 1
