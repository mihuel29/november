@echo off
setlocal
cd /d "%~dp0"
for %%I in ("..\.tools") do set "TOOLS=%%~fI"
set "ANDROID_HOME=%TOOLS%\android-sdk"
set "ANDROID_USER_HOME=%TOOLS%\android-user"
set "GRADLE_USER_HOME=%TOOLS%\gradle-home"
call gradlew.bat --console plain %*
exit /b %ERRORLEVEL%
