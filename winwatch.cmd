@echo off
rem Invoke the executable in the installed package, preserving the caller's arguments and exit status.
"%~dp0winwatch.exe" %*
exit /b %ERRORLEVEL%
