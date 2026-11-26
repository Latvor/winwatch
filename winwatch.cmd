@echo off
setlocal
rem Invoke the executable in the installed package, preserving the caller's arguments and exit status.
rem Started by a quoted bare name, cmd sets %~dp0 to the working folder, not this file's: then look this file up on PATH.
set "here=%~dp0"
if not exist "%here%winwatch.exe" for %%I in ("%~nx0") do set "here=%%~dp$PATH:I"
"%here%winwatch.exe" %* & call exit /b %%ERRORLEVEL%%
