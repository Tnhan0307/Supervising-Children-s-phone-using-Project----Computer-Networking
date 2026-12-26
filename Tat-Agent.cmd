@echo off
setlocal
pushd "%~dp0" || exit /b 1
set "PYTHONPATH="
"%ProgramFiles%\Python314\python.exe" -B -m tools.start_paired_agent --stop
set "AgentExitCode=%ERRORLEVEL%"
if not "%AgentExitCode%"=="0" pause
popd
exit /b %AgentExitCode%
