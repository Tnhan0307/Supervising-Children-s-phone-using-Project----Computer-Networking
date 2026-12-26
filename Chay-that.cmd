@echo off
setlocal
pushd "%~dp0" || exit /b 1
set "PYTHONPATH="
set "AgentPython=%ProgramFiles%\Python314\python.exe"
if not exist "%AgentPython%" (
  echo Khong tim thay Python global tai "%AgentPython%".
  popd
  exit /b 1
)
"%AgentPython%" -B -m tools.run_live %*
set "WebExitCode=%ERRORLEVEL%"
popd
exit /b %WebExitCode%
