@echo off
setlocal
set "PYTHONPATH="
pushd "%~dp0" || exit /b 1

if exist ".venv\Scripts\python.exe" goto install
py -3 -c "import sys; sys.exit(sys.version_info < (3, 11))" >nul 2>&1
if not errorlevel 1 (
    py -3 -m venv .venv
    if errorlevel 1 goto failed
    goto install
)
python -c "import sys; sys.exit(sys.version_info < (3, 11))" >nul 2>&1
if errorlevel 1 (
    echo Cai Python 3.11 tro len, sau do mo lai Chay-demo.cmd.
    goto failed
)
python -m venv .venv
if errorlevel 1 goto failed

:install
if not exist ".venv\openguard-demo.ready" (
    ".venv\Scripts\python.exe" -m tools.install_web_demo
    if errorlevel 1 goto failed
    type nul > ".venv\openguard-demo.ready"
)

".venv\Scripts\python.exe" -m tools.run_web_demo
if errorlevel 1 goto failed
popd
exit /b 0

:failed
echo.
echo Khong mo duoc demo. Xem dong loi phia tren.
popd
pause
exit /b 1
