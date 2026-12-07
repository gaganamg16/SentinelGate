@echo off
setlocal
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  echo Creating Python virtual environment...
  py -3 -m venv .venv
  if errorlevel 1 goto error
)
echo Installing/updating dependencies...
.venv\Scripts\python.exe -m pip install --upgrade pip
.venv\Scripts\python.exe -m pip install -r requirements.txt
if errorlevel 1 goto error
echo.
echo Starting SentinelGate demo. Open http://localhost:8080/ in your browser.
.venv\Scripts\python.exe run_demo.py
goto end
:error
echo.
echo Setup failed. Check that Python 3.10+ is installed and try again.
pause
:end
endlocal
