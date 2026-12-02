@echo off
setlocal
cd /d "%~dp0"
set "EXTSECURE_OPS_PYTHON=%~dp0.private\dbops-venv\Scripts\python.exe"
if not exist "%EXTSECURE_OPS_PYTHON%" (
  echo The private database operator environment is missing. See docs\Database Operations.md.
  exit /b 1
)
"%EXTSECURE_OPS_PYTHON%" "%~dp0scripts\database_ops.py" backup --verify-restore
exit /b %ERRORLEVEL%
