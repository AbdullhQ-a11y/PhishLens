@echo off
cd /d "%~dp0"
py -3 -V >nul 2>&1
if not errorlevel 1 (
  py -3 app.py
  goto done
)
python -V >nul 2>&1
if not errorlevel 1 (
  python app.py
  goto done
)
for /f "delims=" %%P in ('powershell -NoProfile -Command "(Get-AppxPackage OpenAI.CodexPrimaryRuntime* | Select-Object -First 1).InstallLocation"') do (
  if exist "%%P\dependencies\python\python.exe" (
    "%%P\dependencies\python\python.exe" app.py
    goto done
  )
)
echo Install Python 3.11 or newer from python.org and enable PATH.
:done
pause
