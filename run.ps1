# TraceSure one-click start (Windows PowerShell)
# First run creates a virtual environment at a SHORT path (onnxruntime fails on long Windows paths).
$venv = "$env:USERPROFILE\.venvs\tracesure"
$py = "$venv\Scripts\python.exe"
Set-Location $PSScriptRoot
if (-not (Test-Path $py)) {
    Write-Host "Creating environment at $venv ..."
    python -m venv $venv
    & $py -m pip install --upgrade pip
    & $py -m pip install -r requirements.txt
}
if (-not (Test-Path "demo\case_shop_theft")) {
    Write-Host "Generating synthetic demo case ..."
    & $py demo\make_demo.py
}
Write-Host "TraceSure running at http://127.0.0.1:8000  (Ctrl+C to stop)"
Start-Process "http://127.0.0.1:8000"
& $py -m uvicorn app.main:app --host 127.0.0.1 --port 8000
