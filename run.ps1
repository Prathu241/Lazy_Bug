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
# use the first free port (8000 is often taken by other local servers)
$port = 8000
foreach ($p in 8000, 8080, 8090, 8765) {
    if (-not (Get-NetTCPConnection -LocalPort $p -State Listen -ErrorAction SilentlyContinue)) { $port = $p; break }
}
Write-Host "TraceSure running at http://127.0.0.1:$port  (Ctrl+C to stop)"
Start-Process "http://127.0.0.1:$port"
& $py -m uvicorn app.main:app --host 127.0.0.1 --port $port
