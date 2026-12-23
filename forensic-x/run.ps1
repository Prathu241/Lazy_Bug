# FORENSIC-X one-click start (Windows PowerShell). Uses the same short-path venv as TraceSure.
$venv = "$env:USERPROFILE\.venvs\tracesure"
$py = "$venv\Scripts\python.exe"
Set-Location $PSScriptRoot
if (-not (Test-Path $py)) { python -m venv $venv }
& $py -c "import pytsk3, psutil, fastapi" 2>$null
if ($LASTEXITCODE -ne 0) { & $py -m pip install -r requirements.txt }
if (-not (Test-Path "data\test_images\disk_fat16.img")) {
    Write-Host "Generating synthetic test images ..."
    & $py tests\make_test_images.py | Out-Null
}
Write-Host "FORENSIC-X running at http://127.0.0.1:8100  (Ctrl+C to stop)"
Start-Process "http://127.0.0.1:8100"
& $py -m uvicorn backend.main:app --host 127.0.0.1 --port 8100
