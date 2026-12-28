# Sets up the lab on first use, then opens the dashboard.
# The virtual environment lives in your user folder because Windows path limits can break it inside a deep project folder.
$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot
$venv = Join-Path $HOME '.venvs\phishing-soc-lab'
$python = Join-Path $venv 'Scripts\python.exe'
$marker = Join-Path $venv 'installed.txt'
$wanted = (Get-FileHash requirements.txt).Hash
if (-not (Test-Path $python)) {
    Write-Host 'Creating the Python environment...'
    python -m venv $venv
    if ($LASTEXITCODE -ne 0) { throw 'Python 3.11 or later is needed. Install it from python.org and run this again.' }
}
if (-not (Test-Path $marker) -or (Get-Content $marker) -ne $wanted) {
    Write-Host 'Installing packages (first run only)...'
    & $python -m pip install --quiet --disable-pip-version-check -r requirements.txt
    if ($LASTEXITCODE -ne 0) { throw 'Package installation failed. Check the internet connection and run this again.' }
    Set-Content $marker $wanted
}
if (-not (Test-Path 'data\lab.db')) { & $python scripts\build_lab.py }
& $python -m streamlit run app\dashboard\main.py @args
