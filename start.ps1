# Start the CyberShield AI backend and frontend in separate windows.
#
#   .\start.ps1
#   .\start.ps1 -NoBrowser
#
# Close the two windows to stop the servers.

param(
    [switch]$NoBrowser
)

$ErrorActionPreference = "Stop"
$root = $PSScriptRoot

if (-not (Get-Command python -ErrorAction SilentlyContinue)) {
    throw "Python was not found on PATH."
}
if (-not (Get-Command npm -ErrorAction SilentlyContinue)) {
    throw "npm was not found on PATH."
}

function Test-PortInUse([int]$Port) {
    return [bool](Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue)
}

if (Test-PortInUse 8000) {
    Write-Host "Backend already listening on port 8000; skipping launch."
} else {
    Write-Host "Starting backend on http://127.0.0.1:8000 ..."
    $backendCmd = "Set-Location -LiteralPath '$root\backend'; python -m uvicorn app.main:app --reload --port 8000"
    Start-Process -FilePath "powershell" -ArgumentList @("-NoExit", "-Command", $backendCmd)
}

if (Test-PortInUse 5173) {
    Write-Host "Frontend already listening on port 5173; skipping launch."
} else {
    Write-Host "Starting frontend on http://127.0.0.1:5173 ..."
    $frontendCmd = "Set-Location -LiteralPath '$root\frontend'; npm run dev"
    Start-Process -FilePath "powershell" -ArgumentList @("-NoExit", "-Command", $frontendCmd)
}

if (-not $NoBrowser) {
    Start-Sleep -Seconds 4
    Start-Process "http://127.0.0.1:5173"
}

Write-Host ""
Write-Host "UI:  http://127.0.0.1:5173"
Write-Host "API: http://127.0.0.1:8000/docs"
