# Build the CyberShield AI Windows desktop application.
#
#   .\build_app.ps1              # build the app folder
#   .\build_app.ps1 -Zip         # also produce a portable .zip
#   .\build_app.ps1 -SkipDeps    # reuse the existing .build-venv
#   .\build_app.ps1 -SkipFrontend
#
# The build uses an isolated Python 3.13 virtual environment because PyInstaller
# and pywebview have the most reliable Windows support there.

param(
    [switch]$SkipFrontend,
    [switch]$SkipDeps,
    [switch]$Zip
)

$ErrorActionPreference = "Stop"
$root = $PSScriptRoot
$venv = Join-Path $root ".build-venv"
$python = Join-Path $venv "Scripts\python.exe"

if (-not (Test-Path $python)) {
    Write-Host "Creating the build virtual environment..."
    $created = $false
    if (Get-Command py -ErrorAction SilentlyContinue) {
        & py -3.13 --version 2>$null | Out-Null
        if ($LASTEXITCODE -eq 0) {
            & py -3.13 -m venv $venv
            $created = $true
        }
    }
    if (-not $created) {
        & python -m venv $venv
    }
}

if (-not $SkipDeps) {
    Write-Host "Installing build dependencies..."
    & $python -m pip install --upgrade pip
    & $python -m pip install -r (Join-Path $root "backend\requirements.txt") pyinstaller pywebview pillow
}

Write-Host "Generating the application icon..."
& $python (Join-Path $root "scripts\make_icon.py")

if (-not $SkipFrontend) {
    Write-Host "Building the React console..."
    Push-Location (Join-Path $root "frontend")
    try {
        if (-not (Test-Path "node_modules")) {
            npm ci
        }
        npm run build
    } finally {
        Pop-Location
    }
}

if (-not (Test-Path (Join-Path $root "frontend\dist\index.html"))) {
    throw "frontend/dist/index.html is missing. Build the frontend first."
}

Write-Host "Packaging the desktop application..."
Push-Location $root
try {
    & $python -m PyInstaller --noconfirm --clean "CyberShieldAI.spec"
} finally {
    Pop-Location
}

$outDir = Join-Path $root "dist\CyberShieldAI"
$exe = Join-Path $outDir "CyberShieldAI.exe"
if (-not (Test-Path $exe)) {
    throw "Build did not produce $exe"
}

Copy-Item (Join-Path $root ".env.example") (Join-Path $outDir ".env.example") -Force
Copy-Item (Join-Path $root "README.md") (Join-Path $outDir "README.md") -Force
Copy-Item (Join-Path $root "LICENSE") (Join-Path $outDir "LICENSE") -Force
$guide = Join-Path $root "docs\guides\CyberShield-AI-First-10-Minutes.pdf"
if (Test-Path $guide) {
    Copy-Item $guide (Join-Path $outDir "CyberShield-AI-First-10-Minutes.pdf") -Force
}

if ($Zip) {
    $zipPath = Join-Path $root "dist\CyberShieldAI-windows-x64.zip"
    if (Test-Path $zipPath) { Remove-Item $zipPath -Force }
    Compress-Archive -Path (Join-Path $outDir "*") -DestinationPath $zipPath
    Write-Host "Wrote $zipPath"
}

$sizeMb = [math]::Round(
    ((Get-ChildItem $outDir -Recurse -File | Measure-Object Length -Sum).Sum / 1MB), 1
)
Write-Host ""
Write-Host "Built: $exe"
Write-Host "Size:  $sizeMb MB"
Write-Host "Data (database, logs, optional .env) is stored in the same folder as the exe."
