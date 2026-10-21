# Fetch the pinned third-party sources into benchmarks\third_party (see THIRD_PARTY.md).
# Run from anywhere:  .\scripts\fetch_third_party.ps1
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$tp = Join-Path $root "benchmarks\third_party"
New-Item -ItemType Directory -Force $tp | Out-Null
Set-Location $tp

if (-not (Test-Path "PQClean")) { git clone https://github.com/PQClean/PQClean.git }
git -C PQClean checkout 0586a824fc0d49df0b6b6e9179d8d15d06d0974f

if (-not (Test-Path "pico-sdk")) { git clone https://github.com/raspberrypi/pico-sdk.git }
git -C pico-sdk checkout 079c6f39023649b154152db30f1d781e884879bc
git -C pico-sdk submodule update --init lib/mbedtls lib/tinyusb
Write-Host "Done. Third-party sources are in benchmarks\third_party"
