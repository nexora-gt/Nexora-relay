# Build and run the Nexora relay natively.
#
# Requirements: Go 1.27+.
#
# Environment overrides:
#   NEXORA_RELAY_EXTERNAL_URL   http://localhost:19090
#   NEXORA_RELAY_REGISTRATION_TOKEN
#   NEXORA_RELAY_ADMIN_TOKEN
#   NEXORA_RELAY_CONFIG         path to a JSON config (defaults to configs\relay.local.json, then configs\relay.example.json)
#
# Usage:
#   .\scripts\quickstart.ps1                 # build and start
#   .\scripts\quickstart.ps1 -BuildOnly      # build binary only

param(
  [switch]$BuildOnly
)

$ErrorActionPreference = "Stop"
Set-Location (Join-Path $PSScriptRoot "..")

if (-not (Get-Command "go" -ErrorAction SilentlyContinue)) {
  throw "Missing required command: go"
}

New-Item -ItemType Directory -Force "bin" | Out-Null
$isWindowsHost = ([System.IO.Path]::DirectorySeparatorChar -eq '\') -or ($env:OS -eq "Windows_NT")
$bin = if ($isWindowsHost) { "bin/nexora-relay.exe" } else { "bin/nexora-relay" }

Write-Host "==> Building relay binary ($bin)"
go build -trimpath -o $bin ./cmd/nexora-relay
if ($LASTEXITCODE -ne 0) { throw "go build failed" }

if ($BuildOnly) {
  Write-Host "Built $bin"
  exit 0
}

$config = $env:NEXORA_RELAY_CONFIG
if (-not $config) {
  if (Test-Path "configs/relay.local.json") {
    $config = "configs/relay.local.json"
  } else {
    $config = "configs/relay.example.json"
  }
}

if (-not $env:NEXORA_RELAY_EXTERNAL_URL) { $env:NEXORA_RELAY_EXTERNAL_URL = "http://localhost:19090" }
$base = $env:NEXORA_RELAY_EXTERNAL_URL.TrimEnd('/')
Write-Host "==> Starting Nexora relay"
Write-Host "    URL:     $env:NEXORA_RELAY_EXTERNAL_URL"
Write-Host "    Config:  $config"
Write-Host "    Admin:   $base/admin (set admin_token to enable)"
Write-Host "    Health:  $base/healthz"

$binPath = Join-Path (Get-Location) $bin
& $binPath --config $config
exit $LASTEXITCODE
