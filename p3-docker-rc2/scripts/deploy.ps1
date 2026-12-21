#requires -Version 5.1
<#
.SYNOPSIS
  Build images and deploy the P3 Docker RC (single-host Docker Desktop).
  Does NOT publish images, touch Git, or modify host network/firewall.
#>
param(
    [switch]$NoBuild,
    [switch]$Wait,
    [int]$TimeoutSeconds = 300
)
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root
if (-not (Test-Path ".env")) {
    # Generate random local-only credentials instead of shipping/using defaults.
    $dbPw = ([guid]::NewGuid().ToString("N") + [guid]::NewGuid().ToString("N")).Substring(0, 24)
    $replPw = ([guid]::NewGuid().ToString("N") + [guid]::NewGuid().ToString("N")).Substring(0, 24)
    $envText = Get-Content ".env.example" -Raw
    $envText = $envText.Replace("change-me-local-p3-db-password", $dbPw).Replace("change-me-local-repl-password", $replPw)
    [System.IO.File]::WriteAllText((Join-Path $root ".env"), $envText, [System.Text.Encoding]::ASCII)
    Write-Host "[deploy] .env generated with random local credentials (not committed; never reuse in production)."
}
if ((Get-Content ".env" -Raw) -match "change-me-local") {
    throw ".env still contains placeholder credentials; generate real random local values (delete .env and re-run, or edit it) before deploying."
}
$args = @("compose", "-p", "p3docker", "--env-file", ".env", "-f", "compose.yaml", "up", "-d")
if (-not $NoBuild) { $args += "--build" }
Write-Host "[deploy] docker $($args -join ' ')"
& docker @args
if ($LASTEXITCODE -ne 0) { throw "docker compose up failed (exit $LASTEXITCODE)" }
if ($Wait) {
    & pwsh -NoProfile -File (Join-Path $PSScriptRoot "health.ps1") -Wait -TimeoutSeconds $TimeoutSeconds
    if ($LASTEXITCODE -ne 0) { throw "health wait failed" }
}
Write-Host "[deploy] done. Containers: p3docker-db-primary, p3docker-db-standby, p3docker-nats-1..3, p3docker-scheduler-1..3, p3docker-node-1..4"
Write-Host "[deploy] next: pwsh -File scripts/health.ps1 ; tests: tests/container-suite.ps1"
