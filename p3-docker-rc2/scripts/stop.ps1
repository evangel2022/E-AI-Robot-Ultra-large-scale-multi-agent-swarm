#requires -Version 5.1
<#
.SYNOPSIS
  Stop the P3 Docker RC. By default keeps data volumes; -Volumes removes ONLY
  the p3docker project's named volumes (explicit destructive local-RC reset).
#>
param([switch]$Volumes)
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root
$args = @("compose", "-p", "p3docker", "--env-file", ".env", "-f", "compose.yaml", "down", "--remove-orphans")
if ($Volumes) {
    Write-Host "[stop] WARNING: -Volumes removes p3-pg-*-data, p3-nats-*-data, p3-evidence (p3docker only)."
    $args += "-v"
}
& docker @args
if ($LASTEXITCODE -ne 0) { throw "docker compose down failed (exit $LASTEXITCODE)" }
Write-Host "[stop] done (volumes preserved=$(if ($Volumes) {'no'} else {'yes'}))"
