#requires -Version 5.1
<#
.SYNOPSIS
  Report container health and P3 table/lease counts. Read-only except optional
  -Wait polling. Writes JSON when -Out is given.
#>
param(
    [switch]$Wait,
    [int]$TimeoutSeconds = 180,
    [string]$Out = ""
)
$ErrorActionPreference = "Continue"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root
$expected = @(
    "p3docker-db-primary","p3docker-db-standby",
    "p3docker-nats-1","p3docker-nats-2","p3docker-nats-3",
    "p3docker-scheduler-1","p3docker-scheduler-2","p3docker-scheduler-3",
    "p3docker-node-1","p3docker-node-2","p3docker-node-3","p3docker-node-4"
)
function Get-Health {
    $rows = @()
    foreach ($c in $expected) {
        $status = (& docker inspect --format '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' $c 2>$null)
        $state = (& docker inspect --format '{{.State.Status}}' $c 2>$null)
        $rows += [pscustomobject]@{ container = $c; exists = [bool]$state; state = "$state"; health = "$status" }
    }
    return $rows
}
$deadline = (Get-Date).AddSeconds($TimeoutSeconds)
do {
    $rows = Get-Health
    $unhealthy = @($rows | Where-Object { -not $_.exists -or $_.state -ne "running" -or $_.health -ne "healthy" })
    if (-not $Wait -or $unhealthy.Count -eq 0) { break }
    Start-Sleep -Seconds 3
} while ((Get-Date) -lt $deadline)
$db = $null
if ($rows | Where-Object { $_.container -eq "p3docker-db-primary" -and $_.health -eq "healthy" }) {
    $db = (& docker exec p3docker-db-primary psql -U p3 -d p3swarm -tAc "SELECT json_build_object('tasks',(SELECT count(*) FROM p3_tasks),'results',(SELECT count(*) FROM p3_results),'effects',(SELECT count(*) FROM p3_side_effect_ledger),'leases',(SELECT count(*) FROM p3_leases),'counter',(SELECT value FROM p3_fencing_counter WHERE id=1),'outbox_pending',(SELECT count(*) FROM p3_outbox WHERE published_at IS NULL));" 2>$null)
}
$report = [pscustomobject]@{
    checked_at = (Get-Date).ToString("o")
    containers = $rows
    unhealthy = @($unhealthy | ForEach-Object { $_.container })
    db = if ($db) { $db | ConvertFrom-Json } else { $null }
}
if ($Out) { $report | ConvertTo-Json -Depth 6 | Set-Content -Path $Out -Encoding utf8 }
$rows | Format-Table -AutoSize
if ($db) { Write-Host "[health] db: $db" }
if ($unhealthy.Count -gt 0) { Write-Host "[health] NOT READY: $($unhealthy.container -join ', ')"; exit 1 }
Write-Host "[health] all expected containers healthy"
exit 0
