#requires -Version 5.1
<#
.SYNOPSIS
  Finalize the official Docker RC run: export raw DB tables, capture container
  state, aggregate core/scale/fault/security evidence into summary.json and
  compute the run checksums. READ-ONLY against DB except tools export snapshot.
#>
param(
    [Parameter(Mandatory=$true)][string]$RunId
)
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root
$runDir = Join-Path $root "artifacts/docker-run/$RunId"
New-Item -ItemType Directory -Path $runDir, (Join-Path $runDir "db_export"), (Join-Path $runDir "evidence"), (Join-Path $runDir "logs") -Force | Out-Null
$runMeta = Join-Path $runDir "run_meta.json"
if (-not (Test-Path $runMeta)) { throw "missing run_meta.json" }
# 1. raw DB export via p3-tools (read-only REPEATABLE READ snapshot)
$export = & docker compose -p p3docker --env-file .env -f compose.yaml --profile tools run --rm --no-deps -T p3-tools export --out "/evidence/docker-run/$RunId/db_export" --run-meta "/evidence/docker-run/$RunId/run_meta.json" 2>$null
$exportExit = $LASTEXITCODE
$exportText = ($export -join "`n")
if ($exportExit -ne 0) { throw "export failed exit=$exportExit $exportText" }
# 2. capture container/image/volume/network state (no secrets/config dumps)
& docker ps -a --filter 'name=p3docker' --format '{{json .}}' 2>$null | Set-Content (Join-Path $runDir "containers.jsonl") -Encoding utf8
$ids = @(& docker ps -aq --filter 'name=p3docker')
$inspect = @()
foreach ($id in $ids) { $inspect += (& docker inspect $id 2>$null | ConvertFrom-Json) }
# SECURITY: never write raw `docker inspect` (Config.Env/Args contain the local
# DSN/passwords). Store only a redacted, security-relevant projection.
$sanitized = @()
foreach ($x in $inspect) {
    $net = @()
    if ($x.NetworkSettings -and $x.NetworkSettings.Networks) {
        foreach ($p in $x.NetworkSettings.Networks.PSObject.Properties) { $net += $p.Name }
    }
    $ports = @()
    if ($x.HostConfig -and $x.HostConfig.PortBindings) {
        foreach ($p in $x.HostConfig.PortBindings.PSObject.Properties) { if ($p.Value -and @($p.Value).Count -gt 0) { $ports += $p.Name } }
    }
    $sanitized += [pscustomobject]@{
        Name = $x.Name
        Image = $x.Config.Image
        ConfiguredUser = $x.Config.User
        State = [pscustomobject]@{ Status=$x.State.Status; Running=$x.State.Running; ExitCode=$x.State.ExitCode; Health=$(if($x.State.Health){$x.State.Health.Status}else{$null}); RestartCount=$x.RestartCount }
        HostConfig = [pscustomobject]@{
            Privileged = $x.HostConfig.Privileged
            CapDrop = @($x.HostConfig.CapDrop)
            CapAdd = @($x.HostConfig.CapAdd)
            ReadonlyRootfs = $x.HostConfig.ReadonlyRootfs
            Memory = $x.HostConfig.Memory
            NanoCpus = $x.HostConfig.NanoCpus
            RestartPolicy = $x.HostConfig.RestartPolicy.Name
            PublishedPorts = $ports
            NetworkMode = $x.HostConfig.NetworkMode
        }
        Mounts = @($x.Mounts | ForEach-Object { [pscustomobject]@{ Type=$_.Type; Name=$_.Name; Destination=$_.Destination; RW=$_.RW } })
        Networks = $net
    }
}
$sanitized | ConvertTo-Json -Depth 8 | Set-Content (Join-Path $runDir "container-inspect.json") -Encoding utf8
& docker images --format '{{json .}}' 2>$null | Where-Object { $_ -match 'p3-' } | Set-Content (Join-Path $runDir "images.jsonl") -Encoding utf8
& docker volume ls --format '{{.Name}}' 2>$null | Where-Object { $_ -match '^p3-' } | Set-Content (Join-Path $runDir "volumes.txt") -Encoding utf8
& docker network inspect p3docker-net 2>$null | ConvertFrom-Json | ConvertTo-Json -Depth 8 | Set-Content (Join-Path $runDir "network.json") -Encoding utf8
# 3. infra state snapshot
$db = & docker exec p3docker-db-primary psql -U p3 -d p3swarm -tAc "SELECT json_build_object('counter',(SELECT value FROM p3_fencing_counter WHERE id=1),'tables',(SELECT count(*) FROM information_schema.tables WHERE table_schema='public' AND table_name LIKE 'p3_%'),'active_agents',(SELECT count(*) FROM p3_agents WHERE status='ACTIVE'),'active_schedulers',(SELECT count(*) FROM p3_schedulers WHERE status='ACTIVE'),'replication',(SELECT coalesce(json_agg(json_build_object('app',application_name,'state',state,'sync',sync_state)),'[]'::json) FROM pg_stat_replication),'standby_in_recovery',(SELECT pg_is_in_recovery() FROM dblink('dbname=p3swarm host=p3-postgres-standby user=p3 password=' || current_setting('p3.dummy','true') || '', 'SELECT pg_is_in_recovery()') AS t(x bool)));" 2>$null
$infra = [ordered]@{ captured_at = (Get-Date).ToString("o"); export_exit = $exportExit; export_stdout = $exportText.Trim() }
try {
  $alive = & docker exec p3docker-db-primary psql -U p3 -d p3swarm -tAc "SELECT json_build_object('counter',(SELECT value FROM p3_fencing_counter WHERE id=1),'tables',(SELECT count(*) FROM information_schema.tables WHERE table_schema='public' AND table_name LIKE 'p3_%'),'active_agents',(SELECT count(*) FROM p3_agents WHERE status='ACTIVE'),'active_schedulers',(SELECT count(*) FROM p3_schedulers WHERE status='ACTIVE'),'replication',(SELECT coalesce(json_agg(json_build_object('app',application_name,'state',state,'sync',sync_state)),'[]'::json) FROM pg_stat_replication));"
  $infra.db = $alive | ConvertFrom-Json
} catch { $infra.db_error = $_.Exception.Message }
try {
  $standby = & docker exec p3docker-db-standby psql -U p3 -d p3swarm -tAc "SELECT json_build_object('in_recovery',pg_is_in_recovery(),'wal_receiver',(SELECT status FROM pg_stat_wal_receiver LIMIT 1));"
  $infra.standby = $standby | ConvertFrom-Json
} catch { $infra.standby_error = $_.Exception.Message }
try {
  $nats = & docker exec p3docker-nats-1 wget -qO- http://127.0.0.1:8222/routez 2>$null
  $infra.nats_n1 = ($nats -join "`n") | ConvertFrom-Json
} catch {}
$infra | ConvertTo-Json -Depth 8 | Set-Content (Join-Path $runDir "infra-state.json") -Encoding utf8
# 4. aggregate summary
function Read-Json([string]$p) { if (Test-Path $p) { return (Get-Content $p -Raw | ConvertFrom-Json) } else { return $null } }
$core = Read-Json (Join-Path $runDir "core.json")
$scale = Read-Json (Join-Path $runDir "scale.json")
$faults = Read-Json (Join-Path $root "artifacts/faults/$RunId/summary.json")
$security = Read-Json (Join-Path $root "artifacts/security/$RunId/summary.json")
$checks = @()
if ($core -and $core.checks) { $checks += @($core.checks | ForEach-Object { [pscustomobject]@{ group="core"; name=$_.name; pass=$_.pass; detail=$_.detail } }) }
if ($scale -and $scale.checks) { $checks += @($scale.checks | ForEach-Object { [pscustomobject]@{ group="scale_soak"; name=$_.name; pass=$_.pass; detail=$_.detail } }) }
$summary = [ordered]@{
  run_id = $RunId
  label = "DOCKER_CONTAINER_SINGLE_HOST"
  scope = "Single Windows host + Docker Desktop Linux engine; multi-container same-host; NOT real multi-host"
  final_rc_verdict = "TBD_AFTER_INDEPENDENT_VERIFY"
  generated_at = (Get-Date).ToString("o")
  run_meta = (Get-Content $runMeta -Raw | ConvertFrom-Json)
  core = $core
  scale = $scale
  faults = $faults
  security = $security
  checks = $checks
  core_checks_total = if ($core) { @($core.checks).Count } else { 0 }
  core_checks_failed = if ($core) { @($core.checks | Where-Object { -not $_.pass }).Count } else { 0 }
  scale_checks_total = if ($scale) { @($scale.checks).Count } else { 0 }
  scale_checks_failed = if ($scale) { @($scale.checks | Where-Object { -not $_.pass }).Count } else { 0 }
}
$summary | ConvertTo-Json -Depth 16 | Set-Content (Join-Path $runDir "summary.json") -Encoding utf8
Write-Host "[finalize] exported and summarized $RunId; core=$($summary.core_checks_total) failed=$($summary.core_checks_failed); scale=$($summary.scale_checks_total) failed=$($summary.scale_checks_failed); faults=$(if($faults){$faults.PSObject.Properties.Name -join ','}else{'MISSING'}); security=$(if($security){'present'}else{'MISSING'})"
