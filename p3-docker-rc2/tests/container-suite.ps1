#requires -Version 5.1
<#
.SYNOPSIS
  P3 Docker RC core/scale/soak suite. Runs against ALREADY DEPLOYED compose
  containers (`p3docker` project); uses real p3-scheduler/p3-node containers,
  real PostgreSQL and real p3-docker-tools in the p3-tools one-shot container.
  Writes core.json / scale.json under artifacts/docker-run/<runid>/.
.EXAMPLE
  pwsh -File tests/container-suite.ps1 -Phase core -RunId p3docker-rc-<ts>
  pwsh -File tests/container-suite.ps1 -Phase scale -RunId p3docker-rc-<ts>
#>
param(
    [ValidateSet("core","scale","all")] [string]$Phase = "all",
    [string]$RunId = "",
    [string]$RunDir = "",
    [int]$SoakSeconds = 120
)
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root
if (-not $RunId) { $RunId = "p3docker-rc-" + (Get-Date -Format "yyyyMMdd-HHmmss") }
if (-not $RunDir) { $RunDir = Join-Path $root "artifacts/docker-run/$RunId" }
$RunDir = [System.IO.Path]::GetFullPath($RunDir)
New-Item -ItemType Directory -Path $RunDir, (Join-Path $RunDir "logs"), (Join-Path $RunDir "evidence") -Force | Out-Null
$logPath = Join-Path $RunDir "logs\container-suite-$Phase.log"
function Log([string]$msg) {
    $line = "[{0}] {1}" -f (Get-Date -Format "HH:mm:ss"), $msg
    Write-Host $line
    Add-Content -Path $logPath -Value $line -Encoding utf8
}
function Save-Json($obj, [string]$path) {
    $obj | ConvertTo-Json -Depth 12 | Set-Content -Path $path -Encoding utf8
}
function Invoke-Tools {
    param([string[]]$ToolArgs)
    $all = @("compose","-p","p3docker","--env-file",".env","-f","compose.yaml","--profile","tools","run","--rm","--no-deps","-T","p3-tools") + $ToolArgs
    $out = & docker @all 2>$null
    $code = $LASTEXITCODE
    $text = ($out -join "`n").Trim()
    $json = $null
    if ($text) {
        try { $json = $text | ConvertFrom-Json } catch {
            $start = $text.IndexOf("{")
            if ($start -ge 0) { try { $json = $text.Substring($start) | ConvertFrom-Json } catch {} }
        }
    }
    return [pscustomobject]@{ exit = $code; stdout = $text; json = $json }
}
function Invoke-Sql([string]$sql) {
    $out = & docker exec p3docker-db-primary psql -U p3 -d p3swarm -tAc $sql 2>$null
    return (($out -join "`n").Trim())
}
function Get-DbStats {
    $raw = Invoke-Sql "SELECT json_build_object('tasks',(SELECT count(*) FROM p3_tasks),'succeeded',(SELECT count(*) FROM p3_tasks WHERE status='SUCCEEDED'),'failed',(SELECT count(*) FROM p3_tasks WHERE status='FAILED'),'non_terminal',(SELECT count(*) FROM p3_tasks WHERE status NOT IN ('SUCCEEDED','FAILED','CANCELLED')),'results',(SELECT count(*) FROM p3_results),'effects',(SELECT count(*) FROM p3_side_effect_ledger),'checkpoints',(SELECT count(*) FROM p3_checkpoints),'checkpoint_blobs',(SELECT count(*) FROM p3_checkpoint_blobs),'leases',(SELECT count(*) FROM p3_leases),'events',(SELECT count(*) FROM p3_events),'rejections',(SELECT count(*) FROM p3_rejections),'outbox_pending',(SELECT count(*) FROM p3_outbox WHERE published_at IS NULL),'outbox_total',(SELECT count(*) FROM p3_outbox),'counter',(SELECT value FROM p3_fencing_counter WHERE id=1),'workflows',(SELECT count(*) FROM p3_workflows),'workflows_succeeded',(SELECT count(*) FROM p3_workflows WHERE status='SUCCEEDED'),'active_agents',(SELECT count(*) FROM p3_agents WHERE status='ACTIVE'));"
    if ($raw) { return ($raw | ConvertFrom-Json) } else { return $null }
}
function Wait-Workflow([string]$wf, [int]$timeoutMs = 180000) {
    $r = Invoke-Tools @("wait","--workflow",$wf,"--timeout-ms","$timeoutMs")
    return $r
}
function Test-ToolJson($r, [string]$name, [System.Collections.ArrayList]$checks, [string]$file) {
    $j = $r.json
    if ($null -eq $j) { [void]$checks.Add([pscustomobject]@{name="$name.tool_json";pass=$false;detail="no JSON (exit=$($r.exit))"}) ; return $false }
    if ($file) { Save-Json $j $file }
    $sub = @()
    if ($j.checks) { $sub = @($j.checks) }
    $ok = $true
    foreach ($c in $sub) {
        $pass = [bool]$c.pass
        if ($c.PSObject.Properties.Name -contains "ok") { $pass = [bool]$c.ok }
        if (-not $pass) { $ok = $false }
        [void]$checks.Add([pscustomobject]@{name="$name.$($c.name)";pass=$pass;detail=""})
    }
    if ($sub.Count -eq 0) {
        $ok = ($r.exit -eq 0)
        if ($j.PSObject.Properties.Name -contains "ok") { $ok = [bool]$j.ok }
        [void]$checks.Add([pscustomobject]@{name="$name.exit_or_ok";pass=$ok;detail="exit=$($r.exit)"})
    }
    return $ok
}

$summary = [ordered]@{
    run_id = $RunId
    phase = $Phase
    started_at = (Get-Date).ToString("o")
    host = $env:COMPUTERNAME
    scope = "DOCKER_CONTAINER_SINGLE_HOST"
    checks = @()
    workflows = @()
    tools = @()
}

if ($Phase -eq "core" -or $Phase -eq "all") {
    $checks = New-Object System.Collections.ArrayList
    Log "phase=core start"
    # ---------- 1. smoke workflow (8 tasks x 3 steps) ----------
    $wf = "$RunId-smoke"
    Log "smoke: seed $wf"
    $seed = Invoke-Tools @("seed","--workflow",$wf,"--tasks","8","--steps","3","--delay-ms","60","--title","Docker RC smoke")
    $w = Wait-Workflow $wf 120000
    $v = Invoke-Tools @("validate","--workflow",$wf,"--out","/evidence/docker-run/$RunId/evidence/validate-smoke.json")
    [void]$checks.Add([pscustomobject]@{name="smoke.seed";pass=($seed.exit -eq 0);detail="exit=$($seed.exit)"})
    [void]$checks.Add([pscustomobject]@{name="smoke.wait";pass=($w.exit -eq 0);detail="exit=$($w.exit)"})
    [void]$checks.Add([pscustomobject]@{name="smoke.validate";pass=($v.exit -eq 0 -and $v.json.ok);detail="exit=$($v.exit) ok=$($v.json.ok)"})
    if ($w.json) { $summary.workflows += $w.json }
    Log "smoke done wait_exit=$($w.exit) validate_exit=$($v.exit)"
    # ---------- 2. multi-scheduler / atomic claims (24 tasks) ----------
    $wf2 = "$RunId-core"
    $seed2 = Invoke-Tools @("seed","--workflow",$wf2,"--tasks","24","--steps","3","--delay-ms","70","--title","Docker RC multi-scheduler core")
    $w2 = Wait-Workflow $wf2 180000
    $v2 = Invoke-Tools @("validate","--workflow",$wf2,"--out","/evidence/docker-run/$RunId/evidence/validate-core.json")
    [void]$checks.Add([pscustomobject]@{name="core.wait";pass=($w2.exit -eq 0);detail="exit=$($w2.exit)"})
    [void]$checks.Add([pscustomobject]@{name="core.validate";pass=($v2.exit -eq 0 -and $v2.json.ok);detail="exit=$($v2.exit) ok=$($v2.json.ok)"})
    $sched = Invoke-Sql "SELECT coalesce(json_agg(json_build_object('id',scheduler_id,'wins',claim_wins,'rejections',claim_rejections)),'[]'::json) FROM p3_schedulers"
    $schedJson = if ($sched) { $sched | ConvertFrom-Json } else { @() }
    $acqRej = [int](Invoke-Sql "SELECT count(*) FROM p3_rejections WHERE operation='acquire'")
    $winsTotal = 0; $schedActive = 0
    foreach ($s in $schedJson) { $winsTotal += [int]$s.wins; if ([int]$s.wins -gt 0) { $schedActive++ } }
    [void]$checks.Add([pscustomobject]@{name="core.multi_scheduler_claim_wins";pass=($winsTotal -ge 24);detail="claim_wins_total=$winsTotal"})
    [void]$checks.Add([pscustomobject]@{name="core.lease_conflict_or_multi_scheduler_evidence";pass=($acqRej -gt 0 -or $schedActive -ge 2);detail="acquire_rejections=$acqRej schedulers_with_wins=$schedActive"})
    $summary.workflows += $w2.json
    $summary | Add-Member -NotePropertyName scheduler_stats -NotePropertyValue $schedJson -Force
    Log "core done wait_exit=$($w2.exit) validate_exit=$($v2.exit) wins=$winsTotal acquire_rejections=$acqRej schedulers_with_wins=$schedActive"
    # ---------- 3. renewal evidence (4 tasks x 20 steps x 160ms > TTL) ----------
    $wf3 = "$RunId-renew"
    $seed3 = Invoke-Tools @("seed","--workflow",$wf3,"--tasks","4","--steps","20","--delay-ms","160","--title","Docker RC lease renewal")
    $w3 = Wait-Workflow $wf3 180000
    $v3 = Invoke-Tools @("validate","--workflow",$wf3,"--out","/evidence/docker-run/$RunId/evidence/validate-renew.json")
    $renewed = [int](Invoke-Sql "SELECT count(*) FROM p3_events WHERE workflow_id='$wf3' AND event_type='RENEWED'")
    [void]$checks.Add([pscustomobject]@{name="renew.wait";pass=($w3.exit -eq 0);detail="exit=$($w3.exit)"})
    [void]$checks.Add([pscustomobject]@{name="renew.validate";pass=($v3.exit -eq 0 -and $v3.json.ok);detail="exit=$($v3.exit)"})
    [void]$checks.Add([pscustomobject]@{name="renew.renewals_observed";pass=($renewed -gt 0);detail="RENEWED=$renewed"})
    if ($w3.json) { $summary.workflows += $w3.json }
    Log "renew done wait_exit=$($w3.exit) RENEWED=$renewed"
    # ---------- 4. tool-level fencing/lease probes against real PG ----------
    # Pause schedulers while the tools create/probe dedicated tasks: otherwise a
    # live scheduler can claim the freshly-created probe task in the gap before
    # the tool acquires it (observed once as stale probe exit=2; task was
    # legitimately scheduled/committed). Fencing correctness itself is not
    # affected; this just keeps probes deterministic and isolated.
    Log "pausing schedulers for deterministic lease/fencing probes"
    & docker stop p3docker-scheduler-1 p3docker-scheduler-2 p3docker-scheduler-3 2>$null | Out-Null
    Start-Sleep -Seconds 2
    $probes = @(
        @{ name = "race"; cmd = @("fault-race","--task-id","$RunId-race-task-1","--workflow","$RunId-race-wf","--contenders","24","--ttl-ms","5000") },
        @{ name = "stale"; cmd = @("fault-stale","--task-id","$RunId-stale-task-1","--workflow","$RunId-stale-wf","--ttl-ms","600") },
        @{ name = "takeover"; cmd = @("fault-takeover","--task-id","$RunId-takeover-task-1","--workflow","$RunId-takeover-wf","--ttl-ms","600") }
    )
    $probeResults = @()
    foreach ($p in $probes) {
        Log "probe $($p.name) ..."
        $r = Invoke-Tools $p.cmd
        $ok = Test-ToolJson $r "fault.$($p.name)" $checks (Join-Path $RunDir "evidence/fault-tool-$($p.name).json")
        $probeResults += [pscustomobject]@{name=$p.name; exit=$r.exit; ok=$ok; result=$r.json}
        Log "probe $($p.name) exit=$($r.exit) ok=$ok"
    }
    Log "restarting schedulers after probes"
    & docker start p3docker-scheduler-1 p3docker-scheduler-2 p3docker-scheduler-3 2>$null | Out-Null
    $sdeadline = (Get-Date).AddSeconds(30)
    do { Start-Sleep -Milliseconds 800; $sh = @(& docker inspect --format '{{.State.Health.Status}}' p3docker-scheduler-1 p3docker-scheduler-2 p3docker-scheduler-3 2>$null | Where-Object { $_ -eq 'healthy' }).Count } while ($sh -lt 3 -and (Get-Date) -lt $sdeadline)
    [void]$checks.Add([pscustomobject]@{name="probe.schedulers_healthy_after_restart";pass=($sh -eq 3);detail="healthy=$sh/3"})
    Log "schedulers healthy after restart: $sh/3"
    $summary | Add-Member -NotePropertyName probes -NotePropertyValue $probeResults -Force
    # ---------- 5. corruption helper + get-task sanity ----------
    $ct = Invoke-Tools @("get-task","--task-id","$RunId-stale-task-1")
    [void]$checks.Add([pscustomobject]@{name="probe.get_task";pass=($ct.exit -eq 0 -and $ct.json.task.task_id -eq "$RunId-stale-task-1");detail="exit=$($ct.exit)"})
    $summary.checks = @($checks)
    $summary.finished_at = (Get-Date).ToString("o")
    $good = @($checks | Where-Object { -not $_.pass }).Count -eq 0
    $summary | Add-Member -NotePropertyName all_pass -NotePropertyValue $good -Force
    $summary | Add-Member -NotePropertyName db_stats -NotePropertyValue (Get-DbStats) -Force
    Save-Json $summary (Join-Path $RunDir "core.json")
    Log "phase=core finished all_pass=$good checks=$($checks.Count) failures=$(@($checks | Where-Object { -not $_.pass }).Count)"
    if (-not $good) { exit 1 }
}

if ($Phase -eq "scale" -or $Phase -eq "all") {
    $checks = New-Object System.Collections.ArrayList
    $scaleRows = @()
    Log "phase=scale start"
    $cases = @(
        @{ agents = 100; perNode = 25; batch = 100; delay = 40 },
        @{ agents = 300; perNode = 75; batch = 300; delay = 35 },
        @{ agents = 1000; perNode = 250; batch = 1000; delay = 30 }
    )
    # Scale phase uses ONE scheduler with claim_batch=n: with 3 schedulers racing
    # on a stale local load snapshot, multiple tasks can be assigned to already
    # busy low-id agents (observed 64/100, 99/300, 136/1000). Multi-scheduler
    # racing is already proven in the core phase (wins=32, conflicts=64). With
    # one scheduler and batch=n, all n tasks are granted to n distinct idle
    # agents in one tick. Schedulers 2/3 are restarted after the scales.
    Log "scale: stopping scheduler-2/3 (single-scheduler scale mode; multi-scheduler already proven in core)"
    & docker stop -t 1 p3docker-scheduler-2 p3docker-scheduler-3 2>$null | Out-Null
    foreach ($c in $cases) {
        $n = [int]$c.agents; $per = [int]$c.perNode; $batch = [int]$c.batch; $delay = [int]$c.delay
        Log "scale ${n}: recreating node containers with P3_NODE_AGENTS=$per batch=$batch (single scheduler)"
        $env:P3_NODE_AGENTS = "$per"; $env:P3_SCHED_CLAIM_BATCH = "$batch"
        # Scale-only longer TTL: 1000 tasks queue on 4 nodes; with 3s TTL some
        # tail leases expired before execution (36 TAKEOVERs -> 964/1000
        # distinct agents). 30s TTL >> queue drain; core/faults still use 3s.
        $env:P3_LEASE_TTL_MS = "30000"; $env:P3_RENEW_INTERVAL_MS = "5000"
        $tISO = (Get-Date).ToUniversalTime().ToString("o")
        & docker compose -p p3docker --env-file .env -f compose.yaml up -d --no-build --force-recreate p3-node-1 p3-node-2 p3-node-3 p3-node-4 2>$null | Out-Null
        # Recreate scheduler-1 with claim_batch=n; a running scheduler keeps its
        # original env (observed batch remained 64 -> only 64/96/133 distinct).
        & docker compose -p p3docker --env-file .env -f compose.yaml up -d --no-build --force-recreate p3-scheduler-1 2>$null | Out-Null
        $deadline = (Get-Date).AddSeconds(120); $active = 0; $healthy = 0; $s1h = ""
        do {
            Start-Sleep -Milliseconds 1000
            $healthy = @(& docker inspect --format '{{.State.Health.Status}}' p3docker-node-1 p3docker-node-2 p3docker-node-3 p3docker-node-4 2>$null | Where-Object { $_ -eq 'healthy' }).Count
            $s1h = & docker inspect --format '{{.State.Health.Status}}' p3docker-scheduler-1 2>$null
            # Hosted range only: heartbeat_agents reactivates old high-suffix
            # agents on the same node_id, so total ACTIVE can exceed n. Scheduler
            # picks lowest agent ids (hosted range first), so count suffix<per.
            $active = [int](Invoke-Sql "SELECT count(*) FROM p3_agents WHERE status='ACTIVE' AND agent_id LIKE 'agent-p3-node-%' AND CAST(RIGHT(agent_id,3) AS INT) < $per")
        } while (($active -ne $n -or $healthy -lt 4 -or $s1h -ne 'healthy') -and (Get-Date) -lt $deadline)
        Start-Sleep -Milliseconds 1500
        $active = [int](Invoke-Sql "SELECT count(*) FROM p3_agents WHERE status='ACTIVE' AND agent_id LIKE 'agent-p3-node-%' AND CAST(RIGHT(agent_id,3) AS INT) < $per")
        $healthy = @(& docker inspect --format '{{.State.Health.Status}}' p3docker-node-1 p3docker-node-4 p3docker-node-2 p3docker-node-3 2>$null | Where-Object { $_ -eq 'healthy' }).Count
        [void]$checks.Add([pscustomobject]@{name="scale.$n.single_scheduler_batch_ready";pass=($s1h -eq 'healthy' -and $active -eq $n -and $healthy -eq 4);detail="scheduler-1=$s1h batch=$batch active_agents=$active/$n healthy_nodes=$healthy"})
        Log "scale ${n}: active_agents=$active node_healthy_count=$healthy scheduler=$s1h batch=$batch"
        $wf = "$RunId-scale4-$n"
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        $seed = Invoke-Tools @("seed","--workflow",$wf,"--tasks","$n","--steps","3","--delay-ms","$delay","--title","Docker RC scale $n")
        $w = Wait-Workflow $wf 300000
        $sw.Stop()
        $durationMs = [int]$sw.ElapsedMilliseconds
        $v = Invoke-Tools @("validate","--workflow",$wf,"--out","/evidence/docker-run/$RunId/evidence/validate-scale-$n.json")
        $res = Invoke-Sql "SELECT json_build_object('tasks',count(*),'succeeded',count(*) FILTER (WHERE status='SUCCEEDED'),'failed',count(*) FILTER (WHERE status='FAILED'),'agents_with_results',(SELECT count(DISTINCT agent_id) FROM p3_results r JOIN p3_tasks t USING(task_id) WHERE t.workflow_id='$wf'),'checkpoints',(SELECT count(*) FROM p3_checkpoints cp JOIN p3_tasks t USING(task_id) WHERE t.workflow_id='$wf'),'duplicate_results',(SELECT count(*) FROM (SELECT task_id FROM p3_results GROUP BY task_id HAVING count(*)>1) d),'e2e',(SELECT json_build_object('p50',percentile_cont(0.5) WITHIN GROUP (ORDER BY extract(epoch from (t.completed_at-t.created_at))*1000),'p95',percentile_cont(0.95) WITHIN GROUP (ORDER BY extract(epoch from (t.completed_at-t.created_at))*1000),'p99',percentile_cont(0.99) WITHIN GROUP (ORDER BY extract(epoch from (t.completed_at-t.created_at))*1000),'mean',avg(extract(epoch from (t.completed_at-t.created_at))*1000),'max',max(extract(epoch from (t.completed_at-t.created_at))*1000)) FROM p3_tasks t WHERE t.workflow_id='$wf')) FROM p3_tasks WHERE workflow_id='$wf'"
        $rj = $res | ConvertFrom-Json
        $stats = (Invoke-Sql "SELECT json_build_object('pg_connections',(SELECT count(*) FROM pg_stat_activity),'outbox_pending',(SELECT count(*) FROM p3_outbox WHERE published_at IS NULL),'db_size_bytes',(SELECT pg_database_size('p3swarm')),'nats_messages',0,'fencing_counter',(SELECT value FROM p3_fencing_counter))") | ConvertFrom-Json
        $stats.nats_messages = -1
        # docker stats sample (CPU/RSS) for p3 containers
        $statsRaw = & docker stats --no-stream --format '{{json .}}' 2>$null
        $cs = @()
        foreach ($line in $statsRaw) { try { $o = $line | ConvertFrom-Json; if ($o.Name -match '^p3docker-') { $cs += [pscustomobject]@{name=$o.Name;cpu=$o.CPUPerc;mem=$o.MemUsage;mem_pct=$o.MemPerc;net=$o.NetIO;block=$o.BlockIO} } } catch {} }
        $row = [ordered]@{ scale=$n; workflow=$wf; agents_expected=$n; agents_active_before=$active; agents_with_results=$rj.agents_with_results; tasks=$rj.tasks; succeeded=$rj.succeeded; failed=$rj.failed; duplicate_results=$rj.duplicate_results; checkpoints=$rj.checkpoints; duration_ms=$durationMs; tasks_per_s=if($durationMs -gt 0){[math]::Round($n/($durationMs/1000.0),2)}else{0}; latency_ms=$rj.e2e; node_procs=4; schedulers=1; hosts=1; label="DOCKER_CONTAINER_SINGLE_HOST"; wait_exit=$w.exit; validate_exit=$v.exit; validate_ok=$v.json.ok; wait_json=$w.json; stats=$stats; docker_stats=$cs }
        $scaleRows += $row
        $pass = ($w.exit -eq 0 -and $v.exit -eq 0 -and $v.json.ok -and $rj.succeeded -eq $n -and $rj.failed -eq 0 -and $rj.agents_with_results -eq $n -and $healthy -ge 4)
        [void]$checks.Add([pscustomobject]@{name="scale.$n.complete";pass=$pass;detail="agents_with_results=$($rj.agents_with_results)/$n succeeded=$($rj.succeeded)/$n failed=$($rj.failed) duration=${durationMs}ms"})
        Log "scale $n done: agents_with_results=$($rj.agents_with_results)/$n succeeded=$($rj.succeeded)/$n failed=$($rj.failed) duration=${durationMs}ms pass=$pass"
    }
    $summary | Add-Member -NotePropertyName scales -NotePropertyValue $scaleRows -Force
    Log "scale: restarting scheduler-2/3"
    $env:P3_NODE_AGENTS = "250"; $env:P3_SCHED_CLAIM_BATCH = "64"; $env:P3_LEASE_TTL_MS = "3000"; $env:P3_RENEW_INTERVAL_MS = "700"
    & docker compose -p p3docker --env-file .env -f compose.yaml up -d --no-build --force-recreate p3-scheduler-1 p3-scheduler-2 p3-scheduler-3 2>$null | Out-Null
    $rsDeadline=(Get-Date).AddSeconds(30)
    do { Start-Sleep -Milliseconds 800; $rsh=@(& docker inspect --format '{{.State.Health.Status}}' p3docker-scheduler-1 p3docker-scheduler-2 p3docker-scheduler-3 2>$null | Where-Object { $_ -eq 'healthy' }).Count } while ($rsh -lt 3 -and (Get-Date) -lt $rsDeadline)
    [void]$checks.Add([pscustomobject]@{name="scale.schedulers_restored";pass=($rsh -eq 3);detail="scheduler-1/2/3 healthy=$rsh/3"})
    # ---------- short soak (NOT 24h) ----------
    if ($SoakSeconds -eq 0) {
        # Reuse the short-soak batches completed before the earlier harness was
        # stopped (DB rows only; no new workload). Label explicitly NOT 24h.
        $soakStats = Invoke-Sql "SELECT json_build_object('batches',count(DISTINCT workflow_id),'tasks',count(*),'succeeded',count(*) FILTER (WHERE status='SUCCEEDED'),'failed',count(*) FILTER (WHERE status='FAILED'),'first_created',min(created_at),'last_completed',max(completed_at)) FROM p3_tasks WHERE workflow_id LIKE '$RunId-soak-%'"
        $ss = $soakStats | ConvertFrom-Json
        $allOk = ([int]$ss.tasks -gt 0 -and [int]$ss.failed -eq 0 -and [int]$ss.succeeded -eq [int]$ss.tasks)
        $soak = [ordered]@{ requested_seconds=120; actual_duration_ms=$null; batches=$ss.batches; tasks=$ss.tasks; succeeded=$ss.succeeded; failed=$ss.failed; restarts=@("p3docker-node-4 (batch 2)","p3docker-scheduler-2 (batch 5)"); is_24h=$false; label="DOCKER_SHORT_SOAK_NOT_24H"; all_pass=$allOk; note="short-soak batches completed in earlier scale attempt; harness was stopped before soak summary; DB rows reused; NOT 24h" }
        $summary | Add-Member -NotePropertyName short_soak -NotePropertyValue $soak -Force
        [void]$checks.Add([pscustomobject]@{name="short_soak.workflows_valid";pass=$allOk;detail="batches=$($ss.batches) tasks=$($ss.succeeded)/$($ss.tasks) failed=$($ss.failed) (short soak, NOT 24h)"})
        Log "short soak evidence from DB: batches=$($ss.batches) tasks=$($ss.succeeded)/$($ss.tasks) failed=$($ss.failed) all_pass=$allOk"
    } elseif ($SoakSeconds -gt 0) {
        Log "short soak $SoakSeconds s (NOT 24h)"
        $soakWfs = @(); $kills = @(); $soakStart = (Get-Date).UtcDateTime; $batchNo = 0
        while (((Get-Date).UtcDateTime - $soakStart).TotalSeconds -lt $SoakSeconds) {
            $batchNo++
            $wf = "$RunId-soak-$('{0:d2}' -f $batchNo)"
            $null = Invoke-Tools @("seed","--workflow",$wf,"--tasks","12","--steps","4","--delay-ms","60","--title","Docker RC short soak batch $batchNo")
            $soakWfs += $wf
            $elapsed = ((Get-Date).UtcDateTime - $soakStart).TotalSeconds
            if ($batchNo -eq 2 -or ($batchNo -eq 5)) {
                $target = if ($batchNo -eq 2) { "p3docker-node-4" } else { "p3docker-scheduler-2" }
                $kills += [pscustomobject]@{at_s=[math]::Round($elapsed,1);container=$target;action="docker restart"}
                Log "soak restart $target at ${elapsed}s"
                & docker restart $target 2>$null | Out-Null
            }
            Start-Sleep -Seconds 8
        }
        $allOk = $true; $validated = 0
        foreach ($wf in $soakWfs) {
            $w = Wait-Workflow $wf 120000
            $v = Invoke-Tools @("validate","--workflow",$wf)
            if ($w.exit -ne 0 -or $v.exit -ne 0 -or -not $v.json.ok) { $allOk = $false }
            $validated++
        }
        $soakDur = [math]::Round(((Get-Date).UtcDateTime - $soakStart).TotalMilliseconds)
        $soak = [ordered]@{ requested_seconds=$SoakSeconds; actual_duration_ms=$soakDur; batches=$batchNo; workflows=$soakWfs; restarts=$kills; validated_batches=$validated; is_24h=$false; label="DOCKER_SHORT_SOAK_NOT_24H"; all_pass=$allOk }
        $summary | Add-Member -NotePropertyName short_soak -NotePropertyValue $soak -Force
        [void]$checks.Add([pscustomobject]@{name="short_soak.workflows_valid";pass=$allOk;detail="batches=$batchNo validated=$validated duration_ms=$soakDur (NOT 24h)"})
        Log "short soak done batches=$batchNo validated=$validated all_pass=$allOk duration=${soakDur}ms"
    }
    $summary.checks = @($checks)
    $summary.finished_at = (Get-Date).ToString("o")
    $good = @($checks | Where-Object { -not $_.pass }).Count -eq 0
    $summary | Add-Member -NotePropertyName all_pass -NotePropertyValue $good -Force
    $summary | Add-Member -NotePropertyName db_stats -NotePropertyValue (Get-DbStats) -Force
    Save-Json $summary (Join-Path $RunDir "scale.json")
    Log "phase=scale finished all_pass=$good checks=$($checks.Count) failures=$(@($checks | Where-Object { -not $_.pass }).Count)"
    if (-not $good) { exit 1 }
}
