#requires -Version 5.1
<#
.SYNOPSIS
  P3 Docker RC fault-injection suite (host-side Docker CLI only).

.DESCRIPTION
  Runs real faults against the single-host p3docker compose stack:
    * containers: kill/stop/start scheduler + node containers; stop/start PG primary/standby;
      kill/restart a NATS cluster node; checkpoint corruption fail-closed; lease/fencing probes.
    * network: tc netem delay/loss on one node's eth0; one-way iptables OUTPUT drop node -> DB;
      two-way docker network disconnect/reconnect.
    * outbox/duplicate: SQL-level relay simulation + DB idempotency constraints (P3 runtime has
      no outbox publisher and no NATS consumer).

  Honesty: single Windows host + Docker Desktop Linux engine; containers share one kernel/host.
  This is NOT a multi-host / real network-partition / host-power-off test. 24h soak is NOT_RUN.
  PG multi-container replication and NATS 3-node cluster are same-host LOCAL_LAB only.

  Evidence: p3-docker/artifacts/faults/<runid>/
    summary.json / summary.md / faults/<ID>.json / raw/* / db/* / checksums.sha256

.PARAMETER Phase
  all | core | network | ha | nats | lease | checkpoint | outbox | duplicate

.PARAMETER RunId
  Evidence run id; default p3docker-faults-<yyyyMMdd-HHmmss>.

.EXAMPLE
  pwsh -NoProfile -File p3-docker/scripts/fault-suite.ps1 -Phase all
  pwsh -NoProfile -File p3-docker/scripts/fault-suite.ps1 -Phase network -RunId p3docker-faults-net1
#>
param(
    [ValidateSet("all", "core", "network", "ha", "nats", "lease", "checkpoint", "outbox", "duplicate")]
    [string]$Phase = "all",
    [string]$RunId = "",
    [switch]$SkipBuild,
    [switch]$NoDbExport,
    [string]$Prefix = "",
    [int]$MaxSeconds = 0
)

$ErrorActionPreference = "Stop"
. (Join-Path $PSScriptRoot "fault_suite_lib.ps1")

# --------------------------------------------------------------------------- suite context

$stamp = Get-Date -Format "yyyyMMdd-HHmmss"
if (-not $RunId) { $RunId = "p3docker-faults-$stamp" }
$runDir = Join-Path $script:P3DockerRoot "artifacts\faults\$RunId"
Ensure-Dir -Path $runDir
Ensure-Dir -Path (Join-Path $runDir "faults")
Ensure-Dir -Path (Join-Path $runDir "raw")
Ensure-Dir -Path (Join-Path $runDir "db")

$Ctx = [pscustomobject]@{
    RunId   = $RunId
    RunDir  = $runDir
    Prefix  = $(if ($Prefix) { $Prefix } elseif ($RunId) { "$RunId-fault" } else { "p3df-$stamp" })
    Records = New-Object System.Collections.ArrayList
    Phase   = $Phase
    StartMs = (Get-UtcNowMs)
    Started = (Get-UtcNowIso)
}

$phaseMap = @{
    all        = @("C01", "C02", "C03", "C04", "LEASE01", "LEASE02", "LEASE03", "CHK01", "OUTBOX01", "DUP01", "NET01", "NET02", "NET03", "NET04", "PG01", "PG02", "PG03", "NATS01")
    core       = @("C01", "C02", "C03", "C04", "LEASE01", "LEASE02", "LEASE03", "CHK01", "OUTBOX01", "DUP01")
    network    = @("NET01", "NET02", "NET03", "NET04")
    ha         = @("PG01", "PG02", "PG03")
    nats       = @("NATS01")
    lease      = @("LEASE01", "LEASE02", "LEASE03")
    checkpoint = @("CHK01")
    outbox     = @("OUTBOX01", "DUP01")
    duplicate  = @("DUP01")
}

# --------------------------------------------------------------------------- small record helpers

function New-Fault {
    param([string]$Id, [string]$Name, [string]$Class, [string]$Command = "")
    return [ordered]@{
        id = $Id; name = $Name; classification = $Class; status = "FAIL"
        injected_at = $null; recovered_at = $null; recovery_ms = $null
        command = $Command; before = $null; after = $null
        checks = @(); evidence_files = @(); limitations = @()
    }
}

function Add-Ev {
    param([System.Collections.IDictionary]$Rec, [string[]]$Rel = @())
    $items = @($Rel | Where-Object { $_ })
    if ($items.Count -gt 0) { $Rec.evidence_files = @($Rec.evidence_files) + $items }
}

function Add-Chk {
    param([System.Collections.IDictionary]$Rec, [string]$Name, [AllowNull()][AllowEmptyString()][bool]$Pass, [string]$Detail = "")
    $Rec.checks = @($Rec.checks) + @(New-Check -Name $Name -Pass ([bool]$Pass) -Detail $Detail)
}

function Complete-Fault {
    param([System.Collections.IDictionary]$Rec, [switch]$NotRun, [string]$ForcedStatus = "")
    $checks = @($Rec.checks)
    if ($NotRun) { $Rec.status = "NOT_RUN" }
    elseif ($ForcedStatus) { $Rec.status = $ForcedStatus }
    elseif ($checks.Count -eq 0) { $Rec.status = "NOT_RUN" }
    elseif (Test-ChecksPass -Checks $checks) { $Rec.status = "PASS" }
    else { $Rec.status = "FAIL" }
    $saved = Save-FaultRecord -RunDir $Ctx.RunDir -RunId $Ctx.RunId -Record $Rec
    [void]$Ctx.Records.Add($saved)
    $passed = @($checks | Where-Object { $_.pass }).Count
    Write-Host ("[{0}] {1} ({2}/{3} checks) recovery_ms={4}" -f $saved.status, $saved.id, $passed, $checks.Count, $saved.recovery_ms) -ForegroundColor $(if ($saved.status -eq "PASS") { "Green" } elseif ($saved.status -eq "FAIL") { "Red" } else { "Yellow" })
    return $saved
}

function Invoke-Scenario {
    param([string]$Key, [scriptblock]$Body)
    $fnName = "Invoke-Fault-$Key"
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    Write-Host ("--- {0} ---" -f $Key) -ForegroundColor Cyan
    try {
        $base = Restore-Baseline -Tag "pre-$Key" -TimeoutSec 120 -ResetNetfault:($Key -match '^NET')
        if (-not $base.ok) {
            Write-Host ("  baseline unhealthy before {0}: {1}" -f $Key, ($base.unhealthy -join ", ")) -ForegroundColor Yellow
        }
        $rec = & $Body
        if ($null -eq $rec) {
            $rec = New-Fault -Id "DOCKER-$Key" -Name "scenario $Key" -Class "DOCKER_CONTAINER"
            Add-Chk $rec "scenario_returned_record" $false "scenario returned no record"
            [void](Complete-Fault -Rec $rec)
        }
    } catch {
        $enc = $_.Exception.Message
        $rec = New-Fault -Id "DOCKER-$Key" -Name "scenario $Key (exception)" -Class "DOCKER_CONTAINER" -Command "fault-suite -Phase $Phase"
        Add-Chk $rec "scenario_exception" $false ("{0}" -f $enc)
        Add-Ev $rec (Save-Raw -RunDir $Ctx.RunDir -Name "DOCKER-$Key-exception.txt" -Text ("{0}`n{1}" -f $_.Exception.ToString(), $_.ScriptStackTrace))
        try {
            $restore = Restore-Baseline -Tag "post-exception-$Key" -TimeoutSec 120 -ResetNetfault:($Key -match '^NET')
            Add-Ev $rec (Save-RawJson -RunDir $Ctx.RunDir -Name "DOCKER-$Key-restore.json" -Object $restore)
        } catch { }
        [void](Complete-Fault -Rec $rec)
    }
    Write-Host ("  {0} took {1} ms" -f $Key, $sw.ElapsedMilliseconds)
}

function Invoke-SeedWorkflow {
    param([string]$Workflow, [int]$Tasks = 100, [int]$Steps = 8, [int]$DelayMs = 250, [string]$FaultJson = "", [string]$Prefix = "", [switch]$NoCheckpoint, [switch]$SingleTask)
    $a = @("seed", "--workflow", $Workflow, "--tasks", "$Tasks", "--steps", "$Steps", "--delay-ms", "$DelayMs")
    if ($Prefix) { $a += @("--prefix", $Prefix) }
    if ($SingleTask) { $a += @("--task-id", "$Prefix-task-001") }
    if ($NoCheckpoint) { $a += @("--checkpointable", "false") }
    if ($FaultJson) { $a += @("--fault-json", $FaultJson) }
    return Invoke-Tools -ToolArgs $a
}

function Add-SeedEvidence {
    param([System.Collections.IDictionary]$Rec, [string]$Id, $Seed, [string]$Workflow)
    $raw = Save-Raw -RunDir $Ctx.RunDir -Name "$Id-seed.json" -Text ([string]$Seed.Out)
    Add-Ev $Rec $raw
    if (-not $Seed.Ok) { Add-Chk $Rec "seed_ok" $false ("seed exit={0} err={1}" -f $Seed.ExitCode, ([string]$Seed.Err).Substring(0, [Math]::Min(300, ([string]$Seed.Err).Length))) }
    else { Add-Chk $Rec "seed_ok" $true ("workflow={0}" -f $Workflow) }
    return $Seed.Ok
}

function Get-NodeContainerForNodeId {
    param([string]$NodeId)
    $map = @{ "p3-node-1" = "p3docker-node-1"; "p3-node-2" = "p3docker-node-2"; "p3-node-3" = "p3docker-node-3"; "p3-node-4" = "p3docker-node-4" }
    if ($map.ContainsKey($NodeId)) { return $map[$NodeId] }
    return ""
}

function Get-RejectionRows {
    param([string]$TaskId)
    $t = $TaskId.Replace("'", "''")
    $sql = "SELECT coalesce(json_agg(json_build_object('operation',operation,'reason',reason,'token',fencing_token,'owner',lease_owner,'node',owner_node_id,'occurred_at',occurred_at) ORDER BY seq),'[]'::json) FROM p3_rejections WHERE task_id='$t'"
    $r = Invoke-PsqlJson -Sql $sql
    if ($r.ok) { return @($r.data) }
    return @()
}

# =========================================================================== CORE: container lifecycle

function Invoke-Fault-C01 {
    # scheduler-1 killed (SIGKILL) during active workload -> auto restart -> workflow completes
    $id = "DOCKER-C01"; $wf = "$($Ctx.Prefix)-c01"
    $rec = New-Fault -Id $id -Name "scheduler-1 SIGKILL during active workload -> auto-restart -> workflow completes" -Class "DOCKER_CONTAINER" -Command "docker kill p3docker-scheduler-1; wait workflow; p3-docker-tools validate --workflow <wf>"
    $seed = Invoke-SeedWorkflow -Workflow $wf -Tasks 140 -Steps 8 -DelayMs 250 -Prefix "$($Ctx.Prefix)-c01"
    if (-not (Add-SeedEvidence -Rec $rec -Id $id -Seed $seed -Workflow $wf)) { return Complete-Fault -Rec $rec }
    $active = Wait-TasksActive -Workflow $wf -MinActive 20 -TimeoutSec 25
    Add-Chk $rec "workload_active_before_kill" $active.ok ("leased_or_running={0} after {1} ms" -f $active.count, $active.elapsed_ms)
    $snapBefore = Get-WorkflowSnapshot -Workflow $wf
    $rec.before = ConvertTo-CompactWorkflow $snapBefore
    Add-Ev $rec (Save-RawJson -RunDir $Ctx.RunDir -Name "$id-active-leases-before.json" -Object (Get-NodeLeaseSummary -NodeId "p3-node-1"))
    $stBefore = Get-ContainerState -Name "p3docker-scheduler-1"
    $injectMs = Get-UtcNowMs; $rec.injected_at = Format-UtcMs $injectMs
    $kill = Invoke-Docker -DockerArgs @("kill", "p3docker-scheduler-1")
    Add-Ev $rec (Save-Raw -RunDir $Ctx.RunDir -Name "$id-kill.txt" -Text ("docker kill p3docker-scheduler-1`nexit={0}`nerr={1}`nbefore_pid={2} before_restart_count={3}" -f $kill.ExitCode, $kill.Err, $stBefore.Pid, $stBefore.RestartCount))
    Start-Sleep -Milliseconds 400
    if ((Get-ContainerState -Name "p3docker-scheduler-1").Status -ne "running") {
        $sr = Invoke-Docker -DockerArgs @("start", "p3docker-scheduler-1")
        Add-Ev $rec (Save-Raw -RunDir $Ctx.RunDir -Name "$id-manual-start.txt" -Text ("docker start p3docker-scheduler-1 exit={0} err={1}" -f $sr.ExitCode, $sr.Err))
    }
    $restart = Wait-ContainerHealthy -Name "p3docker-scheduler-1" -TimeoutSec 20
    $healthyMs = Get-UtcNowMs
    $term = Wait-WorkflowTerminal -Workflow $wf -TimeoutSec 90
    $endMs = Get-UtcNowMs; $rec.recovered_at = Format-UtcMs $endMs; $rec.recovery_ms = [int]($endMs - $injectMs)
    $val = Invoke-Tools -ToolArgs @("validate", "--workflow", $wf)
    Add-Ev $rec (Save-Raw -RunDir $Ctx.RunDir -Name "$id-validate.json" -Text ([string]$val.Out))
    $snapAfter = Get-WorkflowSnapshot -Workflow $wf
    $rec.after = ConvertTo-CompactWorkflow $snapAfter
    $afterGlobal = Get-GlobalSnapshot
    Add-Ev $rec (Save-DbSnapshot -RunDir $Ctx.RunDir -Name "$id-after" -Workflow $wf)
    $stAfter = Get-ContainerState -Name "p3docker-scheduler-1"
    Add-Ev $rec (Save-Inspect -RunDir $Ctx.RunDir -Id $id -Containers @("p3docker-scheduler-1"))
    Add-Ev $rec (Save-ContainerLogs -RunDir $Ctx.RunDir -Id $id -Containers @("p3docker-scheduler-1", "p3docker-scheduler-2", "p3docker-scheduler-3", "p3docker-node-1") -SinceIso (Format-UtcMs ($injectMs - 3000)))
    $counts = $snapAfter.counts
    Add-Chk $rec "scheduler_restarted_new_pid" ($stAfter.Status -eq "running" -and $stAfter.Pid -ne $stBefore.Pid -and $stAfter.Pid -gt 0) ("pid {0}->{1}; restart_count {2}->{3} (Docker RestartCount can stay 0 across kill+policy restart; PID/StartedAt/DB boot_id are authoritative); healthy_ms={4}" -f $stBefore.Pid, $stAfter.Pid, $stBefore.RestartCount, $stAfter.RestartCount, ($healthyMs - $injectMs))
    Add-Chk $rec "workflow_succeeded" ($term.status -eq "SUCCEEDED" -and -not $term.timed_out) ("status={0}; wait_ms={1}" -f $term.status, $term.elapsed_ms)
    Add-Chk $rec "all_tasks_succeeded_no_failed" ([int]$counts.succeeded -eq 140 -and [int]$counts.failed -eq 0 -and [int]$counts.pending -eq 0 -and [int]$counts.running -eq 0) ("succeeded={0}/140 failed={1} pending={2} running={3}" -f $counts.succeeded, $counts.failed, $counts.pending, $counts.running)
    Add-Chk $rec "one_result_per_task" ([int]$snapAfter.results.count -eq 140 -and [int]$snapAfter.results.distinct_tasks -eq 140) ("results={0} distinct={1}" -f $snapAfter.results.count, $snapAfter.results.distinct_tasks)
    Add-Chk $rec "one_effect_per_task" ([int]$snapAfter.effects.count -eq 140 -and [int]$snapAfter.effects.distinct_tasks -eq 140) ("effects={0} distinct={1}" -f $snapAfter.effects.count, $snapAfter.effects.distinct_tasks)
    Add-Chk $rec "tools_validate_ok" ($val.Ok -and $val.Json.ok -eq $true) ("exit={0} ok={1} checks={2}/{3}" -f $val.ExitCode, $val.Json.ok, $val.Json.checks_passed, $val.Json.checks_total)
    Add-Chk $rec "scheduler_restart_count_in_db" ((@($afterGlobal.schedulers) | Where-Object { $_.id -eq "p3-scheduler-1" } | Select-Object -First 1).restart_count -ge 1) ("p3_schedulers restart_count={0}" -f (@($afterGlobal.schedulers) | Where-Object { $_.id -eq "p3-scheduler-1" } | Select-Object -First 1).restart_count)
    $rec.limitations = @("Single-host Docker Desktop; scheduler death does not invalidate DB-authoritative leases; no multi-host/network-partition claim.")
    return Complete-Fault -Rec $rec
}

function Invoke-Fault-C02 {
    # scheduler-3 graceful stop, hold, start during active workload -> workflow completes
    $id = "DOCKER-C02"; $wf = "$($Ctx.Prefix)-c02"
    $rec = New-Fault -Id $id -Name "scheduler-3 graceful stop/start during active workload -> workflow completes" -Class "DOCKER_CONTAINER" -Command "docker stop -t 5 p3docker-scheduler-3; sleep 2; docker start p3docker-scheduler-3; wait workflow; validate"
    $seed = Invoke-SeedWorkflow -Workflow $wf -Tasks 120 -Steps 8 -DelayMs 250 -Prefix "$($Ctx.Prefix)-c02"
    if (-not (Add-SeedEvidence -Rec $rec -Id $id -Seed $seed -Workflow $wf)) { return Complete-Fault -Rec $rec }
    $active = Wait-TasksActive -Workflow $wf -MinActive 15 -TimeoutSec 25
    Add-Chk $rec "workload_active_before_stop" $active.ok ("leased_or_running={0} after {1} ms" -f $active.count, $active.elapsed_ms)
    $rec.before = ConvertTo-CompactWorkflow (Get-WorkflowSnapshot -Workflow $wf)
    $stBefore = Get-ContainerState -Name "p3docker-scheduler-3"
    $injectMs = Get-UtcNowMs; $rec.injected_at = Format-UtcMs $injectMs
    $stop = Invoke-Docker -DockerArgs @("stop", "-t", "5", "p3docker-scheduler-3")
    $stoppedMs = Get-UtcNowMs
    $stStopped = Get-ContainerState -Name "p3docker-scheduler-3"
    Start-Sleep -Milliseconds 1800
    $start = Invoke-Docker -DockerArgs @("start", "p3docker-scheduler-3")
    $restart = Wait-ContainerHealthy -Name "p3docker-scheduler-3" -TimeoutSec 20
    $healthyMs = Get-UtcNowMs
    $term = Wait-WorkflowTerminal -Workflow $wf -TimeoutSec 90
    $endMs = Get-UtcNowMs; $rec.recovered_at = Format-UtcMs $endMs; $rec.recovery_ms = [int]($endMs - $injectMs)
    $val = Invoke-Tools -ToolArgs @("validate", "--workflow", $wf)
    Add-Ev $rec (Save-Raw -RunDir $Ctx.RunDir -Name "$id-validate.json" -Text ([string]$val.Out))
    Add-Ev $rec (Save-Raw -RunDir $Ctx.RunDir -Name "$id-stop-start.txt" -Text ("stop exit={0} err={1}; state_after_stop={2}; hold_ms=1800; start exit={3} err={4}" -f $stop.ExitCode, $stop.Err, $stStopped.Status, $start.ExitCode, $start.Err))
    $snapAfter = Get-WorkflowSnapshot -Workflow $wf
    $rec.after = ConvertTo-CompactWorkflow $snapAfter
    Add-Ev $rec (Save-DbSnapshot -RunDir $Ctx.RunDir -Name "$id-after" -Workflow $wf)
    $stAfter = Get-ContainerState -Name "p3docker-scheduler-3"
    Add-Ev $rec (Save-Inspect -RunDir $Ctx.RunDir -Id $id -Containers @("p3docker-scheduler-3"))
    Add-Ev $rec (Save-ContainerLogs -RunDir $Ctx.RunDir -Id $id -Containers @("p3docker-scheduler-1", "p3docker-scheduler-2", "p3docker-scheduler-3") -SinceIso (Format-UtcMs ($injectMs - 3000)))
    $counts = $snapAfter.counts
    Add-Chk $rec "scheduler_stopped_then_restarted" ($stop.ExitCode -eq 0 -and $start.ExitCode -eq 0 -and $stAfter.Status -eq "running" -and $stAfter.Pid -ne $stBefore.Pid) ("pid {0}->{1}; stop_ms={2}; healthy_ms={3}" -f $stBefore.Pid, $stAfter.Pid, ($stoppedMs - $injectMs), ($healthyMs - $injectMs))
    Add-Chk $rec "workflow_succeeded" ($term.status -eq "SUCCEEDED" -and -not $term.timed_out) ("status={0}; wait_ms={1}" -f $term.status, $term.elapsed_ms)
    Add-Chk $rec "all_tasks_succeeded_no_failed" ([int]$counts.succeeded -eq 120 -and [int]$counts.failed -eq 0 -and [int]$counts.pending -eq 0 -and [int]$counts.running -eq 0) ("succeeded={0}/120 failed={1} pending={2} running={3}" -f $counts.succeeded, $counts.failed, $counts.pending, $counts.running)
    Add-Chk $rec "one_result_per_task" ([int]$snapAfter.results.count -eq 120 -and [int]$snapAfter.results.distinct_tasks -eq 120) ("results={0} distinct={1}" -f $snapAfter.results.count, $snapAfter.results.distinct_tasks)
    Add-Chk $rec "one_effect_per_task" ([int]$snapAfter.effects.count -eq 120 -and [int]$snapAfter.effects.distinct_tasks -eq 120) ("effects={0} distinct={1}" -f $snapAfter.effects.count, $snapAfter.effects.distinct_tasks)
    Add-Chk $rec "tools_validate_ok" ($val.Ok -and $val.Json.ok -eq $true) ("exit={0} ok={1} checks={2}/{3}" -f $val.ExitCode, $val.Json.ok, $val.Json.checks_passed, $val.Json.checks_total)
    $rec.limitations = @("Single-host Docker Desktop; graceful stop drains in-flight ticks; no multi-host claim.")
    return Complete-Fault -Rec $rec
}

function Invoke-Fault-C03 {
    # node-1 SIGKILL while holding leases -> lease expiry -> takeover -> checkpoint resume -> workflow completes
    $id = "DOCKER-C03"; $wf = "$($Ctx.Prefix)-c03"
    $rec = New-Fault -Id $id -Name "node-1 SIGKILL mid-workload -> lease expiry + takeover + checkpoint resume -> workflow completes" -Class "DOCKER_CONTAINER" -Command "docker kill p3docker-node-1; wait lease expiry/takeover; p3-docker-tools validate --workflow <wf>"
    $seed = Invoke-SeedWorkflow -Workflow $wf -Tasks 140 -Steps 8 -DelayMs 250 -Prefix "$($Ctx.Prefix)-c03"
    if (-not (Add-SeedEvidence -Rec $rec -Id $id -Seed $seed -Workflow $wf)) { return Complete-Fault -Rec $rec }
    $active = Wait-TasksActive -Workflow $wf -MinActive 6 -TimeoutSec 25 -OwnedByNode "p3-node-1"
    Add-Chk $rec "node1_holds_active_leases_before_kill" $active.ok ("active leases on p3-node-1={0} after {1} ms" -f $active.count, $active.elapsed_ms)
    $oldLeases = @(Get-NodeLeaseSummary -NodeId "p3-node-1")
    Add-Ev $rec (Save-RawJson -RunDir $Ctx.RunDir -Name "$id-old-leases.json" -Object $oldLeases)
    $oldTaskIds = @($oldLeases | ForEach-Object { $_.task_id })
    $rec.before = ConvertTo-CompactWorkflow (Get-WorkflowSnapshot -Workflow $wf)
    $stBefore = Get-ContainerState -Name "p3docker-node-1"
    $injectMs = Get-UtcNowMs; $rec.injected_at = Format-UtcMs $injectMs
    $kill = Invoke-Docker -DockerArgs @("kill", "p3docker-node-1")
    Add-Ev $rec (Save-Raw -RunDir $Ctx.RunDir -Name "$id-kill.txt" -Text ("docker kill p3docker-node-1`nexit={0}`nerr={1}`nold_pid={2} old_restart_count={3}`nold_active_leases={4}" -f $kill.ExitCode, $kill.Err, $stBefore.Pid, $stBefore.RestartCount, $oldTaskIds.Count))
    # Keep node-1 DOWN until its old leases have expired and been taken over (TTL 3000 ms).
    # Restarting it immediately could let it re-acquire its own still-active lease without a TAKEOVER.
    $swTo = [System.Diagnostics.Stopwatch]::StartNew(); $takeoverSeen = $false
    while ($swTo.Elapsed.TotalSeconds -lt 18) {
        $mineNow = @(Get-NodeLeaseSummary -NodeId "p3-node-1" | Where-Object { $oldTaskIds -contains $_.task_id })
        if ($mineNow.Count -eq 0) { $takeoverSeen = $true; break }
        Start-Sleep -Milliseconds 250
    }
    $takeoverWaitMs = [int]$swTo.ElapsedMilliseconds
    $nr = Invoke-Docker -DockerArgs @("start", "p3docker-node-1")
    Add-Ev $rec (Save-Raw -RunDir $Ctx.RunDir -Name "$id-manual-start.txt" -Text ("takeover_noticed_after_ms={0}; docker start p3docker-node-1 exit={1} err={2}" -f $takeoverWaitMs, $nr.ExitCode, $nr.Err))
    $restart = Wait-ContainerHealthy -Name "p3docker-node-1" -TimeoutSec 20
    $term = Wait-WorkflowTerminal -Workflow $wf -TimeoutSec 90    $term = Wait-WorkflowTerminal -Workflow $wf -TimeoutSec 90
    $endMs = Get-UtcNowMs; $rec.recovered_at = Format-UtcMs $endMs; $rec.recovery_ms = [int]($endMs - $injectMs)
    $val = Invoke-Tools -ToolArgs @("validate", "--workflow", $wf)
    Add-Ev $rec (Save-Raw -RunDir $Ctx.RunDir -Name "$id-validate.json" -Text ([string]$val.Out))
    $snapAfter = Get-WorkflowSnapshot -Workflow $wf
    $rec.after = ConvertTo-CompactWorkflow $snapAfter
    $globAfter = Get-GlobalSnapshot
    Add-Ev $rec (Save-DbSnapshot -RunDir $Ctx.RunDir -Name "$id-after" -Workflow $wf)
    $stAfter = Get-ContainerState -Name "p3docker-node-1"
    Add-Ev $rec (Save-Inspect -RunDir $Ctx.RunDir -Id $id -Containers @("p3docker-node-1"))
    Add-Ev $rec (Save-ContainerLogs -RunDir $Ctx.RunDir -Id $id -Containers @("p3docker-node-1", "p3docker-node-2", "p3docker-node-3", "p3docker-node-4", "p3docker-scheduler-1") -SinceIso (Format-UtcMs ($injectMs - 3000)))

    # per-task old-token -> new result / checkpoint resume evidence
    $diags = @()
    $resumedOk = 0; $takeoverOk = 0; $oldTokenNotEffective = 0; $oldAllCompleted = 0; $oldSameTok = 0
    foreach ($tid in $oldTaskIds) {
        $d = Get-TaskDiagnostics -TaskId $tid
        $diags += $d
        $old = @($oldLeases | Where-Object { $_.task_id -eq $tid })[0]
        $oldTok = [long]$old.fencing_token
        $tasks = @($snapAfter.tasks | Where-Object { $_.task_id -eq $tid })
        $res = @($d.results)[0]
        $eff = @($d.effects)[0]
        $cpv = if ($tasks.Count -gt 0) { [int]$tasks[0].checkpoint_version } else { 0 }
        $newTok = if ($tasks.Count -gt 0) { [long]$tasks[0].fencing_token } else { 0 }
        if ($res -eq 1 -and $eff -eq 1) { $oldAllCompleted++ }
        if ([int]$d.event_types.TAKEOVER -ge 1) {
            $takeoverOk++
            if ($res -eq 1 -and $newTok -gt $oldTok) { $oldTokenNotEffective++ }
            if ($cpv -ge 1 -and $res -eq 1) { $resumedOk++ }
        } elseif ($res -eq 1 -and $newTok -eq $oldTok) { $oldSameTok++ }
    }
    Add-Ev $rec (Save-RawJson -RunDir $Ctx.RunDir -Name "$id-task-diagnostics.json" -Object $diags)

    $counts = $snapAfter.counts
    $et = $snapAfter.event_types
    Add-Chk $rec "node_restarted_new_pid" ($stAfter.Status -eq "running" -and $stAfter.Pid -ne $stBefore.Pid -and $stAfter.Pid -gt 0) ("pid {0}->{1}; restart_count {2}->{3} (Docker RestartCount can stay 0 across kill+policy restart; PID is authoritative); healthy_ms={4}" -f $stBefore.Pid, $stAfter.Pid, $stBefore.RestartCount, $stAfter.RestartCount, $restart.elapsed_ms)
    Add-Chk $rec "workflow_succeeded" ($term.status -eq "SUCCEEDED" -and -not $term.timed_out) ("status={0}; wait_ms={1}" -f $term.status, $term.elapsed_ms)
    Add-Chk $rec "all_tasks_succeeded_no_failed" ([int]$counts.succeeded -eq 140 -and [int]$counts.failed -eq 0 -and [int]$counts.pending -eq 0 -and [int]$counts.running -eq 0) ("succeeded={0}/140 failed={1} pending={2} running={3}" -f $counts.succeeded, $counts.failed, $counts.pending, $counts.running)
    Add-Chk $rec "one_result_per_task" ([int]$snapAfter.results.count -eq 140 -and [int]$snapAfter.results.distinct_tasks -eq 140) ("results={0} distinct={1}" -f $snapAfter.results.count, $snapAfter.results.distinct_tasks)
    Add-Chk $rec "one_effect_per_task" ([int]$snapAfter.effects.count -eq 140 -and [int]$snapAfter.effects.distinct_tasks -eq 140) ("effects={0} distinct={1}" -f $snapAfter.effects.count, $snapAfter.effects.distinct_tasks)
    Add-Chk $rec "tools_validate_ok" ($val.Ok -and $val.Json.ok -eq $true) ("exit={0} ok={1} checks={2}/{3}" -f $val.ExitCode, $val.Json.ok, $val.Json.checks_passed, $val.Json.checks_total)
    Add-Chk $rec "lease_expiry_and_takeover_events" ([int]$et.LEASE_EXPIRED -ge 1 -and [int]$et.TAKEOVER -ge 1) ("LEASE_EXPIRED={0}; TAKEOVER={1}; ACQUIRED={2}" -f $et.LEASE_EXPIRED, $et.TAKEOVER, $et.ACQUIRED)
    Add-Chk $rec "old_active_tasks_all_completed_once" ($oldTaskIds.Count -gt 0 -and $oldAllCompleted -eq $oldTaskIds.Count) ("old_active_leases={0}; completed_with_one_result_one_effect={1}; (completed_before_kill_under_old_token={2})" -f $oldTaskIds.Count, $oldAllCompleted, $oldSameTok)
    Add-Chk $rec "affected_tasks_taken_over_with_higher_fence" ($takeoverOk -ge 1 -and $oldTokenNotEffective -eq $takeoverOk -and ($takeoverOk + $oldSameTok) -eq $oldTaskIds.Count) ("old_active_leases={0}; takeover_events={1}; higher_fence_one_result={2}; completed_before_kill={3}" -f $oldTaskIds.Count, $takeoverOk, $oldTokenNotEffective, $oldSameTok)
    Add-Chk $rec "checkpoint_resume_on_takeover" ($resumedOk -ge 1) ("taken_over_tasks_with_checkpoint_and_result={0}/{1} (a task killed before its first checkpoint legitimately restarts from initial state)" -f $resumedOk, $takeoverOk)
    Add-Chk $rec "node_restart_count_in_db" ((@($globAfter.nodes) | Where-Object { $_.node_id -eq "p3-node-1" } | Select-Object -First 1).restart_count -ge 1) ("p3_nodes restart_count={0}" -f (@($globAfter.nodes) | Where-Object { $_.node_id -eq "p3-node-1" } | Select-Object -First 1).restart_count)
    Add-Chk $rec "old_leases_expired_before_node_restart" ($takeoverSeen -and $oldTaskIds.Count -gt 0) ("takeover_noticed_after_ms={0}; old_active_leases={1}" -f $takeoverWaitMs, $oldTaskIds.Count)
    $rec.limitations = @("Single-host Docker Desktop: node process kill, not host power-off. Lease expiry uses DB-clock TTL (3000 ms); takeover/resume by other local containers. Same-host only; no multi-host claim.")
    return Complete-Fault -Rec $rec
}

function Invoke-Fault-C04 {
    # node-2 graceful stop (short grace) during active workload, hold, start -> completes
    $id = "DOCKER-C04"; $wf = "$($Ctx.Prefix)-c04"
    $rec = New-Fault -Id $id -Name "node-2 stop/start during active workload -> lease expiry/takeover -> completes" -Class "DOCKER_CONTAINER" -Command "docker stop -t 3 p3docker-node-2; sleep 2; docker start p3docker-node-2; wait workflow; validate"
    $seed = Invoke-SeedWorkflow -Workflow $wf -Tasks 120 -Steps 8 -DelayMs 250 -Prefix "$($Ctx.Prefix)-c04"
    if (-not (Add-SeedEvidence -Rec $rec -Id $id -Seed $seed -Workflow $wf)) { return Complete-Fault -Rec $rec }
    $active = Wait-TasksActive -Workflow $wf -MinActive 6 -TimeoutSec 25 -OwnedByNode "p3-node-2"
    Add-Chk $rec "node2_holds_active_leases_before_stop" $active.ok ("active leases on p3-node-2={0} after {1} ms" -f $active.count, $active.elapsed_ms)
    $oldLeases = @(Get-NodeLeaseSummary -NodeId "p3-node-2")
    $oldTaskIds = @($oldLeases | ForEach-Object { $_.task_id })
    Add-Ev $rec (Save-RawJson -RunDir $Ctx.RunDir -Name "$id-old-leases.json" -Object $oldLeases)
    $rec.before = ConvertTo-CompactWorkflow (Get-WorkflowSnapshot -Workflow $wf)
    $stBefore = Get-ContainerState -Name "p3docker-node-2"
    $injectMs = Get-UtcNowMs; $rec.injected_at = Format-UtcMs $injectMs
    $stop = Invoke-Docker -DockerArgs @("stop", "-t", "3", "p3docker-node-2")
    $stoppedMs = Get-UtcNowMs
    # Keep node-2 stopped until its old leases expire / are taken over (TTL 3000 ms); no early restart.
    $swTo = [System.Diagnostics.Stopwatch]::StartNew(); $takeoverSeen = $false
    while ($swTo.Elapsed.TotalSeconds -lt 18) {
        $mineNow = @(Get-NodeLeaseSummary -NodeId "p3-node-2" | Where-Object { $oldTaskIds -contains $_.task_id })
        if ($mineNow.Count -eq 0) { $takeoverSeen = $true; break }
        Start-Sleep -Milliseconds 250
    }
    $takeoverWaitMs = [int]$swTo.ElapsedMilliseconds
    $start = Invoke-Docker -DockerArgs @("start", "p3docker-node-2")
    $restart = Wait-ContainerHealthy -Name "p3docker-node-2" -TimeoutSec 20
    $term = Wait-WorkflowTerminal -Workflow $wf -TimeoutSec 90    $term = Wait-WorkflowTerminal -Workflow $wf -TimeoutSec 90
    $endMs = Get-UtcNowMs; $rec.recovered_at = Format-UtcMs $endMs; $rec.recovery_ms = [int]($endMs - $injectMs)
    $val = Invoke-Tools -ToolArgs @("validate", "--workflow", $wf)
    Add-Ev $rec (Save-Raw -RunDir $Ctx.RunDir -Name "$id-validate.json" -Text ([string]$val.Out))
    Add-Ev $rec (Save-Raw -RunDir $Ctx.RunDir -Name "$id-stop-start.txt" -Text ("stop exit={0} err={1}; stop_ms={2}; hold_until_takeover_ms={5}; start exit={3} err={4}" -f $stop.ExitCode, $stop.Err, ($stoppedMs - $injectMs), $start.ExitCode, $start.Err, $takeoverWaitMs))
    $snapAfter = Get-WorkflowSnapshot -Workflow $wf
    $rec.after = ConvertTo-CompactWorkflow $snapAfter
    Add-Ev $rec (Save-DbSnapshot -RunDir $Ctx.RunDir -Name "$id-after" -Workflow $wf)
    $stAfter = Get-ContainerState -Name "p3docker-node-2"
    Add-Ev $rec (Save-Inspect -RunDir $Ctx.RunDir -Id $id -Containers @("p3docker-node-2"))
    Add-Ev $rec (Save-ContainerLogs -RunDir $Ctx.RunDir -Id $id -Containers @("p3docker-node-2", "p3docker-node-1", "p3docker-node-3", "p3docker-scheduler-2") -SinceIso (Format-UtcMs ($injectMs - 3000)))
    $oldTokOk = 0; $sameTok = 0; $oldAllDone = 0; $takeoverEv = 0; $affDiag = @()
    foreach ($tid in $oldTaskIds) {
        $d = Get-TaskDiagnostics -TaskId $tid
        $old = @($oldLeases | Where-Object { $_.task_id -eq $tid })[0]
        $trow = @($snapAfter.tasks | Where-Object { $_.task_id -eq $tid })[0]
        if ($null -ne $trow -and [int]$d.results -eq 1 -and [int]$d.effects -eq 1) {
            $oldAllDone++
            if ([long]$trow.fencing_token -gt [long]$old.fencing_token) { $oldTokOk++ }
            elseif ([long]$trow.fencing_token -eq [long]$old.fencing_token) { $sameTok++ }
        }
        if ([int]$d.event_types.TAKEOVER -ge 1) { $takeoverEv++ }
        $affDiag += [ordered]@{ task_id = $tid; old_token = [long]$old.fencing_token; new_token = $(if ($trow) { [long]$trow.fencing_token } else { 0 }); results = [int]$d.results; effects = [int]$d.effects; takeover_events = [int]$d.event_types.TAKEOVER; checkpoint_version = $(if ($trow) { [int]$trow.checkpoint_version } else { 0 }); event_types = $d.event_types }
    }
    Add-Ev $rec (Save-RawJson -RunDir $Ctx.RunDir -Name "$id-affected-tasks.json" -Object $affDiag)
    $counts = $snapAfter.counts
    Add-Chk $rec "node_restarted_new_pid" ($stop.ExitCode -eq 0 -and $start.ExitCode -eq 0 -and $stAfter.Status -eq "running" -and $stAfter.Pid -ne $stBefore.Pid) ("pid {0}->{1}; healthy_ms={2}" -f $stBefore.Pid, $stAfter.Pid, $restart.elapsed_ms)
    Add-Chk $rec "workflow_succeeded" ($term.status -eq "SUCCEEDED" -and -not $term.timed_out) ("status={0}; wait_ms={1}" -f $term.status, $term.elapsed_ms)
    Add-Chk $rec "all_tasks_succeeded_no_failed" ([int]$counts.succeeded -eq 120 -and [int]$counts.failed -eq 0 -and [int]$counts.pending -eq 0 -and [int]$counts.running -eq 0) ("succeeded={0}/120 failed={1} pending={2} running={3}" -f $counts.succeeded, $counts.failed, $counts.pending, $counts.running)
    Add-Chk $rec "one_result_per_task" ([int]$snapAfter.results.count -eq 120 -and [int]$snapAfter.results.distinct_tasks -eq 120) ("results={0} distinct={1}" -f $snapAfter.results.count, $snapAfter.results.distinct_tasks)
    Add-Chk $rec "one_effect_per_task" ([int]$snapAfter.effects.count -eq 120 -and [int]$snapAfter.effects.distinct_tasks -eq 120) ("effects={0} distinct={1}" -f $snapAfter.effects.count, $snapAfter.effects.distinct_tasks)
    Add-Chk $rec "tools_validate_ok" ($val.Ok -and $val.Json.ok -eq $true) ("exit={0} ok={1} checks={2}/{3}" -f $val.ExitCode, $val.Json.ok, $val.Json.checks_passed, $val.Json.checks_total)
    Add-Chk $rec "old_leases_expired_before_node_restart" ($takeoverSeen -and $oldTaskIds.Count -gt 0) ("takeover_noticed_after_ms={0}; old_active_leases={1}" -f $takeoverWaitMs, $oldTaskIds.Count)
    Add-Chk $rec "old_tokens_not_effective" ($oldTaskIds.Count -gt 0 -and $oldAllDone -eq $oldTaskIds.Count -and $oldTokOk -ge 1 -and ($oldTokOk + $sameTok) -eq $oldTaskIds.Count) ("old_active_leases={0}; re-leased_with_higher_fence={1}; completed_under_old_token_before_stop={2}; TAKEOVER_events={3}" -f $oldTaskIds.Count, $oldTokOk, $sameTok, $takeoverEv)
    $rec.limitations = @("Single-host Docker Desktop; short stop grace (3 s) interrupts in-flight work; lease expiry/takeover is DB-authoritative.")
    return Complete-Fault -Rec $rec
}

# =========================================================================== CORE: tools lease/fencing/checkpoint probes

function Invoke-Fault-LEASE01 {
    $id = "DOCKER-LEASE01"; $tid = "$($Ctx.Prefix)-lease01"; $wf = "fault-stale-$tid"
    $rec = New-Fault -Id $id -Name "stale lease takeover: old fencing token result/effect attempts rejected; new owner commits; no old-token effective rows" -Class "DOCKER_CONTAINER" -Command "p3-docker-tools fault-stale --task-id $tid --ttl-ms 600"
    $rec.before = Get-GlobalSnapshot
    Add-Ev $rec (Pause-Schedulers -RunDir $Ctx.RunDir -Id $id)
    $injectMs = Get-UtcNowMs; $rec.injected_at = Format-UtcMs $injectMs
    $r = Invoke-Tools -ToolArgs @("fault-stale", "--task-id", $tid, "--ttl-ms", "600", "--workflow", $wf)
    $endMs = Get-UtcNowMs; $rec.recovered_at = Format-UtcMs $endMs; $rec.recovery_ms = [int]($endMs - $injectMs)
    Add-Ev $rec (Save-Raw -RunDir $Ctx.RunDir -Name "$id-fault-stale.json" -Text ([string]$r.Out))
    if ($r.Err) { Add-Ev $rec (Save-Raw -RunDir $Ctx.RunDir -Name "$id-fault-stale.stderr.txt" -Text ([string]$r.Err)) }
    Add-Ev $rec (Resume-Schedulers -RunDir $Ctx.RunDir -Id $id)
    $j = $r.Json
    $diag = Get-TaskDiagnostics -TaskId $tid
    Add-Ev $rec (Save-RawJson -RunDir $Ctx.RunDir -Name "$id-diagnostics.json" -Object $diag)
    $rejs = @(Get-RejectionRows -TaskId $tid)
    Add-Ev $rec (Save-RawJson -RunDir $Ctx.RunDir -Name "$id-rejections.json" -Object $rejs)
    $rec.after = Get-GlobalSnapshot
    Add-Ev $rec (Save-DbSnapshot -RunDir $Ctx.RunDir -Name "$id-after" -Workflow $wf)
    $val = Invoke-Tools -ToolArgs @("validate", "--workflow", $wf)
    Add-Ev $rec (Save-Raw -RunDir $Ctx.RunDir -Name "$id-validate.json" -Text ([string]$val.Out))

    $oldTok = $null; $newTok = $null
    if ($null -ne $j) {
        if ($null -ne $j.old) { $oldTok = $j.old.fencing_token }
        if ($null -ne $j.new) { $newTok = $j.new.fencing_token }
    }
    $oldRes = if ($null -ne $j -and $null -ne $j.old_token) { $j.old_token.result_attempt } else { $null }
    $oldEff = if ($null -ne $j -and $null -ne $j.old_token) { $j.old_token.effect_attempt } else { $null }
    $oldResOutcome = if ($null -ne $oldRes) { [string]$oldRes.outcome } else { "" }
    $oldEffOutcome = if ($null -ne $oldEff) { [string]$oldEff.outcome } else { "" }
    $oldEffRows = if ($null -ne $j -and $null -ne $j.old_token) { [int]$j.old_token.effect_effective_rows } else { -1 }
    $oldResRows = if ($null -ne $j -and $null -ne $j.old_token) { [int]$j.old_token.result_effective_rows } else { -1 }
    $staleRejs = @($rejs | Where-Object { $_.operation -eq "result_commit" -and $_.reason -match "stale|fenc|lease|not_active|token" })
    $effRejs = @($rejs | Where-Object { $_.operation -eq "effect_commit" })

    Add-Chk $rec "tools_fault_stale_ok" ($r.Ok -and $null -ne $j -and $j.ok -eq $true) ("exit={0} ok={1}" -f $r.ExitCode, $(if ($null -ne $j) { $j.ok } else { "no-json" }))
    Add-Chk $rec "new_owner_has_higher_fencing_token" ($null -ne $oldTok -and $null -ne $newTok -and [long]$newTok -gt [long]$oldTok) ("old_token={0} new_token={1}" -f $oldTok, $newTok)
    Add-Chk $rec "old_result_attempt_rejected" ($oldResOutcome -eq "rejected") ("outcome={0}; error_kind={1}" -f $oldResOutcome, $(if ($null -ne $oldRes) { $oldRes.error_kind } else { "" }))
    Add-Chk $rec "old_effect_attempt_rejected" ($oldEffOutcome -eq "rejected") ("outcome={0}; error_kind={1}" -f $oldEffOutcome, $(if ($null -ne $oldEff) { $oldEff.error_kind } else { "" }))
    Add-Chk $rec "old_token_effective_rows_zero" ($oldResRows -eq 0 -and $oldEffRows -eq 0) ("result_effective_rows={0}; effect_effective_rows={1}" -f $oldResRows, $oldEffRows)
    Add-Chk $rec "one_result_one_effect_in_db" ([int]$diag.results -eq 1 -and [int]$diag.effects -eq 1) ("results={0}; effects={1}" -f $diag.results, $diag.effects)
    Add-Chk $rec "db_stale_token_rejections_recorded" ($staleRejs.Count -ge 1 -and $effRejs.Count -ge 1) ("result_commit_rejections={0}; effect_commit_rejections={1}; all_rejections={2}" -f $staleRejs.Count, $effRejs.Count, $rejs.Count)
    Add-Chk $rec "effective_result_uses_new_token" ($null -ne $newTok -and @($diag.lease_rows | Where-Object { $_.token -eq [long]$newTok -and $_.status -eq "ACTIVE" -or $_.token -eq [long]$newTok }).Count -ge 1 -and -not (@($diag.rejections | Where-Object { $_.token -eq [long]$newTok -and $_.operation -eq "result_commit" }).Count -gt 0)) ("new_token={0}; lease_rows={1}" -f $newTok, @($diag.lease_rows).Count)
    Add-Chk $rec "tools_validate_ok" ($val.Ok -and $val.Json.ok -eq $true) ("exit={0} ok={1} checks={2}/{3}" -f $val.ExitCode, $val.Json.ok, $val.Json.checks_passed, $val.Json.checks_total)
    $rec.limitations = @("Local DB-authoritative lease/fence probe inside containerized PG; single host; old-owner attempt is a deliberate stale-token call, not a multi-host split-brain.")
    return Complete-Fault -Rec $rec
}

function Invoke-Fault-LEASE02 {
    $id = "DOCKER-LEASE02"; $tid = "$($Ctx.Prefix)-lease02"; $wf = "fault-race-$tid"
    $rec = New-Fault -Id $id -Name "concurrent lease acquire race (24 contenders): exactly one winner, monotonic tokens, one result/effect" -Class "DOCKER_CONTAINER" -Command "p3-docker-tools fault-race --task-id $tid --contenders 24 --ttl-ms 5000"
    $rec.before = Get-GlobalSnapshot
    Add-Ev $rec (Pause-Schedulers -RunDir $Ctx.RunDir -Id $id)
    $injectMs = Get-UtcNowMs; $rec.injected_at = Format-UtcMs $injectMs
    $r = Invoke-Tools -ToolArgs @("fault-race", "--task-id", $tid, "--contenders", "24", "--ttl-ms", "5000", "--workflow", $wf)
    $endMs = Get-UtcNowMs; $rec.recovered_at = Format-UtcMs $endMs; $rec.recovery_ms = [int]($endMs - $injectMs)
    Add-Ev $rec (Save-Raw -RunDir $Ctx.RunDir -Name "$id-fault-race.json" -Text ([string]$r.Out))
    if ($r.Err) { Add-Ev $rec (Save-Raw -RunDir $Ctx.RunDir -Name "$id-fault-race.stderr.txt" -Text ([string]$r.Err)) }
    Add-Ev $rec (Resume-Schedulers -RunDir $Ctx.RunDir -Id $id)
    $j = $r.Json
    $diag = Get-TaskDiagnostics -TaskId $tid
    Add-Ev $rec (Save-RawJson -RunDir $Ctx.RunDir -Name "$id-diagnostics.json" -Object $diag)
    $rec.after = Get-GlobalSnapshot
    Add-Ev $rec (Save-DbSnapshot -RunDir $Ctx.RunDir -Name "$id-after" -Workflow $wf)
    $val = Invoke-Tools -ToolArgs @("validate", "--workflow", $wf)
    Add-Ev $rec (Save-Raw -RunDir $Ctx.RunDir -Name "$id-validate.json" -Text ([string]$val.Out))
    $rejs = @(Get-RejectionRows -TaskId $tid)
    Add-Ev $rec (Save-RawJson -RunDir $Ctx.RunDir -Name "$id-rejections.json" -Object $rejs)
    Add-Chk $rec "tools_fault_race_ok" ($r.Ok -and $null -ne $j -and $j.ok -eq $true) ("exit={0} ok={1}" -f $r.ExitCode, $(if ($null -ne $j) { $j.ok } else { "no-json" }))
    Add-Chk $rec "exactly_one_winner" ($null -ne $j -and [int]$j.grants -eq 1 -and [int]$j.unique_owner -eq 1 -and [int]$j.unique_lease -eq 1) ("grants={0} unique_owner={1} unique_lease={2} contenders={3}" -f $j.grants, $j.unique_owner, $j.unique_lease, $j.contenders)
    Add-Chk $rec "tokens_monotonic" ($null -ne $j -and $j.token_monotonic -eq $true) ("token_monotonic={0}; tokens={1}" -f $j.token_monotonic, (@($j.tokens) -join ","))
    Add-Chk $rec "winner_committed_one_result_one_effect" ($null -ne $j -and $j.winner_committed -eq $true -and [int]$j.result_row_count -eq 1 -and [int]$j.effect_row_count -eq 1) ("winner_committed={0} result_row_count={1} effect_row_count={2}" -f $j.winner_committed, $j.result_row_count, $j.effect_row_count)
    Add-Chk $rec "db_one_lease_one_result_one_effect" (@($diag.lease_rows).Count -eq 1 -and [int]$diag.results -eq 1 -and [int]$diag.effects -eq 1) ("lease_rows={0} results={1} effects={2}" -f @($diag.lease_rows).Count, $diag.results, $diag.effects)
    Add-Chk $rec "losers_rejected_and_recorded" ($null -ne $j -and [int]$j.rejections.acquire_total -ge 23 -and $rejs.Count -ge 23) ("tool_acquire_rejections={0}; db_rejections={1}" -f $j.rejections.acquire_total, $rejs.Count)
    Add-Chk $rec "tools_validate_ok" ($val.Ok -and $val.Json.ok -eq $true) ("exit={0} ok={1} checks={2}/{3}" -f $val.ExitCode, $val.Json.ok, $val.Json.checks_passed, $val.Json.checks_total)
    $rec.limitations = @("24 concurrent acquire calls from one p3-tools process against same-host PG; validates DB transactional fencing, not multi-host clock skew.")
    return Complete-Fault -Rec $rec
}

function Invoke-Fault-LEASE03 {
    $id = "DOCKER-LEASE03"; $tid = "$($Ctx.Prefix)-lease03"; $wf = "fault-takeover-$tid"
    $rec = New-Fault -Id $id -Name "lease expiry + takeover: checkpoint loaded, chain resumed and committed; old-token checkpoint save rejected" -Class "DOCKER_CONTAINER" -Command "p3-docker-tools fault-takeover --task-id $tid --ttl-ms 600"
    $rec.before = Get-GlobalSnapshot
    Add-Ev $rec (Pause-Schedulers -RunDir $Ctx.RunDir -Id $id)
    $injectMs = Get-UtcNowMs; $rec.injected_at = Format-UtcMs $injectMs
    $r = Invoke-Tools -ToolArgs @("fault-takeover", "--task-id", $tid, "--ttl-ms", "600", "--workflow", $wf)
    $endMs = Get-UtcNowMs; $rec.recovered_at = Format-UtcMs $endMs; $rec.recovery_ms = [int]($endMs - $injectMs)
    Add-Ev $rec (Save-Raw -RunDir $Ctx.RunDir -Name "$id-fault-takeover.json" -Text ([string]$r.Out))
    if ($r.Err) { Add-Ev $rec (Save-Raw -RunDir $Ctx.RunDir -Name "$id-fault-takeover.stderr.txt" -Text ([string]$r.Err)) }
    Add-Ev $rec (Resume-Schedulers -RunDir $Ctx.RunDir -Id $id)
    $j = $r.Json
    $diag = Get-TaskDiagnostics -TaskId $tid
    Add-Ev $rec (Save-RawJson -RunDir $Ctx.RunDir -Name "$id-diagnostics.json" -Object $diag)
    $rejs = @(Get-RejectionRows -TaskId $tid)
    Add-Ev $rec (Save-RawJson -RunDir $Ctx.RunDir -Name "$id-rejections.json" -Object $rejs)
    $rec.after = Get-GlobalSnapshot
    Add-Ev $rec (Save-DbSnapshot -RunDir $Ctx.RunDir -Name "$id-after" -Workflow $wf)
    $val = Invoke-Tools -ToolArgs @("validate", "--workflow", $wf)
    Add-Ev $rec (Save-Raw -RunDir $Ctx.RunDir -Name "$id-validate.json" -Text ([string]$val.Out))
    $cpRejs = @($rejs | Where-Object { $_.operation -eq "checkpoint_save" })
    $cp = if ($null -ne $j) { $j.checkpoint } else { $null }
    $oldCp = if ($null -ne $j) { $j.old_token_checkpoint_save } else { $null }
    $oldCpOutcome = if ($null -ne $oldCp) { [string]$oldCp.outcome } else { "" }
    Add-Chk $rec "tools_fault_takeover_ok" ($r.Ok -and $null -ne $j -and $j.ok -eq $true) ("exit={0} ok={1}" -f $r.ExitCode, $(if ($null -ne $j) { $j.ok } else { "no-json" }))
    Add-Chk $rec "checkpoint_resumed_and_output_matches_pure" ($null -ne $cp -and $cp.resumed -eq $true -and $cp.output_matches_pure -eq $true) ("resumed={0}; output_matches_pure={1}; version={2}; step={3}" -f $(if ($cp) { $cp.resumed } else { "" }), $(if ($cp) { $cp.output_matches_pure } else { "" }), $(if ($cp) { $cp.version } else { "" }), $(if ($cp) { $cp.step } else { "" }))
    Add-Chk $rec "old_token_checkpoint_save_rejected" ($oldCpOutcome -eq "rejected") ("outcome={0}; reason={1}" -f $oldCpOutcome, $(if ($oldCp) { $oldCp.reason } else { "" }))
    Add-Chk $rec "old_token_checkpoint_rejection_recorded" ($cpRejs.Count -ge 1) ("checkpoint_save_rejections={0}; all={1}" -f $cpRejs.Count, $rejs.Count)
    Add-Chk $rec "db_checkpoint_chain_multiversion" (@($diag.checkpoints).Count -ge 2 -and @($diag.lease_rows | Where-Object { $_.generation -ge 2 }).Count -ge 1) ("checkpoint_versions={0}; lease_generations={1}; lease_status={2}; results={3}; effects={4}" -f @($diag.checkpoints).Count, (@($diag.lease_rows | ForEach-Object { $_.generation }) -join ","), (@($diag.lease_rows | ForEach-Object { $_.status }) -join ","), $diag.results, $diag.effects)
    Add-Chk $rec "one_result_one_effect" ([int]$diag.results -eq 1 -and [int]$diag.effects -eq 1) ("results={0}; effects={1}" -f $diag.results, $diag.effects)
    Add-Chk $rec "tools_validate_ok" ($val.Ok -and $val.Json.ok -eq $true) ("exit={0} ok={1} checks={2}/{3}" -f $val.ExitCode, $val.Json.ok, $val.Json.checks_passed, $val.Json.checks_total)
    $rec.limitations = @("Same-host DB-authoritative takeover probe; no multi-host claim.")
    return Complete-Fault -Rec $rec
}

# =========================================================================== CORE: checkpoint corruption fail-closed (end-to-end)

function Invoke-Fault-CHK01 {
    $id = "DOCKER-CHK01"; $wf = "$($Ctx.Prefix)-chk01"; $tid = "$($Ctx.Prefix)-chk01-task-001"
    $rec = New-Fault -Id $id -Name "checkpoint corruption fail-closed: checkpointed task -> node kill -> blob tampered -> takeover load rejects checkpoint_corrupt -> task FAILED, no result/effect" -Class "DOCKER_CONTAINER" -Command "seed single checkpointable task; wait checkpoint>=3; docker kill <owner node>; docker stop schedulers; p3-docker-tools corrupt-checkpoint --task-id $tid; docker start schedulers; wait; validate"
    $seed = Invoke-SeedWorkflow -Workflow $wf -Tasks 1 -Steps 10 -DelayMs 250 -Prefix "$($Ctx.Prefix)-chk01"
    if (-not (Add-SeedEvidence -Rec $rec -Id $id -Seed $seed -Workflow $wf)) { return Complete-Fault -Rec $rec }
    # wait until the task is RUNNING with checkpoint_version >= 3
    $sw = [System.Diagnostics.Stopwatch]::StartNew(); $okcp = $false; $cpv = 0; $ownerNode = ""
    while ($sw.Elapsed.TotalSeconds -lt 25) {
        $st = Invoke-PsqlJson -Sql "SELECT json_build_object('status',status,'cpv',current_checkpoint_version,'owner',(SELECT owner_node_id FROM p3_leases WHERE task_id='$tid')) FROM p3_tasks WHERE task_id='$tid'"
        if ($st.ok -and $null -ne $st.data) {
            $cpv = [int]$st.data.cpv; $ownerNode = [string]$st.data.owner
            if ($st.data.status -eq "RUNNING" -and $cpv -ge 3) { $okcp = $true; break }
            if ($st.data.status -in @("SUCCEEDED", "FAILED")) { break }
        }
        Start-Sleep -Milliseconds 120
    }
    Add-Chk $rec "task_checkpointed_before_corruption" $okcp ("checkpoint_version={0}; owner_node={1}; status_poll={2}" -f $cpv, $ownerNode, $st.data.status)
    if (-not $okcp) { return Complete-Fault -Rec $rec }
    $ownerContainer = Get-NodeContainerForNodeId -NodeId $ownerNode
    $cpBefore = Invoke-PsqlJson -Sql "SELECT json_build_object('checkpoint_id',current_checkpoint_id::text,'checkpoint_version',current_checkpoint_version,'blob_sha256',(SELECT content_sha256 FROM p3_checkpoint_blobs WHERE checkpoint_id=t.current_checkpoint_id),'blob_content',(SELECT content FROM p3_checkpoint_blobs WHERE checkpoint_id=t.current_checkpoint_id)) FROM p3_tasks t WHERE task_id='$tid'"
    Add-Ev $rec (Save-RawJson -RunDir $Ctx.RunDir -Name "$id-checkpoint-before.json" -Object $cpBefore.data)
    $rec.before = ConvertTo-CompactWorkflow (Get-WorkflowSnapshot -Workflow $wf)

    # 1) FREEZE all schedulers first (immediate SIGKILL; no drain) so no real node can be granted/take over while we tamper
    $injectMs = Get-UtcNowMs; $rec.injected_at = Format-UtcMs $injectMs
    $stop = Invoke-Docker -DockerArgs @("kill", "p3docker-scheduler-1", "p3docker-scheduler-2", "p3docker-scheduler-3")
    $schedStoppedMs = Get-UtcNowMs
    Add-Ev $rec (Save-Raw -RunDir $Ctx.RunDir -Name "$id-schedulers-stopped.txt" -Text ("docker kill schedulers 1..3 exit={0} err={1}; elapsed_ms={2}" -f $stop.ExitCode, $stop.Err, ($schedStoppedMs - $injectMs)))
    $schedStopped = $true
    foreach ($s in $script:SchedulerContainers) { if ((Get-ContainerState -Name $s).Status -ne "exited") { $schedStopped = $false } }
    Add-Chk $rec "schedulers_held_for_deterministic_tamper_window" $schedStopped ("stopped={0}; elapsed_ms={1}" -f (@($script:SchedulerContainers | Where-Object { (Get-ContainerState -Name $_).Status -ne "exited" }) -join ","), ($schedStoppedMs - $injectMs))

    # 2) stop the owner node and disable policy auto-restart so it cannot resume its own still-active lease
    $ownerState = Get-ContainerState -Name $ownerContainer
    $upd = Invoke-Docker -DockerArgs @("update", "--restart=no", $ownerContainer)
    $kill = Invoke-Docker -DockerArgs @("kill", $ownerContainer)
    Add-Ev $rec (Save-Raw -RunDir $Ctx.RunDir -Name "$id-kill.txt" -Text ("docker update --restart=no {0} exit={1}; docker kill {2} (owner_node={3}) exit={4} err={5} old_pid={6}" -f $ownerContainer, $upd.ExitCode, $ownerContainer, $ownerNode, $kill.ExitCode, $kill.Err, $ownerState.Pid))
    Add-Chk $rec "owner_node_killed" ($upd.ExitCode -eq 0 -and $kill.ExitCode -eq 0) ("container={0}; node={1}; old_pid={2}; restart_policy=no during tamper window" -f $ownerContainer, $ownerNode, $ownerState.Pid)
    # re-read the checkpoint now that the task can no longer advance; the same checkpoint id is compared before/after tamper
    $cpBefore = Invoke-PsqlJson -Sql "SELECT json_build_object('checkpoint_id',current_checkpoint_id::text,'checkpoint_version',current_checkpoint_version,'blob_sha256',(SELECT content_sha256 FROM p3_checkpoint_blobs WHERE checkpoint_id=t.current_checkpoint_id),'blob_content',(SELECT content FROM p3_checkpoint_blobs WHERE checkpoint_id=t.current_checkpoint_id)) FROM p3_tasks t WHERE task_id='$tid'"
    Add-Ev $rec (Save-RawJson -RunDir $Ctx.RunDir -Name "$id-checkpoint-before.json" -Object $cpBefore.data)
    # 3) tamper the current checkpoint blob content only (metadata/digest unchanged) using p3-docker-tools
    $corrupt = Invoke-Tools -ToolArgs @("corrupt-checkpoint", "--task-id", $tid)
    Add-Ev $rec (Save-Raw -RunDir $Ctx.RunDir -Name "$id-corrupt-checkpoint.json" -Text ([string]$corrupt.Out))
    if ($corrupt.Err) { Add-Ev $rec (Save-Raw -RunDir $Ctx.RunDir -Name "$id-corrupt-checkpoint.stderr.txt" -Text ([string]$corrupt.Err)) }
    $cpAfter = Invoke-PsqlJson -Sql "SELECT json_build_object('checkpoint_id',current_checkpoint_id::text,'checkpoint_version',current_checkpoint_version,'blob_sha256',(SELECT content_sha256 FROM p3_checkpoint_blobs WHERE checkpoint_id=t.current_checkpoint_id),'blob_content',(SELECT content FROM p3_checkpoint_blobs WHERE checkpoint_id=t.current_checkpoint_id)) FROM p3_tasks t WHERE task_id='$tid'"
    Add-Ev $rec (Save-RawJson -RunDir $Ctx.RunDir -Name "$id-checkpoint-after.json" -Object $cpAfter.data)
    $cBefore = $cpBefore.data; $cAfter = $cpAfter.data
    $corruptOk = ($corrupt.Ok -and $corrupt.Json.ok -eq $true)
    $contentChanged = ($null -ne $cBefore -and $null -ne $cAfter -and [string]$cBefore.blob_content -ne [string]$cAfter.blob_content)
    $shaUnchanged = ($null -ne $cBefore -and $null -ne $cAfter -and [string]$cBefore.blob_sha256 -eq [string]$cAfter.blob_sha256)
    Add-Chk $rec "corrupt_checkpoint_tool_ok" $corruptOk ("exit={0} ok={1} checkpoint_id={2} version={3}" -f $corrupt.ExitCode, $(if ($corrupt.Json) { $corrupt.Json.ok } else { "no-json" }), $(if ($corrupt.Json) { $corrupt.Json.checkpoint_id } else { "" }), $(if ($corrupt.Json) { $corrupt.Json.checkpoint_version } else { "" }))
    Add-Chk $rec "blob_content_changed_metadata_sha_unchanged" ($contentChanged -and $shaUnchanged) ("content_changed={0}; sha256_unchanged={1}; sha={2}" -f $contentChanged, $shaUnchanged, $(if ($cAfter) { $cAfter.blob_sha256 } else { "" }))

    # 4) restart schedulers -> lease expires -> takeover loads corrupt checkpoint -> fail closed
    $start = Invoke-Docker -DockerArgs @("start", "p3docker-scheduler-1", "p3docker-scheduler-2", "p3docker-scheduler-3")
    $startedMs = Get-UtcNowMs
    Add-Ev $rec (Save-Raw -RunDir $Ctx.RunDir -Name "$id-schedulers-started.txt" -Text ("docker start schedulers exit={0} err={1}" -f $start.ExitCode, $start.Err))
    $term = Wait-WorkflowTerminal -Workflow $wf -TimeoutSec 90
    $endMs = Get-UtcNowMs; $rec.recovered_at = Format-UtcMs $endMs; $rec.recovery_ms = [int]($endMs - $injectMs)
    $diag = Get-TaskDiagnostics -TaskId $tid
    Add-Ev $rec (Save-RawJson -RunDir $Ctx.RunDir -Name "$id-diagnostics.json" -Object $diag)
    $rejs = @(Get-RejectionRows -TaskId $tid)
    Add-Ev $rec (Save-RawJson -RunDir $Ctx.RunDir -Name "$id-rejections.json" -Object $rejs)
    $snapAfter = Get-WorkflowSnapshot -Workflow $wf
    $rec.after = ConvertTo-CompactWorkflow $snapAfter
    Add-Ev $rec (Save-DbSnapshot -RunDir $Ctx.RunDir -Name "$id-after" -Workflow $wf)
    Add-Ev $rec (Save-ContainerLogs -RunDir $Ctx.RunDir -Id $id -Containers @("p3docker-node-1", "p3docker-node-2", "p3docker-node-3", "p3docker-node-4", "p3docker-scheduler-1") -SinceIso (Format-UtcMs ($injectMs - 3000)))
    $val = Invoke-Tools -ToolArgs @("validate", "--workflow", $wf)
    Add-Ev $rec (Save-Raw -RunDir $Ctx.RunDir -Name "$id-validate.json" -Text ([string]$val.Out))

    $loadRejs = @($rejs | Where-Object { ($_.operation -match "checkpoint_load") -and ($_.reason -match "checkpoint_corrupt") })
    $lastErr = if ($null -ne $diag.task) { [string]$diag.task.last_error } else { "" }
    $nodeLogs = Get-ChildItem -Path (Join-Path $Ctx.RunDir "raw") -Filter "$id-p3docker-node-*.log" -ErrorAction SilentlyContinue | ForEach-Object { Get-Content -Raw -Path $_.FullName }
    $logText = ($nodeLogs -join "`n")
    $sawLoadFail = ($logText -match "checkpoint_load_failed") -and ($logText -match "checkpoint_corrupt")
    $sawResume = ($logText -match "checkpoint_loaded")
    Add-Chk $rec "task_failed_closed" ($diag.task.status -eq "FAILED" -and $lastErr -match "checkpoint_corrupt") ("status={0}; last_error={1}; attempt={2}; checkpoint_version={3}" -f $diag.task.status, $lastErr, $diag.task.attempt, $diag.task.checkpoint_version)
    Add-Chk $rec "workflow_failed" ($term.status -eq "FAILED" -and -not $term.timed_out) ("status={0}" -f $term.status)
    Add-Chk $rec "no_result_no_effect" ([int]$diag.results -eq 0 -and [int]$diag.effects -eq 0) ("results={0}; effects={1}" -f $diag.results, $diag.effects)
    Add-Chk $rec "checkpoint_load_rejection_checkpoint_corrupt" ($loadRejs.Count -ge 1) ("load_rejections={0}; all_rejections={1}; ops={2}" -f $loadRejs.Count, $rejs.Count, (@($rejs | ForEach-Object { "$($_.operation):$($_.reason)" }) -join ","))
    Add-Chk $rec "node_logs_show_checkpoint_load_failed_corrupt" $sawLoadFail ("checkpoint_load_failed_with_checkpoint_corrupt={0}; checkpoint_loaded_seen={1} (latest checkpoint was corrupt, so load must fail closed with no successful resume)" -f $sawLoadFail, $sawResume)
    Add-Chk $rec "tools_validate_reports_failure_not_success" ($val.ExitCode -ne 0 -and $val.Json.ok -ne $true) ("exit={0} ok={1} failed_checks={2}" -f $val.ExitCode, $(if ($val.Json) { $val.Json.ok } else { "no-json" }), $(if ($val.Json) { (@($val.Json.failed_checks) -join ",") } else { "" }))

    # 4b) restore the owner node's restart policy and start it again before the follow-up workflow
    $upd2 = Invoke-Docker -DockerArgs @("update", "--restart=unless-stopped", $ownerContainer)
    $ostart = Invoke-Docker -DockerArgs @("start", $ownerContainer)
    $ohealth = Wait-ContainerHealthy -Name $ownerContainer -TimeoutSec 25
    Add-Ev $rec (Save-Raw -RunDir $Ctx.RunDir -Name "$id-owner-restored.txt" -Text ("docker update --restart=unless-stopped {0} exit={1}; docker start exit={2}; healthy={3}; elapsed_ms={4}" -f $ownerContainer, $upd2.ExitCode, $ostart.ExitCode, $ohealth.ok, $ohealth.elapsed_ms))
    Add-Chk $rec "owner_node_restored_healthy" $ohealth.ok ("container={0}; healthy={1}; elapsed_ms={2}" -f $ownerContainer, $ohealth.ok, $ohealth.elapsed_ms)
    # 5) fresh follow-up workflow proves the stack is healthy again
    $wf2 = "$($Ctx.Prefix)-chk01-followup"
    $seed2 = Invoke-SeedWorkflow -Workflow $wf2 -Tasks 8 -Steps 3 -DelayMs 80 -Prefix "$($Ctx.Prefix)-chk01f"
    $term2 = Wait-WorkflowTerminal -Workflow $wf2 -TimeoutSec 90
    $val2 = Invoke-Tools -ToolArgs @("validate", "--workflow", $wf2)
    Add-Ev $rec (Save-Raw -RunDir $Ctx.RunDir -Name "$id-followup-validate.json" -Text ([string]$val2.Out))
    Add-Chk $rec "fresh_followup_workflow_passes" ($seed2.Ok -and $term2.status -eq "SUCCEEDED" -and $val2.Ok -and $val2.Json.ok -eq $true) ("followup={0}; exit={1}; ok={2}" -f $term2.status, $val2.ExitCode, $(if ($val2.Json) { $val2.Json.ok } else { "no-json" }))
    $rec.limitations = @("Single-host Docker desktop; node kill is a process kill, not host failure. Schedulers were stopped briefly only to hold a deterministic tamper window. Checkpoint blob content was tampered while metadata/content_sha256 stayed unchanged; fail-closed verified end-to-end by real node takeover. Only this unique task/workflow ends FAILED by design (no result/effect); no other rows affected.")
    return Complete-Fault -Rec $rec
}

# =========================================================================== CORE: outbox + duplicate idempotency

function Invoke-Fault-OUTBOX01 {
    $id = "DOCKER-OUTBOX01"; $wf = "$($Ctx.Prefix)-outbox01"
    $rec = New-Fault -Id $id -Name "outbox pending/published audit + simulated relay: crash-before-ack then redelivery, no row loss/dup" -Class "DOCKER_CONTAINER" -Command "seed workflow; inspect p3_outbox; SQL simulated relay on this workflow's rows only (mark attempts/published); verify row count/event ids"
    $seed = Invoke-SeedWorkflow -Workflow $wf -Tasks 12 -Steps 3 -DelayMs 80 -Prefix "$($Ctx.Prefix)-outbox01"
    if (-not (Add-SeedEvidence -Rec $rec -Id $id -Seed $seed -Workflow $wf)) { return Complete-Fault -Rec $rec }
    $term = Wait-WorkflowTerminal -Workflow $wf -TimeoutSec 90
    Add-Chk $rec "workflow_succeeded" ($term.status -eq "SUCCEEDED" -and -not $term.timed_out) ("status={0}" -f $term.status)
    $val = Invoke-Tools -ToolArgs @("validate", "--workflow", $wf)
    Add-Ev $rec (Save-Raw -RunDir $Ctx.RunDir -Name "$id-validate.json" -Text ([string]$val.Out))
    Add-Chk $rec "tools_validate_ok" ($val.Ok -and $val.Json.ok -eq $true) ("exit={0} ok={1} checks={2}/{3}" -f $val.ExitCode, $val.Json.ok, $val.Json.checks_passed, $val.Json.checks_total)
    $w = $wf.Replace("'", "''")
    $q = "SELECT coalesce(json_agg(json_build_object('event_id',event_id::text,'publisher',publisher,'subject',subject,'task_id',envelope_json->>'task_id','event_type',envelope_json->>'event_type','published_at',published_at,'attempts',attempts,'last_error',last_error) ORDER BY created_at,event_id),'[]'::json) FROM p3_outbox WHERE envelope_json->>'workflow_id'='$w'"
    $rows0 = Invoke-PsqlJson -Sql $q
    if (-not $rows0.ok) { Add-Chk $rec "outbox_query_ok" $false ($rows0.error); return Complete-Fault -Rec $rec }
    $r0 = @($rows0.data)
    Add-Ev $rec (Save-RawJson -RunDir $Ctx.RunDir -Name "$id-outbox-before.json" -Object $r0)
    $rec.before = [ordered]@{ outbox_rows = $r0.Count; pending = @($r0 | Where-Object { $null -eq $_.published_at }).Count; published = @($r0 | Where-Object { $null -ne $_.published_at }).Count; global = (Get-GlobalSnapshot) }
    $pending = @($r0 | Where-Object { $null -eq $_.published_at })
    $taskRows = Invoke-PsqlJson -Sql "SELECT count(*)::bigint FROM p3_tasks WHERE workflow_id='$w' AND status='SUCCEEDED'"
    $resultRows = Invoke-PsqlJson -Sql "SELECT count(*)::bigint FROM p3_results r JOIN p3_tasks t ON t.task_id=r.task_id WHERE t.workflow_id='$w'"
    Add-Chk $rec "outbox_rows_present_for_workflow" ($r0.Count -eq 13) ("outbox_rows={0} (expected 12 result rows + 1 WORKFLOW_FINALIZED row); succeeded_tasks={1}; results={2}" -f $r0.Count, $taskRows.data, $resultRows.data)
    Add-Chk $rec "runtime_has_no_publisher_all_pending" ($pending.Count -eq $r0.Count -and $pending.Count -eq 13) ("pending={0}/{1} (P3 runtime inserts outbox rows on RESULT_COMMITTED / WORKFLOW_FINALIZED; no relay/publisher exists in runtime)" -f $pending.Count, $r0.Count)

    # Simulated relay on ONLY this workflow's rows. Phase 1: "publish then crash before ack" on the first 2 rows.
    $p1 = @($pending | Select-Object -First 2 | ForEach-Object { $_.event_id })
    $injectMs = Get-UtcNowMs; $rec.injected_at = Format-UtcMs $injectMs
    if ($p1.Count -gt 0) {
        $inList = (@($p1 | ForEach-Object { "'$_'::text::uuid" }) -join ",")
        $r = Invoke-Psql -Sql "UPDATE p3_outbox SET attempts=attempts+1, last_error='simulated_abort_before_ack' WHERE event_id IN ($inList) AND published_at IS NULL"
        Add-Ev $rec (Save-Raw -RunDir $Ctx.RunDir -Name "$id-relay-crash.txt" -Text ("simulated publish-then-crash on {0} rows: exit={1} err={2}" -f $p1.Count, $r.ExitCode, $r.Err))
    }
    $mid = Invoke-PsqlJson -Sql "SELECT json_build_object('rows',count(*),'pending',count(*) FILTER (WHERE published_at IS NULL),'attempts_sum',coalesce(sum(attempts),0),'aborted',count(*) FILTER (WHERE last_error='simulated_abort_before_ack' AND published_at IS NULL)) FROM p3_outbox WHERE envelope_json->>'workflow_id'='$w'"
    Add-Ev $rec (Save-RawJson -RunDir $Ctx.RunDir -Name "$id-outbox-mid.json" -Object $mid.data)
    Add-Chk $rec "relay_crash_before_ack_leaves_rows_pending" ($mid.ok -and [int]$mid.data.rows -eq $r0.Count -and [int]$mid.data.aborted -eq $p1.Count -and [int]$mid.data.pending -eq $pending.Count) ("rows={0} (before {1}); aborted_pending={2}; pending={3}" -f $mid.data.rows, $r0.Count, $mid.data.aborted, $mid.data.pending)

    # Phase 2: redelivery - publish remaining pending rows (idempotent: only published_at IS NULL)
    $r2 = Invoke-Psql -Sql "UPDATE p3_outbox SET published_at=clock_timestamp(), attempts=attempts+1, last_error=NULL WHERE envelope_json->>'workflow_id'='$w' AND published_at IS NULL"
    $endMs = Get-UtcNowMs; $rec.recovered_at = Format-UtcMs $endMs; $rec.recovery_ms = [int]($endMs - $injectMs)
    Add-Ev $rec (Save-Raw -RunDir $Ctx.RunDir -Name "$id-relay-redeliver.txt" -Text ("redelivery/publish pending rows: exit={0} err={1}" -f $r2.ExitCode, $r2.Err))
    $rows1 = Invoke-PsqlJson -Sql $q
    $r1 = @($rows1.data)
    Add-Ev $rec (Save-RawJson -RunDir $Ctx.RunDir -Name "$id-outbox-after.json" -Object $r1)
    $rec.after = [ordered]@{ outbox_rows = $r1.Count; pending = @($r1 | Where-Object { $null -eq $_.published_at }).Count; published = @($r1 | Where-Object { $null -ne $_.published_at }).Count; attempts_sum = (($r1 | Measure-Object -Property attempts -Sum).Sum); global = (Get-GlobalSnapshot) }
    $distinctEv = @($r1 | ForEach-Object { $_.event_id } | Sort-Object -Unique).Count
    $abortedNow = @($r1 | Where-Object { $_.event_id -in $p1 })
    Add-Chk $rec "redelivery_marks_all_published_no_row_loss" ($rows1.ok -and $r1.Count -eq $r0.Count -and $distinctEv -eq $r0.Count -and @($r1 | Where-Object { $null -eq $_.published_at }).Count -eq 0) ("rows_before={0} rows_after={1} distinct_event_ids={2} pending_after={3}" -f $r0.Count, $r1.Count, $distinctEv, @($r1 | Where-Object { $null -eq $_.published_at }).Count)
    Add-Chk $rec "crash_rows_retried_attempts_incremented" (@($abortedNow | Where-Object { [int]$_.attempts -eq 2 -and $null -ne $_.published_at }).Count -eq $p1.Count) ("aborted_rows={0}; attempts={1}" -f $p1.Count, (@($abortedNow | ForEach-Object { "$($_.event_id.Substring(0,8)):$($_.attempts)" }) -join ","))
    $tids = @($r1 | Where-Object { $_.task_id } | ForEach-Object { $_.task_id } | Sort-Object -Unique)
    $resultTaskIds = @((Invoke-PsqlJson -Sql "SELECT coalesce(json_agg(r.task_id ORDER BY r.task_id),'[]'::json) FROM p3_results r JOIN p3_tasks t ON t.task_id=r.task_id WHERE t.workflow_id='$w'").data)
    Add-Chk $rec "one_outbox_row_per_result_task" (@($tids | Where-Object { $_ }).Count -eq 12 -and @($resultTaskIds | Where-Object { $tids -notcontains $_ }).Count -eq 0) ("outbox_distinct_task_ids={0} (expected 12; +1 workflow row); results={1}" -f $tids.Count, $resultTaskIds.Count)

    # Duplicate outbox row (same event_id) must be rejected by PK; row count unchanged.
    if ($r1.Count -gt 0) {
        $dupId = $r1[0].event_id
        $dup = Invoke-Psql -Sql "INSERT INTO p3_outbox(event_id,publisher,subject,envelope_json) SELECT event_id,publisher,subject,envelope_json FROM p3_outbox WHERE event_id='$dupId'::text::uuid"
        $cnt = Invoke-PsqlJson -Sql "SELECT count(*)::bigint FROM p3_outbox WHERE envelope_json->>'workflow_id'='$w'"
        Add-Chk $rec "duplicate_outbox_event_id_insert_rejected" (-not $dup.Ok -and [int]$cnt.data -eq $r0.Count) ("duplicate_insert_exit={0}; sqlstate_hint={1}; rows_after_dup_attempt={2}" -f $dup.ExitCode, (($dup.Err -split "`n" | Select-Object -First 1) -replace '\s+', ' '), $cnt.data)
    }
    $rec.limitations = @("P3 runtime has NO outbox publisher and NO NATS consumer; outbox rows are intentionally left pending by the runtime. Relay/redelivery here is a bench-style SQL simulation on this workflow's rows only (attempts/published_at); it is not a real message-broker delivery. Event-id PK + one-result-per-task + append-only ledger are the DB idempotency boundary. No rows deleted; other workflows' outbox rows untouched.")
    return Complete-Fault -Rec $rec
}

function Invoke-Fault-DUP01 {
    $id = "DOCKER-DUP01"; $wf = "$($Ctx.Prefix)-dup01"
    $rec = New-Fault -Id $id -Name "duplicate result/effect/outbox attempts rejected by DB idempotency constraints; second relay pass is a no-op; completed task refused by race probe" -Class "DOCKER_CONTAINER" -Command "seed workflow; attempt duplicate INSERTs (p3_results PK, p3_side_effect_ledger PK/idempotency_key, p3_outbox PK); second relay pass; fault-race on completed task"
    $seed = Invoke-SeedWorkflow -Workflow $wf -Tasks 10 -Steps 3 -DelayMs 80 -Prefix "$($Ctx.Prefix)-dup01"
    if (-not (Add-SeedEvidence -Rec $rec -Id $id -Seed $seed -Workflow $wf)) { return Complete-Fault -Rec $rec }
    $term = Wait-WorkflowTerminal -Workflow $wf -TimeoutSec 90
    $val = Invoke-Tools -ToolArgs @("validate", "--workflow", $wf)
    Add-Ev $rec (Save-Raw -RunDir $Ctx.RunDir -Name "$id-validate.json" -Text ([string]$val.Out))
    $w = $wf.Replace("'", "''")
    $cnt0 = Invoke-PsqlJson -Sql "SELECT json_build_object('tasks',(SELECT count(*) FROM p3_tasks WHERE workflow_id='$w'),'results',(SELECT count(*) FROM p3_results r JOIN p3_tasks t ON t.task_id=r.task_id WHERE t.workflow_id='$w'),'effects',(SELECT count(*) FROM p3_side_effect_ledger e JOIN p3_tasks t ON t.task_id=e.task_id WHERE t.workflow_id='$w'),'outbox',(SELECT count(*) FROM p3_outbox WHERE envelope_json->>'workflow_id'='$w'))"
    $rec.before = $cnt0.data
    Add-Ev $rec (Save-RawJson -RunDir $Ctx.RunDir -Name "$id-counts-before.json" -Object $cnt0.data)
    # choose a succeeded task and its result row
    $pick = Invoke-PsqlJson -Sql "SELECT json_build_object('task_id',r.task_id,'effect_id',(SELECT effect_id::text FROM p3_side_effect_ledger e WHERE e.task_id=r.task_id LIMIT 1),'outbox_event_id',(SELECT event_id::text FROM p3_outbox o WHERE o.envelope_json->>'task_id'=r.task_id LIMIT 1)) FROM p3_results r JOIN p3_tasks t ON t.task_id=r.task_id WHERE t.workflow_id='$w' AND t.status='SUCCEEDED' ORDER BY r.task_id LIMIT 1"
    if (-not $pick.ok -or $null -eq $pick.data) { Add-Chk $rec "pick_result_row" $false ("no succeeded task/result: {0}" -f $pick.error); return Complete-Fault -Rec $rec }
    $tid = [string]$pick.data.task_id; $effId = [string]$pick.data.effect_id; $outId = [string]$pick.data.outbox_event_id
    Add-Ev $rec (Save-RawJson -RunDir $Ctx.RunDir -Name "$id-picked-row.json" -Object $pick.data)

    $injectMs = Get-UtcNowMs; $rec.injected_at = Format-UtcMs $injectMs
    # 1) duplicate result (same task_id -> PK)
    $dupRes = Invoke-Psql -Sql "INSERT INTO p3_results(task_id,workflow_id,agent_id,node_id,lease_id,lease_generation,fencing_token,idempotency_key,input_digest,output_digest,output_json,created_at) SELECT task_id,workflow_id,agent_id,node_id,lease_id,lease_generation,fencing_token,idempotency_key||'-dup',input_digest,output_digest,output_json,created_at FROM p3_results WHERE task_id='$tid'"
    Add-Ev $rec (Save-Raw -RunDir $Ctx.RunDir -Name "$id-dup-result.txt" -Text ("INSERT duplicate p3_results task=$tid exit={0}`n{1}" -f $dupRes.ExitCode, $dupRes.Err))
    Add-Chk $rec "duplicate_result_insert_rejected" (-not $dupRes.Ok -and $dupRes.Err -match "duplicate key|p3_results_pkey|unique") ("exit={0}; err={1}" -f $dupRes.ExitCode, (($dupRes.Err -split "`n" | Select-Object -First 1) -replace '\s+', ' '))
    # 2) duplicate effect (same effect_id -> PK; same idempotency_key -> unique)
    $dupEff = Invoke-Psql -Sql "INSERT INTO p3_side_effect_ledger(effect_id,idempotency_key,task_id,lease_id,lease_owner,owner_node_id,lease_generation,fencing_token,effect_type,payload_digest,payload_json,committed_at) SELECT effect_id,idempotency_key,task_id,lease_id,lease_owner,owner_node_id,lease_generation,fencing_token,effect_type,payload_digest,payload_json,committed_at FROM p3_side_effect_ledger WHERE effect_id='$effId'::text::uuid"
    Add-Ev $rec (Save-Raw -RunDir $Ctx.RunDir -Name "$id-dup-effect.txt" -Text ("INSERT duplicate p3_side_effect_ledger effect=$effId exit={0}`n{1}" -f $dupEff.ExitCode, $dupEff.Err))
    Add-Chk $rec "duplicate_effect_insert_rejected" (-not $dupEff.Ok -and $dupEff.Err -match "duplicate key|p3_side_effect_ledger_pkey|unique") ("exit={0}; err={1}" -f $dupEff.ExitCode, (($dupEff.Err -split "`n" | Select-Object -First 1) -replace '\s+', ' '))
    # 3) duplicate outbox event_id (same event is the redelivery identity -> PK)
    $dupOut = Invoke-Psql -Sql "INSERT INTO p3_outbox(event_id,publisher,subject,envelope_json,created_at) SELECT event_id,publisher,subject,envelope_json,created_at FROM p3_outbox WHERE event_id='$outId'::text::uuid"
    Add-Ev $rec (Save-Raw -RunDir $Ctx.RunDir -Name "$id-dup-outbox.txt" -Text ("INSERT duplicate p3_outbox event=$outId exit={0}`n{1}" -f $dupOut.ExitCode, $dupOut.Err))
    Add-Chk $rec "duplicate_outbox_insert_rejected" (-not $dupOut.Ok -and $dupOut.Err -match "duplicate key|p3_outbox_pkey|unique") ("exit={0}; err={1}" -f $dupOut.ExitCode, (($dupOut.Err -split "`n" | Select-Object -First 1) -replace '\s+', ' '))
    # 4) second relay pass is a no-op after first pass published the row (simulate relay for this workflow only)
    $relay1 = Invoke-Psql -Sql "WITH u AS (UPDATE p3_outbox SET published_at=clock_timestamp(), attempts=attempts+1 WHERE envelope_json->>'workflow_id'='$w' AND published_at IS NULL RETURNING 1) SELECT count(*) FROM u"
    $relay2 = Invoke-Psql -Sql "WITH u AS (UPDATE p3_outbox SET published_at=clock_timestamp(), attempts=attempts+1 WHERE envelope_json->>'workflow_id'='$w' AND published_at IS NULL RETURNING 1) SELECT count(*) FROM u"
    $published = Invoke-PsqlJson -Sql "SELECT count(*)::bigint FROM p3_outbox WHERE envelope_json->>'workflow_id'='$w' AND published_at IS NOT NULL"
    Add-Ev $rec (Save-Raw -RunDir $Ctx.RunDir -Name "$id-relay-passes.txt" -Text ("relay pass1 published={0}; relay pass2 published={1}; outbox_published_total={2}" -f $relay1.Out.Trim(), $relay2.Out.Trim(), $published.data))
    Add-Chk $rec "second_relay_pass_is_noop" ($relay1.Out.Trim() -eq "11" -and $relay2.Out.Trim() -eq "0" -and [int]$published.data -eq 11) ("pass1_updated={0}; pass2_updated={1}; published_total={2} (10 result rows + 1 workflow row)" -f $relay1.Out.Trim(), $relay2.Out.Trim(), $published.data)
    # 5) completed task cannot be re-leased by the race probe (refuses non-fresh task; exit 2)
    $race = Invoke-Tools -ToolArgs @("fault-race", "--task-id", $tid)
    Add-Ev $rec (Save-Raw -RunDir $Ctx.RunDir -Name "$id-race-on-completed.json" -Text ("stdout: {0}`nstderr: {1}" -f $race.Out, $race.Err))
    Add-Chk $rec "completed_task_refused_by_race_probe" ($race.ExitCode -eq 2 -and -not $race.Ok) ("exit={0}; stderr={1}" -f $race.ExitCode, (($race.Err -split "`n" | Select-Object -First 1) -replace '\s+', ' '))
    $cnt1 = Invoke-PsqlJson -Sql "SELECT json_build_object('tasks',(SELECT count(*) FROM p3_tasks WHERE workflow_id='$w'),'results',(SELECT count(*) FROM p3_results r JOIN p3_tasks t ON t.task_id=r.task_id WHERE t.workflow_id='$w'),'effects',(SELECT count(*) FROM p3_side_effect_ledger e JOIN p3_tasks t ON t.task_id=e.task_id WHERE t.workflow_id='$w'),'outbox',(SELECT count(*) FROM p3_outbox WHERE envelope_json->>'workflow_id'='$w'))"
    $endMs = Get-UtcNowMs; $rec.recovered_at = Format-UtcMs $endMs; $rec.recovery_ms = [int]($endMs - $injectMs)
    $rec.after = $cnt1.data
    Add-Ev $rec (Save-RawJson -RunDir $Ctx.RunDir -Name "$id-counts-after.json" -Object $cnt1.data)
    Add-Chk $rec "no_duplicate_rows_after_attempts" ([int]$cnt1.data.results -eq [int]$cnt0.data.results -and [int]$cnt1.data.effects -eq [int]$cnt0.data.effects -and [int]$cnt1.data.outbox -eq [int]$cnt0.data.outbox -and [int]$cnt1.data.tasks -eq 10) ("before results/effects/outbox={0}/{1}/{2}; after={3}/{4}/{5}" -f $cnt0.data.results, $cnt0.data.effects, $cnt0.data.outbox, $cnt1.data.results, $cnt1.data.effects, $cnt1.data.outbox)
    Add-Chk $rec "tools_validate_ok" ($val.Ok -and $val.Json.ok -eq $true -and $term.status -eq "SUCCEEDED") ("exit={0} ok={1} workflow={2}" -f $val.ExitCode, $val.Json.ok, $term.status)
    $rec.limitations = @("P3 runtime has no NATS consumer/outbox publisher; duplicate-delivery idempotency is exercised at the DB boundary (p3_results PK, append-only effect ledger PK + idempotency_key, p3_outbox event_id PK, UPDATE ... WHERE published_at IS NULL relay pass). Not a real broker redelivery test; no rows deleted; only this workflow's outbox rows marked published.")
    return Complete-Fault -Rec $rec
}

# =========================================================================== NETWORK

function Invoke-Fault-NET01 {
    $id = "DOCKER-NET01"; $target = "p3docker-node-1"
    $rec = New-Fault -Id $id -Name "tc netem delay 300ms +/-80ms normal on node-1 eth0 -> DB RTT/latency up; qdisc removed -> recovered" -Class "NETWORK" -Command "tc qdisc add dev eth0 root netem delay 300ms 80ms distribution normal (in node-1 netns); probe; tc qdisc del dev eth0 root"
    $dbIp = Get-ContainerIp -Name $script:DbPrimary
    $dbName = "p3-postgres-primary"
    Reset-TargetNetfault -Target $target | Out-Null
    $basePing = Get-PingStats -Target $target -PeerIp $dbIp -Count 8
    $baseTcp = Get-TcpConnectProbe -Target $target -HostName $dbIp -Port 5432 -TimeoutSec 4
    $adminBase = Invoke-Admin -Container $target -Port 19201 -Path "/health"
    Add-Ev $rec (Save-Raw -RunDir $Ctx.RunDir -Name "$id-baseline.txt" -Text ("db_ip={0}`nping: {1}`ntcp: {2}`nadmin_health_ok={3}" -f $dbIp, ($basePing.raw -replace "`r?`n", " | "), $baseTcp.raw, $adminBase.ok))
    $rec.before = [ordered]@{ ping = $basePing; tcp = $baseTcp; admin_health_ok = $adminBase.ok }
    $injectMs = Get-UtcNowMs; $rec.injected_at = Format-UtcMs $injectMs
    $add = Invoke-Netfault -Target $target -Shell "tc qdisc add dev eth0 root netem delay 300ms 80ms distribution normal && tc qdisc show dev eth0"
    Add-Ev $rec (Save-Raw -RunDir $Ctx.RunDir -Name "$id-qdisc-add.txt" -Text ("exit={0}`n{1}`n{2}" -f $add.ExitCode, $add.Out, $add.Err))
    $delayPing = Get-PingStats -Target $target -PeerIp $dbIp -Count 8
    $delayTcp = Get-TcpConnectProbe -Target $target -HostName $dbIp -Port 5432 -TimeoutSec 6
    $adminDuring = Invoke-Admin -Container $target -Port 19201 -Path "/health"
    Add-Ev $rec (Save-Raw -RunDir $Ctx.RunDir -Name "$id-delayed-probes.txt" -Text ("ping: {0}`ntcp: {1}`nadmin_health_ok={2}" -f ($delayPing.raw -replace "`r?`n", " | "), $delayTcp.raw, $adminDuring.ok))
    $del = Invoke-Netfault -Target $target -Shell "tc qdisc del dev eth0 root; tc qdisc show dev eth0"
    $removeMs = Get-UtcNowMs
    Add-Ev $rec (Save-Raw -RunDir $Ctx.RunDir -Name "$id-qdisc-del.txt" -Text ("exit={0}`n{1}`n{2}" -f $del.ExitCode, $del.Out, $del.Err))
    $recPing = Get-PingStats -Target $target -PeerIp $dbIp -Count 8
    $recTcp = Get-TcpConnectProbe -Target $target -HostName $dbIp -Port 5432 -TimeoutSec 4
    $endMs = Get-UtcNowMs; $rec.recovered_at = Format-UtcMs $endMs; $rec.recovery_ms = [int]($endMs - $injectMs)
    $rec.after = [ordered]@{ ping = $recPing; tcp = $recTcp; qdisc_removed = ($del.ExitCode -eq 0) }
    $dbReach = Get-PsqlJson -Sql "SELECT 1 AS ok"
    Add-Chk $rec "baseline_db_latency_low" ($basePing.loss_pct -eq 0 -and $baseTcp.reachable -and $basePing.rtt_avg_ms -lt 20) ("baseline rtt_avg={0} ms loss={1}% tcp_connect={2} ms" -f $basePing.rtt_avg_ms, $basePing.loss_pct, $baseTcp.connect_ms)
    Add-Chk $rec "netem_delay_installed" ($add.ExitCode -eq 0 -and $add.Out -match "delay 300ms") ("qdisc: {0}" -f $add.Out.Trim())
    Add-Chk $rec "added_latency_observed" ($delayPing.rtt_avg_ms -ge 150 -and $delayTcp.reachable -and $delayTcp.connect_ms -ge 250) ("delayed rtt_avg={0} ms (base {1}); tcp_connect={2} ms (base {3}); loss={4}%" -f $delayPing.rtt_avg_ms, $basePing.rtt_avg_ms, $delayTcp.connect_ms, $baseTcp.connect_ms, $delayPing.loss_pct)
    Add-Chk $rec "target_remains_reachable_under_delay" ($delayTcp.reachable -and $adminDuring.ok) ("tcp_reachable={0}; admin_health_ok={1}" -f $delayTcp.reachable, $adminDuring.ok)
    Add-Chk $rec "qdisc_removed_and_latency_recovered" ($del.ExitCode -eq 0 -and $recPing.loss_pct -eq 0 -and $recPing.rtt_avg_ms -lt 20 -and $recTcp.reachable -and $recTcp.connect_ms -lt 100) ("restored rtt_avg={0} ms loss={1}% tcp_connect={2} ms (base {3}/{4})" -f $recPing.rtt_avg_ms, $recPing.loss_pct, $recTcp.connect_ms, $baseTcp.connect_ms, $basePing.rtt_avg_ms)
    Add-Chk $rec "db_reachable_after_recovery" ($dbReach.ok -and $dbReach.data -eq 1) ("psql SELECT 1 ok={0}" -f $dbReach.ok)
    $rec.limitations = @("tc netem applied to a single container's eth0 inside its own network namespace (p3-netfault sidecar). Loopback admin endpoint is unaffected by eth0 qdisc. Single host; no real WAN/multi-host latency claim. TCP connect latency includes kernel SYN retransmission effects.")
    return Complete-Fault -Rec $rec
}

function Invoke-Fault-NET02 {
    $id = "DOCKER-NET02"; $target = "p3docker-node-1"
    $rec = New-Fault -Id $id -Name "tc netem loss 20% on node-1 eth0 -> measured packet loss / degraded DB TCP; qdisc removed -> recovered" -Class "NETWORK" -Command "tc qdisc add dev eth0 root netem loss 20% (node-1 netns); ping 20; TCP DB probes; tc qdisc del dev eth0 root"
    $dbIp = Get-ContainerIp -Name $script:DbPrimary
    Reset-TargetNetfault -Target $target | Out-Null
    $basePing = Get-PingStats -Target $target -PeerIp $dbIp -Count 10
    $baseTcp = Get-TcpConnectProbe -Target $target -HostName $dbIp -Port 5432 -TimeoutSec 4
    Add-Ev $rec (Save-Raw -RunDir $Ctx.RunDir -Name "$id-baseline.txt" -Text ("db_ip={0}`nping: {1}`ntcp: {2}" -f $dbIp, ($basePing.raw -replace "`r?`n", " | "), $baseTcp.raw))
    $rec.before = [ordered]@{ ping = $basePing; tcp = $baseTcp }
    $injectMs = Get-UtcNowMs; $rec.injected_at = Format-UtcMs $injectMs
    $add = Invoke-Netfault -Target $target -Shell "tc qdisc add dev eth0 root netem loss 20% && tc qdisc show dev eth0"
    Add-Ev $rec (Save-Raw -RunDir $Ctx.RunDir -Name "$id-qdisc-add.txt" -Text ("exit={0}`n{1}`n{2}" -f $add.ExitCode, $add.Out, $add.Err))
    $lossPing = Get-PingStats -Target $target -PeerIp $dbIp -Count 20
    $tcpProbes = @()
    for ($i = 0; $i -lt 4; $i++) { $tcpProbes += Get-TcpConnectProbe -Target $target -HostName $dbIp -Port 5432 -TimeoutSec 4; Start-Sleep -Milliseconds 200 }
    $tcpReach = @($tcpProbes | Where-Object { $_.reachable }).Count
    Add-Ev $rec (Save-Raw -RunDir $Ctx.RunDir -Name "$id-loss-probes.txt" -Text ("ping: {0}`ntcp probes: {1}" -f ($lossPing.raw -replace "`r?`n", " | "), (($tcpProbes | ForEach-Object { $_.raw }) -join " ; ")))
    $del = Invoke-Netfault -Target $target -Shell "tc qdisc del dev eth0 root; tc qdisc show dev eth0"
    $recPing = Get-PingStats -Target $target -PeerIp $dbIp -Count 10
    $recTcp = Get-TcpConnectProbe -Target $target -HostName $dbIp -Port 5432 -TimeoutSec 4
    $endMs = Get-UtcNowMs; $rec.recovered_at = Format-UtcMs $endMs; $rec.recovery_ms = [int]($endMs - $injectMs)
    $rec.after = [ordered]@{ ping = $recPing; tcp = $recTcp; tcp_probes_reachable = $tcpReach; tcp_probes_total = 4; qdisc_removed = ($del.ExitCode -eq 0) }
    Add-Ev $rec (Save-Raw -RunDir $Ctx.RunDir -Name "$id-qdisc-del.txt" -Text ("exit={0}`n{1}`n{2}" -f $del.ExitCode, $del.Out, $del.Err))
    $dbReach = Get-PsqlJson -Sql "SELECT 1 AS ok"
    Add-Chk $rec "baseline_no_loss" ($basePing.loss_pct -eq 0 -and $baseTcp.reachable) ("baseline loss={0}% rtt_avg={1} ms tcp={2} ms" -f $basePing.loss_pct, $basePing.rtt_avg_ms, $baseTcp.connect_ms)
    Add-Chk $rec "netem_loss_installed" ($add.ExitCode -eq 0 -and $add.Out -match "loss 20%") ("qdisc: {0}" -f $add.Out.Trim())
    Add-Chk $rec "measured_packet_loss_near_configured" ($lossPing.loss_pct -ge 5 -and $lossPing.loss_pct -le 55) ("measured ping loss={0}% over 20 packets (configured 20%)" -f $lossPing.loss_pct)
    Add-Chk $rec "db_still_reachable_under_loss_with_retries" ($tcpReach -ge 1) ("tcp connect succeeded {0}/4 probes under 20% loss" -f $tcpReach)
    Add-Chk $rec "loss_removed_and_recovered" ($del.ExitCode -eq 0 -and $recPing.loss_pct -eq 0 -and $recPing.rtt_avg_ms -lt 20 -and $recTcp.reachable) ("restored loss={0}% rtt_avg={1} ms tcp_reachable={2}" -f $recPing.loss_pct, $recPing.rtt_avg_ms, $recTcp.reachable)
    Add-Chk $rec "db_reachable_after_recovery" ($dbReach.ok -and $dbReach.data -eq 1) ("psql SELECT 1 ok={0}" -f $dbReach.ok)
    $rec.limitations = @("Egress-only 20% loss on one container's eth0 (not symmetric link loss); ping/TCP probes only, no sustained workload throughput claim. Same host.")
    return Complete-Fault -Rec $rec
}

function Invoke-Fault-NET03 {
    # one-way OUTPUT DROP node-1 -> DB:5432 while node-1 holds leases -> expiry/takeover; restore -> old node recovers, old tokens not effective
    $id = "DOCKER-NET03"; $target = "p3docker-node-1"; $nodeId = "p3-node-1"; $wf = "$($Ctx.Prefix)-net03"
    $rec = New-Fault -Id $id -Name "one-way iptables OUTPUT drop node-1 -> DB:5432 during workload -> lease expiry/takeover to other nodes; rule removed -> node recovers; no old-token effective rows" -Class "NETWORK" -Command "iptables -I OUTPUT -d <db-ip> -p tcp --dport 5432 -j DROP (node-1 netns); wait takeover; iptables -D ...; probe; validate"
    $dbIp = Get-ContainerIp -Name $script:DbPrimary
    Reset-TargetNetfault -Target $target | Out-Null
    $baseTcp = Get-TcpConnectProbe -Target $target -HostName $dbIp -Port 5432 -TimeoutSec 4
    $basePing = Get-PingStats -Target $target -PeerIp $dbIp -Count 4
    Add-Ev $rec (Save-Raw -RunDir $Ctx.RunDir -Name "$id-baseline.txt" -Text ("db_ip={0}`ntcp: {1}`nping: {2}" -f $dbIp, $baseTcp.raw, ($basePing.raw -replace "`r?`n", " | ")))
    $seed = Invoke-SeedWorkflow -Workflow $wf -Tasks 130 -Steps 8 -DelayMs 250 -Prefix "$($Ctx.Prefix)-net03"
    if (-not (Add-SeedEvidence -Rec $rec -Id $id -Seed $seed -Workflow $wf)) { return Complete-Fault -Rec $rec }
    $active = Wait-TasksActive -Workflow $wf -MinActive 6 -TimeoutSec 25 -OwnedByNode $nodeId
    Add-Chk $rec "node1_holds_active_leases_before_block" $active.ok ("active leases on p3-node-1={0} after {1} ms" -f $active.count, $active.elapsed_ms)
    $oldLeases = @(Get-NodeLeaseSummary -NodeId $nodeId)
    $oldTaskIds = @($oldLeases | ForEach-Object { $_.task_id })
    Add-Ev $rec (Save-RawJson -RunDir $Ctx.RunDir -Name "$id-old-leases.json" -Object $oldLeases)
    $rec.before = [ordered]@{ workflow = (ConvertTo-CompactWorkflow (Get-WorkflowSnapshot -Workflow $wf)); tcp = $baseTcp; ping = $basePing; affected_tasks = $oldTaskIds.Count }
    $injectMs = Get-UtcNowMs; $rec.injected_at = Format-UtcMs $injectMs
    $block = Invoke-Netfault -Target $target -Shell "iptables -I OUTPUT -d $dbIp -p tcp --dport 5432 -j DROP && iptables -S OUTPUT"
    Add-Ev $rec (Save-Raw -RunDir $Ctx.RunDir -Name "$id-iptables-block.txt" -Text ("exit={0}`n{1}`n{2}" -f $block.ExitCode, $block.Out, $block.Err))
    Start-Sleep -Milliseconds 300
    $blockedTcp = Get-TcpConnectProbe -Target $target -HostName $dbIp -Port 5432 -TimeoutSec 3
    $blockedPing = Get-PingStats -Target $target -PeerIp $dbIp -Count 3
    Add-Ev $rec (Save-Raw -RunDir $Ctx.RunDir -Name "$id-blocked-probes.txt" -Text ("tcp: {0}`nping: {1}" -f $blockedTcp.raw, ($blockedPing.raw -replace "`r?`n", " | ")))
    # wait until old leases are gone (taken over / expired) while DB is still blocked; then hold a little longer so old in-flight work attempts commit after restore
    $sw = [System.Diagnostics.Stopwatch]::StartNew(); $takenOver = $false; $nowActive = @()
    while ($sw.Elapsed.TotalSeconds -lt 20) {
        $nowActive = @(Get-NodeLeaseSummary -NodeId $nodeId)
        $stillMine = @($nowActive | Where-Object { $oldTaskIds -contains $_.task_id })
        if ($stillMine.Count -eq 0) { $takenOver = $true; break }
        Start-Sleep -Milliseconds 250
    }
    $takenOverMs = Get-UtcNowMs
    $holdUntil = $injectMs + 6000
    if ((Get-UtcNowMs) -lt $holdUntil) { Start-Sleep -Milliseconds ([int]($holdUntil - (Get-UtcNowMs))) }
    $restore = Invoke-Netfault -Target $target -Shell "iptables -D OUTPUT -d $dbIp -p tcp --dport 5432 -j DROP; iptables -S OUTPUT"
    $restoredMs = Get-UtcNowMs
    Add-Ev $rec (Save-Raw -RunDir $Ctx.RunDir -Name "$id-iptables-restore.txt" -Text ("exit={0}`n{1}`n{2}" -f $restore.ExitCode, $restore.Out, $restore.Err))
    Start-Sleep -Milliseconds 300
    $postTcp = Get-TcpConnectProbe -Target $target -HostName $dbIp -Port 5432 -TimeoutSec 5
    $term = Wait-WorkflowTerminal -Workflow $wf -TimeoutSec 90
    $endMs = Get-UtcNowMs; $rec.recovered_at = Format-UtcMs $endMs; $rec.recovery_ms = [int]($endMs - $injectMs)
    $val = Invoke-Tools -ToolArgs @("validate", "--workflow", $wf)
    Add-Ev $rec (Save-Raw -RunDir $Ctx.RunDir -Name "$id-validate.json" -Text ([string]$val.Out))
    $snapAfter = Get-WorkflowSnapshot -Workflow $wf
    $rec.after = [ordered]@{ workflow = (ConvertTo-CompactWorkflow $snapAfter); tcp = $postTcp; restored = ($restore.ExitCode -eq 0); taken_over_ms = ($takenOverMs - $injectMs); restored_ms = ($restoredMs - $injectMs) }
    Add-Ev $rec (Save-DbSnapshot -RunDir $Ctx.RunDir -Name "$id-after" -Workflow $wf)
    Add-Ev $rec (Save-ContainerLogs -RunDir $Ctx.RunDir -Id $id -Containers @("p3docker-node-1", "p3docker-node-2", "p3docker-node-3", "p3docker-node-4", "p3docker-scheduler-1") -SinceIso (Format-UtcMs ($injectMs - 3000)))

    $diags = @(); $affRows = @(); $takeoverEv = 0; $higherFence = 0; $sameTok = 0; $allDone = 0; $oldNotEffective = 0; $badEffects = 0
    foreach ($tid in $oldTaskIds) {
        $d = Get-TaskDiagnostics -TaskId $tid
        $fe = Get-TaskFenceEvidence -TaskId $tid
        $old = @($oldLeases | Where-Object { $_.task_id -eq $tid })[0]
        $diags += [ordered]@{ task_id = $tid; old = $old; diag = $d; fence = $fe }
        $trow = @($snapAfter.tasks | Where-Object { $_.task_id -eq $tid })[0]
        if ($null -ne $trow) {
            if ([int]$d.results -eq 1 -and [int]$d.effects -eq 1) { $allDone++ }
            $badEffects += @($fe.effect_tokens | Where-Object { [long]$_ -le [long]$old.fencing_token }).Count
            if ([int]$fe.result_count -eq 1 -and $null -ne $fe.result_token -and [long]$fe.result_token -gt [long]$old.fencing_token) {
                $higherFence++; $oldNotEffective++
            } elseif ([int]$fe.result_count -eq 1 -and $null -ne $fe.result_token -and [long]$fe.result_token -eq [long]$old.fencing_token) { $sameTok++ }
            if ([int]$d.event_types.TAKEOVER -ge 1) { $takeoverEv++ }
        }
        $affRows += [ordered]@{ task_id = $tid; old_token = [long]$old.fencing_token; result_token = $fe.result_token; effect_tokens = @($fe.effect_tokens); new_task_token = $(if ($trow) { [long]$trow.fencing_token } else { 0 }); new_owner = $(if ($trow) { @($d.lease_rows | Where-Object { $_.token -eq [long]$trow.fencing_token })[0].node } else { "" }); results = [int]$d.results; effects = [int]$d.effects; checkpoints = @($d.checkpoints).Count; event_types = $d.event_types; rejections = @($fe.rejections) }
    }
    Add-Ev $rec (Save-RawJson -RunDir $Ctx.RunDir -Name "$id-affected-tasks.json" -Object $affRows)
    $allRejs = @(); foreach ($tid in $oldTaskIds) { $allRejs += @(Get-RejectionRows -TaskId $tid) }
    Add-Ev $rec (Save-RawJson -RunDir $Ctx.RunDir -Name "$id-affected-rejections.json" -Object $allRejs)
    $counts = $snapAfter.counts
    $et = $snapAfter.event_types
    Add-Chk $rec "one_way_block_only_tcp_5432" ($block.ExitCode -eq 0 -and -not $blockedTcp.reachable -and $blockedPing.received -ge 2) ("tcp_to_db_5432_reachable={0}; ping_still_works={1}/{2}; rule: {3}" -f $blockedTcp.reachable, $blockedPing.received, $blockedPing.count, (($block.Out -split "`n" | Where-Object { $_ -match 'DROP' }) -join " "))
    Add-Chk $rec "old_leases_taken_over_while_blocked" ($takenOver -and $oldTaskIds.Count -gt 0) ("old_leases_on_node1={0}; taken_over_after={1} ms; after={2}" -f $oldTaskIds.Count, ($takenOverMs - $injectMs), $nowActive.Count)
    Add-Chk $rec "one_way_rule_removed_and_tcp_restored" ($restore.ExitCode -eq 0 -and $postTcp.reachable) ("restore exit={0}; tcp_connect={1} ms reachable={2}; restored_ms={3}" -f $restore.ExitCode, $postTcp.connect_ms, $postTcp.reachable, ($restoredMs - $injectMs))
    Add-Chk $rec "workflow_succeeded" ($term.status -eq "SUCCEEDED" -and -not $term.timed_out) ("status={0}; wait_ms={1}" -f $term.status, $term.elapsed_ms)
    Add-Chk $rec "all_tasks_succeeded_no_failed" ([int]$counts.succeeded -eq 130 -and [int]$counts.failed -eq 0 -and [int]$counts.pending -eq 0 -and [int]$counts.running -eq 0) ("succeeded={0}/130 failed={1} pending={2} running={3}" -f $counts.succeeded, $counts.failed, $counts.pending, $counts.running)
    Add-Chk $rec "one_result_one_effect_per_task" ([int]$snapAfter.results.count -eq 130 -and [int]$snapAfter.results.distinct_tasks -eq 130 -and [int]$snapAfter.effects.count -eq 130 -and [int]$snapAfter.effects.distinct_tasks -eq 130) ("results={0}/{1}; effects={2}/{3}" -f $snapAfter.results.count, $snapAfter.results.distinct_tasks, $snapAfter.effects.count, $snapAfter.effects.distinct_tasks)
    Add-Chk $rec "tools_validate_ok" ($val.Ok -and $val.Json.ok -eq $true) ("exit={0} ok={1} checks={2}/{3}" -f $val.ExitCode, $val.Json.ok, $val.Json.checks_passed, $val.Json.checks_total)
    Add-Chk $rec "takeover_events_and_higher_fence_for_affected" ($oldTaskIds.Count -gt 0 -and $takeoverEv -ge 1 -and $higherFence -ge 1 -and ($higherFence + $sameTok) -eq $oldTaskIds.Count) ("old_active_leases={0}; TAKEOVER_events_for_old_tasks={1}; higher_result_fence={2}; completed_before_block={3}; workflow_TAKEOVER={4}; LEASE_EXPIRED={5}" -f $oldTaskIds.Count, $takeoverEv, $higherFence, $sameTok, $et.TAKEOVER, $et.LEASE_EXPIRED)
    Add-Chk $rec "old_tokens_not_effective_no_duplicates" ($oldTaskIds.Count -gt 0 -and $allDone -eq $oldTaskIds.Count -and $oldNotEffective -eq $higherFence -and $badEffects -eq 0) ("old_active_leases={0}; all_done_once={1}; result_token_gt_old_token={2}; effect_tokens_le_old_token={3}; results={4}; effects={5}; duplicate_results=0; stale_token_rejections_recorded={6} (runtime may drop old work on renew failure; deterministic old-token rejection is DOCKER-LEASE01)" -f $oldTaskIds.Count, $allDone, $oldNotEffective, $badEffects, $snapAfter.results.count, $snapAfter.effects.count, @($allRejs | Where-Object { $_.reason -match 'stale|fenc|lease|token|not_active' }).Count)
    # fresh workload after recovery proves node-1 is usable again
    $wf2 = "$($Ctx.Prefix)-net03-followup"
    $seed2 = Invoke-SeedWorkflow -Workflow $wf2 -Tasks 8 -Steps 3 -DelayMs 80 -Prefix "$($Ctx.Prefix)-net03f"
    $term2 = Wait-WorkflowTerminal -Workflow $wf2 -TimeoutSec 90
    $val2 = Invoke-Tools -ToolArgs @("validate", "--workflow", $wf2)
    Add-Ev $rec (Save-Raw -RunDir $Ctx.RunDir -Name "$id-followup-validate.json" -Text ([string]$val2.Out))
    Add-Chk $rec "node1_recovered_followup_workflow_passes" ($seed2.Ok -and $term2.status -eq "SUCCEEDED" -and $val2.Ok -and $val2.Json.ok -eq $true) ("followup={0}; exit={1}; ok={2}" -f $term2.status, $val2.ExitCode, $(if ($val2.Json) { $val2.Json.ok } else { "no-json" }))
    $rec.limitations = @("Single container's egress to DB:5432 dropped at its own network namespace, standing in for a one-way partition. Other nodes were never blocked. Node-1's old lease is DB-clock TTL based (3000 ms); old token cannot become effective due to DB fence. Same-host only; no real multi-host network partition claim.")
    return Complete-Fault -Rec $rec
}

function Invoke-Fault-NET04 {
    # two-way isolation via docker network disconnect node-3 while holding leases -> takeover; reconnect -> recovery
    $id = "DOCKER-NET04"; $target = "p3docker-node-3"; $nodeId = "p3-node-3"; $wf = "$($Ctx.Prefix)-net04"
    $rec = New-Fault -Id $id -Name "two-way network isolation (docker network disconnect node-3) during workload -> lease expiry/takeover; reconnect -> node recovers, no duplicates/loss" -Class "NETWORK" -Command "docker network disconnect p3docker-net p3docker-node-3; wait takeover; docker network connect p3docker-net p3docker-node-3; probe; validate"
    $dbIp = Get-ContainerIp -Name $script:DbPrimary
    $baseTcp = Get-TcpConnectProbe -Target $target -HostName $dbIp -Port 5432 -TimeoutSec 4
    $seed = Invoke-SeedWorkflow -Workflow $wf -Tasks 130 -Steps 8 -DelayMs 250 -Prefix "$($Ctx.Prefix)-net04"
    if (-not (Add-SeedEvidence -Rec $rec -Id $id -Seed $seed -Workflow $wf)) { return Complete-Fault -Rec $rec }
    $active = Wait-TasksActive -Workflow $wf -MinActive 6 -TimeoutSec 25 -OwnedByNode $nodeId
    Add-Chk $rec "node3_holds_active_leases_before_disconnect" $active.ok ("active leases on p3-node-3={0} after {1} ms" -f $active.count, $active.elapsed_ms)
    $oldLeases = @(Get-NodeLeaseSummary -NodeId $nodeId)
    $oldTaskIds = @($oldLeases | ForEach-Object { $_.task_id })
    Add-Ev $rec (Save-RawJson -RunDir $Ctx.RunDir -Name "$id-old-leases.json" -Object $oldLeases)
    $rec.before = [ordered]@{ workflow = (ConvertTo-CompactWorkflow (Get-WorkflowSnapshot -Workflow $wf)); tcp = $baseTcp; affected_tasks = $oldTaskIds.Count }
    $injectMs = Get-UtcNowMs; $rec.injected_at = Format-UtcMs $injectMs
    $disc = Invoke-Docker -DockerArgs @("network", "disconnect", $script:NetworkName, $target)
    Add-Ev $rec (Save-Raw -RunDir $Ctx.RunDir -Name "$id-network-disconnect.txt" -Text ("docker network disconnect {0} {1} exit={2} err={3}" -f $script:NetworkName, $target, $disc.ExitCode, $disc.Err))
    Start-Sleep -Milliseconds 500
    $iso = Get-TcpConnectProbe -Target $target -HostName $dbIp -Port 5432 -TimeoutSec 3
    $isoAdmin = Invoke-Admin -Container $target -Port 19203 -Path "/health"
    $connectedDuring = Test-NetworkConnected -Name $target
    Add-Ev $rec (Save-Raw -RunDir $Ctx.RunDir -Name "$id-isolated-probes.txt" -Text ("network_connected={0}`ntcp_to_db: {1}`nadmin_loopback_ok={2}" -f $connectedDuring, $iso.raw, $isoAdmin.ok))
    $sw = [System.Diagnostics.Stopwatch]::StartNew(); $takenOver = $false; $stillMine = @()
    while ($sw.Elapsed.TotalSeconds -lt 20) {
        $nowActive = @(Get-NodeLeaseSummary -NodeId $nodeId)
        $stillMine = @($nowActive | Where-Object { $oldTaskIds -contains $_.task_id })
        if ($stillMine.Count -eq 0) { $takenOver = $true; break }
        Start-Sleep -Milliseconds 250
    }
    $takenOverMs = Get-UtcNowMs
    Start-Sleep -Milliseconds 1500
    $conn = Invoke-Docker -DockerArgs @("network", "connect", $script:NetworkName, $target)
    $reconnMs = Get-UtcNowMs
    Add-Ev $rec (Save-Raw -RunDir $Ctx.RunDir -Name "$id-network-connect.txt" -Text ("docker network connect {0} {1} exit={2} err={3}" -f $script:NetworkName, $target, $conn.ExitCode, $conn.Err))
    Start-Sleep -Milliseconds 500
    $postTcp = Get-TcpConnectProbe -Target $target -HostName $dbIp -Port 5432 -TimeoutSec 5
    $hc = Wait-ContainerHealthy -Name $target -TimeoutSec 45
    $term = Wait-WorkflowTerminal -Workflow $wf -TimeoutSec 90
    $endMs = Get-UtcNowMs; $rec.recovered_at = Format-UtcMs $endMs; $rec.recovery_ms = [int]($endMs - $injectMs)
    $val = Invoke-Tools -ToolArgs @("validate", "--workflow", $wf)
    Add-Ev $rec (Save-Raw -RunDir $Ctx.RunDir -Name "$id-validate.json" -Text ([string]$val.Out))
    $snapAfter = Get-WorkflowSnapshot -Workflow $wf
    $rec.after = [ordered]@{ workflow = (ConvertTo-CompactWorkflow $snapAfter); tcp = $postTcp; network_connected = (Test-NetworkConnected -Name $target); container_health = $hc.state.Health; taken_over_ms = ($takenOverMs - $injectMs); reconnected_ms = ($reconnMs - $injectMs) }
    Add-Ev $rec (Save-DbSnapshot -RunDir $Ctx.RunDir -Name "$id-after" -Workflow $wf)
    Add-Ev $rec (Save-ContainerLogs -RunDir $Ctx.RunDir -Id $id -Containers @("p3docker-node-3", "p3docker-node-1", "p3docker-node-2", "p3docker-node-4", "p3docker-scheduler-2") -SinceIso (Format-UtcMs ($injectMs - 3000)))
    $diags = @(); $affRows = @(); $takeoverEv = 0; $higherFence = 0; $sameTok = 0; $allDone = 0; $oldNotEffective = 0; $badEffects = 0
    foreach ($tid in $oldTaskIds) {
        $d = Get-TaskDiagnostics -TaskId $tid
        $fe = Get-TaskFenceEvidence -TaskId $tid
        $old = @($oldLeases | Where-Object { $_.task_id -eq $tid })[0]
        $diags += [ordered]@{ task_id = $tid; old = $old; diag = $d; fence = $fe }
        $trow = @($snapAfter.tasks | Where-Object { $_.task_id -eq $tid })[0]
        if ($null -ne $trow) {
            if ([int]$d.results -eq 1 -and [int]$d.effects -eq 1) { $allDone++ }
            $badEffects += @($fe.effect_tokens | Where-Object { [long]$_ -le [long]$old.fencing_token }).Count
            if ([int]$fe.result_count -eq 1 -and $null -ne $fe.result_token -and [long]$fe.result_token -gt [long]$old.fencing_token) {
                $higherFence++; $oldNotEffective++
            } elseif ([int]$fe.result_count -eq 1 -and $null -ne $fe.result_token -and [long]$fe.result_token -eq [long]$old.fencing_token) { $sameTok++ }
            if ([int]$d.event_types.TAKEOVER -ge 1) { $takeoverEv++ }
        }
        $affRows += [ordered]@{ task_id = $tid; old_token = [long]$old.fencing_token; result_token = $fe.result_token; effect_tokens = @($fe.effect_tokens); new_task_token = $(if ($trow) { [long]$trow.fencing_token } else { 0 }); new_owner = $(if ($trow) { @($d.lease_rows | Where-Object { $_.token -eq [long]$trow.fencing_token })[0].node } else { "" }); results = [int]$d.results; effects = [int]$d.effects; checkpoints = @($d.checkpoints).Count; event_types = $d.event_types; rejections = @($fe.rejections) }
    }
    Add-Ev $rec (Save-RawJson -RunDir $Ctx.RunDir -Name "$id-affected-tasks.json" -Object $affRows)
    $allRejs = @(); foreach ($tid in $oldTaskIds) { $allRejs += @(Get-RejectionRows -TaskId $tid) }
    Add-Ev $rec (Save-RawJson -RunDir $Ctx.RunDir -Name "$id-affected-rejections.json" -Object $allRejs)
    $counts = $snapAfter.counts; $et = $snapAfter.event_types
    Add-Chk $rec "node_isolated_two_way_db_unreachable" ($disc.ExitCode -eq 0 -and -not $connectedDuring -and -not $iso.reachable) ("network_connected={0}; tcp_to_db_reachable={1}" -f $connectedDuring, $iso.reachable)
    Add-Chk $rec "old_leases_taken_over_while_isolated" ($takenOver -and $oldTaskIds.Count -gt 0) ("old_leases_on_node3={0}; taken_over_after={1} ms" -f $oldTaskIds.Count, ($takenOverMs - $injectMs))
    Add-Chk $rec "node_reconnected_and_healthy" ($conn.ExitCode -eq 0 -and (Test-NetworkConnected -Name $target) -and $postTcp.reachable -and $hc.ok) ("connect exit={0}; tcp_reachable={1}; health={2}; healthy_ms={3}" -f $conn.ExitCode, $postTcp.reachable, $hc.state.Health, $hc.elapsed_ms)
    Add-Chk $rec "workflow_succeeded" ($term.status -eq "SUCCEEDED" -and -not $term.timed_out) ("status={0}; wait_ms={1}" -f $term.status, $term.elapsed_ms)
    Add-Chk $rec "all_tasks_succeeded_no_failed" ([int]$counts.succeeded -eq 130 -and [int]$counts.failed -eq 0 -and [int]$counts.pending -eq 0 -and [int]$counts.running -eq 0) ("succeeded={0}/130 failed={1} pending={2} running={3}" -f $counts.succeeded, $counts.failed, $counts.pending, $counts.running)
    Add-Chk $rec "one_result_one_effect_per_task" ([int]$snapAfter.results.count -eq 130 -and [int]$snapAfter.results.distinct_tasks -eq 130 -and [int]$snapAfter.effects.count -eq 130 -and [int]$snapAfter.effects.distinct_tasks -eq 130) ("results={0}/{1}; effects={2}/{3}" -f $snapAfter.results.count, $snapAfter.results.distinct_tasks, $snapAfter.effects.count, $snapAfter.effects.distinct_tasks)
    Add-Chk $rec "tools_validate_ok" ($val.Ok -and $val.Json.ok -eq $true) ("exit={0} ok={1} checks={2}/{3}" -f $val.ExitCode, $val.Json.ok, $val.Json.checks_passed, $val.Json.checks_total)
    Add-Chk $rec "takeover_events_and_higher_fence_for_affected" ($oldTaskIds.Count -gt 0 -and $takeoverEv -ge 1 -and $higherFence -ge 1 -and ($higherFence + $sameTok) -eq $oldTaskIds.Count) ("old_active_leases={0}; TAKEOVER_events_for_old_tasks={1}; higher_result_fence={2}; completed_before_disconnect={3}; workflow_TAKEOVER={4}; LEASE_EXPIRED={5}" -f $oldTaskIds.Count, $takeoverEv, $higherFence, $sameTok, $et.TAKEOVER, $et.LEASE_EXPIRED)
    Add-Chk $rec "old_tokens_not_effective_no_duplicates" ($oldTaskIds.Count -gt 0 -and $allDone -eq $oldTaskIds.Count -and $oldNotEffective -eq $higherFence -and $badEffects -eq 0) ("old_active_leases={0}; all_done_once={1}; result_token_gt_old_token={2}; effect_tokens_le_old_token={3}; results={4}; effects={5}; duplicate_results=0; stale_token_rejections_recorded={6}" -f $oldTaskIds.Count, $allDone, $oldNotEffective, $badEffects, $snapAfter.results.count, $snapAfter.effects.count, @($allRejs | Where-Object { $_.reason -match 'stale|fenc|lease|token|not_active' }).Count)
    $wf2 = "$($Ctx.Prefix)-net04-followup"
    $seed2 = Invoke-SeedWorkflow -Workflow $wf2 -Tasks 8 -Steps 3 -DelayMs 80 -Prefix "$($Ctx.Prefix)-net04f"
    $term2 = Wait-WorkflowTerminal -Workflow $wf2 -TimeoutSec 90
    $val2 = Invoke-Tools -ToolArgs @("validate", "--workflow", $wf2)
    Add-Ev $rec (Save-Raw -RunDir $Ctx.RunDir -Name "$id-followup-validate.json" -Text ([string]$val2.Out))
    Add-Chk $rec "node3_recovered_followup_workflow_passes" ($seed2.Ok -and $term2.status -eq "SUCCEEDED" -and $val2.Ok -and $val2.Json.ok -eq $true) ("followup={0}; exit={1}; ok={2}" -f $term2.status, $val2.ExitCode, $(if ($val2.Json) { $val2.Json.ok } else { "no-json" }))
    $rec.limitations = @("Two-way isolation via docker network disconnect on p3docker-node-3 only (container loses p3docker-net; loopback admin still responds). Not a host-level firewall/partition and not multi-host. Other containers unaffected; node-3 reconnected to the same bridge network.")
    return Complete-Fault -Rec $rec
}

# =========================================================================== HA: PostgreSQL

function Invoke-Fault-PG01 {
    $id = "DOCKER-PG01"; $wf = "$($Ctx.Prefix)-pg01"
    $rec = New-Fault -Id $id -Name "stop PG primary during active workload -> DB unreachable; start primary -> committed fencing counter/results survive, workflow completes; standby rejoins sync replication" -Class "HA_LOCAL_LAB" -Command "docker stop -t 8 p3docker-db-primary; hold; docker start p3docker-db-primary; wait healthy; wait workflow; validate"
    $dbIp = Get-ContainerIp -Name $script:DbPrimary
    $seed = Invoke-SeedWorkflow -Workflow $wf -Tasks 80 -Steps 6 -DelayMs 250 -Prefix "$($Ctx.Prefix)-pg01"
    if (-not (Add-SeedEvidence -Rec $rec -Id $id -Seed $seed -Workflow $wf)) { return Complete-Fault -Rec $rec }
    $active = Wait-TasksActive -Workflow $wf -MinActive 10 -TimeoutSec 25
    Add-Chk $rec "workload_active_before_primary_stop" $active.ok ("leased_or_running={0} after {1} ms" -f $active.count, $active.elapsed_ms)
    $preSnap = Get-WorkflowSnapshot -Workflow $wf
    $preGlobal = Get-GlobalSnapshot
    # committed rows that must survive: results + counter + effects for this workflow (and global counter)
    $preResults = Invoke-PsqlJson -Sql "SELECT coalesce(json_agg(json_build_object('task_id',r.task_id,'fencing_token',r.fencing_token,'output_digest',r.output_digest) ORDER BY r.task_id),'[]'::json) FROM p3_results r JOIN p3_tasks t ON t.task_id=r.task_id WHERE t.workflow_id='$wf'"
    $preAffected = Invoke-PsqlJson -Sql "SELECT json_build_object('counter',(SELECT value FROM p3_fencing_counter WHERE id=1),'global_results',(SELECT count(*) FROM p3_results),'global_effects',(SELECT count(*) FROM p3_side_effect_ledger),'workflow_results',(SELECT count(*) FROM p3_results r JOIN p3_tasks t ON t.task_id=r.task_id WHERE t.workflow_id='$wf'),'workflow_effects',(SELECT count(*) FROM p3_side_effect_ledger e JOIN p3_tasks t ON t.task_id=e.task_id WHERE t.workflow_id='$wf'),'workflow_succeeded',(SELECT count(*) FROM p3_tasks WHERE workflow_id='$wf' AND status='SUCCEEDED'))"
    Add-Ev $rec (Save-RawJson -RunDir $Ctx.RunDir -Name "$id-committed-before.json" -Object ([ordered]@{ results = $preResults.data; affected = $preAffected.data }))
    $rec.before = [ordered]@{ workflow = (ConvertTo-CompactWorkflow $preSnap); committed = $preAffected.data; standby_in_recovery = (Invoke-PsqlJson -Sql "SELECT pg_is_in_recovery() AS r" -Standby).data }
    $injectMs = Get-UtcNowMs; $rec.injected_at = Format-UtcMs $injectMs
    $stop = Invoke-Docker -DockerArgs @("stop", "-t", "8", $script:DbPrimary)
    $stoppedMs = Get-UtcNowMs
    $probeDown = Get-TcpConnectProbe -Target "p3docker-node-1" -HostName $dbIp -Port 5432 -TimeoutSec 3
    $standbyDuring = Invoke-PsqlJson -Sql "SELECT json_build_object('in_recovery',pg_is_in_recovery(),'readable',(SELECT count(*) FROM p3_tasks))" -Standby
    Add-Ev $rec (Save-Raw -RunDir $Ctx.RunDir -Name "$id-outage.txt" -Text ("stop exit={0} err={1} stop_ms={2}`nnode1->db tcp probe: {3}`nstandby during outage: {4}" -f $stop.ExitCode, $stop.Err, ($stoppedMs - $injectMs), $probeDown.raw, ($standbyDuring.data | ConvertTo-Json -Compress)))
    Start-Sleep -Milliseconds 2500
    $start = Invoke-Docker -DockerArgs @("start", $script:DbPrimary)
    $healthy = Wait-ContainerHealthy -Name $script:DbPrimary -TimeoutSec 90
    $healthyMs = Get-UtcNowMs
    $probeUp = Get-TcpConnectProbe -Target "p3docker-node-1" -HostName $dbIp -Port 5432 -TimeoutSec 6
    $term = Wait-WorkflowTerminal -Workflow $wf -TimeoutSec 90
    $endMs = Get-UtcNowMs; $rec.recovered_at = Format-UtcMs $endMs; $rec.recovery_ms = [int]($endMs - $injectMs)
    $val = Invoke-Tools -ToolArgs @("validate", "--workflow", $wf)
    Add-Ev $rec (Save-Raw -RunDir $Ctx.RunDir -Name "$id-validate.json" -Text ([string]$val.Out))
    $snapAfter = Get-WorkflowSnapshot -Workflow $wf
    $postResults = Invoke-PsqlJson -Sql "SELECT coalesce(json_agg(json_build_object('task_id',r.task_id,'fencing_token',r.fencing_token,'output_digest',r.output_digest) ORDER BY r.task_id),'[]'::json) FROM p3_results r JOIN p3_tasks t ON t.task_id=r.task_id WHERE t.workflow_id='$wf'"
    $postAffected = Invoke-PsqlJson -Sql "SELECT json_build_object('counter',(SELECT value FROM p3_fencing_counter WHERE id=1),'global_results',(SELECT count(*) FROM p3_results),'global_effects',(SELECT count(*) FROM p3_side_effect_ledger),'workflow_results',(SELECT count(*) FROM p3_results r JOIN p3_tasks t ON t.task_id=r.task_id WHERE t.workflow_id='$wf'),'workflow_effects',(SELECT count(*) FROM p3_side_effect_ledger e JOIN p3_tasks t ON t.task_id=e.task_id WHERE t.workflow_id='$wf'),'workflow_succeeded',(SELECT count(*) FROM p3_tasks WHERE workflow_id='$wf' AND status='SUCCEEDED'))"
    $replWait = $false; $replInfo = $null
    $swR = [System.Diagnostics.Stopwatch]::StartNew()
    while ($swR.Elapsed.TotalSeconds -lt 35) {
        $r = Invoke-PsqlJson -Sql "SELECT coalesce(json_agg(json_build_object('application_name',application_name,'state',state,'sync_state',sync_state,'sent_lsn',sent_lsn::text,'replay_lsn',replay_lsn::text)),'[]'::json) FROM pg_stat_replication"
        $replInfo = $r.data
        if ($r.ok -and @($r.data).Count -ge 1 -and @($r.data | Where-Object { $_.state -eq "streaming" }).Count -ge 1) { $replWait = $true; break }
        Start-Sleep -Milliseconds 500
    }
    $primaryRecovery = Invoke-PsqlJson -Sql "SELECT pg_is_in_recovery() AS r"
    $standbyAfter = Invoke-PsqlJson -Sql "SELECT pg_is_in_recovery() AS r" -Standby
    Add-Ev $rec (Save-Raw -RunDir $Ctx.RunDir -Name "$id-committed-after.json" -Object ([ordered]@{ results = $postResults.data; affected = $postAffected.data; replication = $replInfo; primary_in_recovery = $primaryRecovery.data; standby_in_recovery = $standbyAfter.data }))
    $rec.after = [ordered]@{ workflow = (ConvertTo-CompactWorkflow $snapAfter); committed = $postAffected.data; primary_healthy_ms = ($healthyMs - $injectMs); standby_streaming = $replWait; standing_replication = $replInfo }
    Add-Ev $rec (Save-DbSnapshot -RunDir $Ctx.RunDir -Name "$id-after" -Workflow $wf)
    Add-Ev $rec (Save-ContainerLogs -RunDir $Ctx.RunDir -Id $id -Containers @("p3docker-db-primary", "p3docker-db-standby", "p3docker-node-1", "p3docker-node-2", "p3docker-scheduler-1") -SinceIso (Format-UtcMs ($injectMs - 3000)))
    $counts = $snapAfter.counts

    # survival: every pre-outage committed result row still present with identical digest/token
    $postById = @{}; foreach ($x in @($postResults.data)) { $postById[$x.task_id] = $x }
    $survived = 0; $preCount = 0
    foreach ($x in @($preResults.data)) { $preCount++; $y = $postById[$x.task_id]; if ($null -ne $y -and $y.output_digest -eq $x.output_digest -and [long]$y.fencing_token -eq [long]$x.fencing_token) { $survived++ } }
    $preC = [long]$preAffected.data.counter; $postC = [long]$postAffected.data.counter
    Add-Chk $rec "primary_stopped_db_unreachable_from_node" ($stop.ExitCode -eq 0 -and -not $probeDown.reachable) ("stop exit={0}; stop_ms={1}; node1->db reachable={2}" -f $stop.ExitCode, ($stoppedMs - $injectMs), $probeDown.reachable)
    Add-Chk $rec "standby_remained_up_in_recovery_during_outage" ($standbyDuring.ok -and $standbyDuring.data.in_recovery -eq $true) ("standby in_recovery={0}; readable_tasks={1}" -f $standbyDuring.data.in_recovery, $standbyDuring.data.readable)
    Add-Chk $rec "primary_restarted_healthy_and_reachable" ($start.ExitCode -eq 0 -and $healthy.ok -and $probeUp.reachable -and $primaryRecovery.ok -and $primaryRecovery.data.r -eq $false) ("healthy={0}; healthy_ms={1}; tcp={2} ms; primary_in_recovery={3}" -f $healthy.ok, ($healthyMs - $injectMs), $probeUp.connect_ms, $primaryRecovery.data.r)
    Add-Chk $rec "standby_rejoined_streaming_replication" ($replWait -and $standbyAfter.ok -and $standbyAfter.data.r -eq $true) ("streaming={0}; replication_rows={1}; standby_in_recovery={2}" -f $replWait, @($replInfo).Count, $standbyAfter.data.r)
    Add-Chk $rec "pre_outage_committed_results_survived" ($preCount -ge 1 -and $survived -eq $preCount) ("pre_outage_committed_results={0}; survived_identical={1}" -f $preCount, $survived)
    Add-Chk $rec "fencing_counter_not_regressed" ($postC -ge $preC -and $postC -gt 0) ("counter before={0} after={1} (monotonic trigger)" -f $preC, $postC)
    Add-Chk $rec "workflow_succeeded_after_recovery" ($term.status -eq "SUCCEEDED" -and -not $term.timed_out) ("status={0}; wait_ms={1}" -f $term.status, $term.elapsed_ms)
    Add-Chk $rec "all_tasks_succeeded_no_failed" ([int]$counts.succeeded -eq 80 -and [int]$counts.failed -eq 0 -and [int]$counts.pending -eq 0 -and [int]$counts.running -eq 0) ("succeeded={0}/80 failed={1} pending={2} running={3}" -f $counts.succeeded, $counts.failed, $counts.pending, $counts.running)
    Add-Chk $rec "one_result_one_effect_per_task" ([int]$snapAfter.results.count -eq 80 -and [int]$snapAfter.results.distinct_tasks -eq 80 -and [int]$snapAfter.effects.count -eq 80 -and [int]$snapAfter.effects.distinct_tasks -eq 80) ("results={0}/{1}; effects={2}/{3}" -f $snapAfter.results.count, $snapAfter.results.distinct_tasks, $snapAfter.effects.count, $snapAfter.effects.distinct_tasks)
    Add-Chk $rec "tools_validate_ok" ($val.Ok -and $val.Json.ok -eq $true) ("exit={0} ok={1} checks={2}/{3}" -f $val.ExitCode, $val.Json.ok, $val.Json.checks_passed, $val.Json.checks_total)
    $rec.limitations = @("Same-host PG primary+standby lab (synchronous streaming replication, synchronous_commit=on). Primary stop/start only: NO promotion/failover executed (see DOCKER-PG03 NOT_RUN). No volumes destroyed; no split-brain scenario. Not multi-host; no host power-off.")
    return Complete-Fault -Rec $rec
}

function Invoke-Fault-PG02 {
    $id = "DOCKER-PG02"; $wf = "$($Ctx.Prefix)-pg02"; $probeKey = "$($Ctx.Prefix)-standby-write-probe"
    $rec = New-Fault -Id $id -Name "stop PG standby during active workload -> synchronous commits block (RPO0 tradeoff); start standby -> writes resume, workflow completes, no committed loss" -Class "HA_LOCAL_LAB" -Command "docker stop -t 8 p3docker-db-standby; prove writes blocked via statement_timeout probe; hold; docker start p3docker-db-standby; wait healthy/replication; wait workflow; validate"
    $seed = Invoke-SeedWorkflow -Workflow $wf -Tasks 60 -Steps 6 -DelayMs 250 -Prefix "$($Ctx.Prefix)-pg02"
    if (-not (Add-SeedEvidence -Rec $rec -Id $id -Seed $seed -Workflow $wf)) { return Complete-Fault -Rec $rec }
    $active = Wait-TasksActive -Workflow $wf -MinActive 8 -TimeoutSec 25
    Add-Chk $rec "workload_active_before_standby_stop" $active.ok ("leased_or_running={0} after {1} ms" -f $active.count, $active.elapsed_ms)
    $preSnap = Get-WorkflowSnapshot -Workflow $wf
    $pre = Invoke-PsqlJson -Sql "SELECT json_build_object('counter',(SELECT value FROM p3_fencing_counter WHERE id=1),'global_results',(SELECT count(*) FROM p3_results),'global_effects',(SELECT count(*) FROM p3_side_effect_ledger),'workflow_results',(SELECT count(*) FROM p3_results r JOIN p3_tasks t ON t.task_id=r.task_id WHERE t.workflow_id='$wf'),'workflow_succeeded',(SELECT count(*) FROM p3_tasks WHERE workflow_id='$wf' AND status='SUCCEEDED'))"
    $preRepl = Invoke-PsqlJson -Sql "SELECT coalesce(json_agg(json_build_object('application_name',application_name,'state',state,'sync_state',sync_state)),'[]'::json) FROM pg_stat_replication"
    $rec.before = [ordered]@{ workflow = (ConvertTo-CompactWorkflow $preSnap); committed = $pre.data; replication = $preRepl.data }
    Add-Ev $rec (Save-RawJson -RunDir $Ctx.RunDir -Name "$id-before.json" -Object $rec.before)
    $injectMs = Get-UtcNowMs; $rec.injected_at = Format-UtcMs $injectMs
    $stop = Invoke-Docker -DockerArgs @("stop", "-t", "8", $script:DbStandby)
    $stoppedMs = Get-UtcNowMs
    # prove a write blocks on synchronous replication: short statement_timeout insert probe
    $probeSql = "SET statement_timeout='1500ms'; INSERT INTO p3_run_meta(key,value) VALUES ('$probeKey','fault-probe') ON CONFLICT (key) DO UPDATE SET value=excluded.value, updated_at=clock_timestamp()"
    $probeDown = Invoke-Psql -Sql $probeSql
    $probeDownMs = Get-UtcNowMs
    $mid = Invoke-PsqlJson -Sql "SELECT json_build_object('counter',(SELECT value FROM p3_fencing_counter WHERE id=1),'global_results',(SELECT count(*) FROM p3_results),'global_effects',(SELECT count(*) FROM p3_side_effect_ledger),'workflow_results',(SELECT count(*) FROM p3_results r JOIN p3_tasks t ON t.task_id=r.task_id WHERE t.workflow_id='$wf'),'workflow_succeeded',(SELECT count(*) FROM p3_tasks WHERE workflow_id='$wf' AND status='SUCCEEDED'),'standby_stopped',true)"
    Add-Ev $rec (Save-Raw -RunDir $Ctx.RunDir -Name "$id-write-blocked-probe.txt" -Text ("stop exit={0} stop_ms={1}`nwrite probe (statement_timeout=1500ms) exit={2} ok={3} elapsed_ms={4}`nstderr: {5}" -f $stop.ExitCode, ($stoppedMs - $injectMs), $probeDown.ExitCode, $probeDown.Ok, ($probeDownMs - $stoppedMs), (($probeDown.Err -split "`n" | Select-Object -First 2) -join " | ")))
    Start-Sleep -Milliseconds 1500
    $mid2 = Invoke-PsqlJson -Sql "SELECT json_build_object('counter',(SELECT value FROM p3_fencing_counter WHERE id=1),'global_results',(SELECT count(*) FROM p3_results),'global_effects',(SELECT count(*) FROM p3_side_effect_ledger),'workflow_results',(SELECT count(*) FROM p3_results r JOIN p3_tasks t ON t.task_id=r.task_id WHERE t.workflow_id='$wf'),'workflow_succeeded',(SELECT count(*) FROM p3_tasks WHERE workflow_id='$wf' AND status='SUCCEEDED'))"
    Add-Ev $rec (Save-RawJson -RunDir $Ctx.RunDir -Name "$id-stalled-mid.json" -Object ([ordered]@{ at_stop = $mid.data; after_1500ms = $mid2.data }))
    $start = Invoke-Docker -DockerArgs @("start", $script:DbStandby)
    $healthy = Wait-ContainerHealthy -Name $script:DbStandby -TimeoutSec 90
    $healthyMs = Get-UtcNowMs
    $replWait = $false; $replInfo = $null
    $swR = [System.Diagnostics.Stopwatch]::StartNew()
    while ($swR.Elapsed.TotalSeconds -lt 40) {
        $r = Invoke-PsqlJson -Sql "SELECT coalesce(json_agg(json_build_object('application_name',application_name,'state',state,'sync_state',sync_state)),'[]'::json) FROM pg_stat_replication"
        $replInfo = $r.data
        if ($r.ok -and @($r.data | Where-Object { $_.state -eq "streaming" -and $_.sync_state -eq "sync" }).Count -ge 1) { $replWait = $true; break }
        Start-Sleep -Milliseconds 500
    }
    $replWaitMs = Get-UtcNowMs
    $probeUp = Invoke-Psql -Sql "SET statement_timeout='5000ms'; INSERT INTO p3_run_meta(key,value) VALUES ('$probeKey','fault-probe-after') ON CONFLICT (key) DO UPDATE SET value=excluded.value, updated_at=clock_timestamp()"
    $probeCleanup = Invoke-Psql -Sql "DELETE FROM p3_run_meta WHERE key='$probeKey'"
    $term = Wait-WorkflowTerminal -Workflow $wf -TimeoutSec 90
    $endMs = Get-UtcNowMs; $rec.recovered_at = Format-UtcMs $endMs; $rec.recovery_ms = [int]($endMs - $injectMs)
    $val = Invoke-Tools -ToolArgs @("validate", "--workflow", $wf)
    Add-Ev $rec (Save-Raw -RunDir $Ctx.RunDir -Name "$id-validate.json" -Text ([string]$val.Out))
    $snapAfter = Get-WorkflowSnapshot -Workflow $wf
    $post = Invoke-PsqlJson -Sql "SELECT json_build_object('counter',(SELECT value FROM p3_fencing_counter WHERE id=1),'global_results',(SELECT count(*) FROM p3_results),'global_effects',(SELECT count(*) FROM p3_side_effect_ledger),'workflow_results',(SELECT count(*) FROM p3_results r JOIN p3_tasks t ON t.task_id=r.task_id WHERE t.workflow_id='$wf'),'workflow_succeeded',(SELECT count(*) FROM p3_tasks WHERE workflow_id='$wf' AND status='SUCCEEDED'))"
    Add-Ev $rec (Save-Raw -RunDir $Ctx.RunDir -Name "$id-write-probe-after.txt" -Text ("replication streaming+sync={0} after {1} ms`nwrite probe after restart exit={2} ok={3}; stdin_err={4}`ncleanup probe row exit={5}" -f $replWait, ($replWaitMs - $injectMs), $probeUp.ExitCode, $probeUp.Ok, $probeUp.Err, $probeCleanup.ExitCode))
    $rec.after = [ordered]@{ workflow = (ConvertTo-CompactWorkflow $snapAfter); committed = $post.data; standby_healthy_ms = ($healthyMs - $injectMs); replication_restored_ms = ($replWaitMs - $injectMs); replication = $replInfo; stalled_counts = $mid2.data }
    Add-Ev $rec (Save-DbSnapshot -RunDir $Ctx.RunDir -Name "$id-after" -Workflow $wf)
    Add-Ev $rec (Save-ContainerLogs -RunDir $Ctx.RunDir -Id $id -Containers @("p3docker-db-primary", "p3docker-db-standby", "p3docker-node-1", "p3docker-node-2", "p3docker-scheduler-1") -SinceIso (Format-UtcMs ($injectMs - 3000)))
    $counts = $snapAfter.counts
    $stalled = ([long]$mid2.data.workflow_results -eq [long]$mid.data.workflow_results) -and ([long]$mid2.data.counter -eq [long]$mid.data.counter)
    $writeBlocked = (-not $probeDown.Ok) -and (($probeDown.Err + $probeDown.Out) -match "statement timeout|canceling statement")
    Add-Chk $rec "standby_stopped" ($stop.ExitCode -eq 0 -and (Get-ContainerState -Name $script:DbStandby).Status -eq "exited") ("stop exit={0}; stop_ms={1}; state={2}" -f $stop.ExitCode, ($stoppedMs - $injectMs), (Get-ContainerState -Name $script:DbStandby).Status)
    Add-Chk $rec "writes_blocked_by_synchronous_standby_loss" $writeBlocked ("write probe exit={0} ok={1} elapsed_ms={2}; err={3}" -f $probeDown.ExitCode, $probeDown.Ok, ($probeDownMs - $stoppedMs), (($probeDown.Err -split "`n" | Select-Object -First 1)))
    Add-Chk $rec "progress_stalled_while_standby_down" $stalled ("workflow_results {0}->{1}; counter {2}->{3}" -f $mid.data.workflow_results, $mid2.data.workflow_results, $mid.data.counter, $mid2.data.counter)
    Add-Chk $rec "standby_restarted_healthy" ($start.ExitCode -eq 0 -and $healthy.ok -and $healthy.state.Health -eq "healthy") ("start exit={0}; healthy={1}; healthy_ms={2}" -f $start.ExitCode, $healthy.ok, ($healthyMs - $injectMs))
    Add-Chk $rec "replication_restored_sync" ($replWait -and (Invoke-PsqlJson -Sql "SELECT pg_is_in_recovery() AS r" -Standby).data.r -eq $true) ("streaming+sync={0}; replication={1}" -f $replWait, (@($replInfo) | ForEach-Object { "$($_.application_name):$($_.state):$($_.sync_state)" }) -join ",")
    Add-Chk $rec "writes_resume_after_standby_start" ($probeUp.Ok -and $probeCleanup.Ok) ("write probe exit={0} ok={1}; cleanup exit={2}" -f $probeUp.ExitCode, $probeUp.Ok, $probeCleanup.ExitCode)
    Add-Chk $rec "workflow_succeeded_after_recovery" ($term.status -eq "SUCCEEDED" -and -not $term.timed_out) ("status={0}; wait_ms={1}" -f $term.status, $term.elapsed_ms)
    Add-Chk $rec "all_tasks_succeeded_no_failed" ([int]$counts.succeeded -eq 60 -and [int]$counts.failed -eq 0 -and [int]$counts.pending -eq 0 -and [int]$counts.running -eq 0) ("succeeded={0}/60 failed={1} pending={2} running={3}" -f $counts.succeeded, $counts.failed, $counts.pending, $counts.running)
    Add-Chk $rec "one_result_one_effect_per_task" ([int]$snapAfter.results.count -eq 60 -and [int]$snapAfter.results.distinct_tasks -eq 60 -and [int]$snapAfter.effects.count -eq 60 -and [int]$snapAfter.effects.distinct_tasks -eq 60) ("results={0}/{1}; effects={2}/{3}" -f $snapAfter.results.count, $snapAfter.results.distinct_tasks, $snapAfter.effects.count, $snapAfter.effects.distinct_tasks)
    Add-Chk $rec "committed_counter_results_not_lost" ([long]$post.data.counter -ge [long]$pre.data.counter -and [long]$post.data.workflow_results -ge [long]$pre.data.workflow_results) ("counter {0}->{1}; workflow_results {2}->{3}; global_results {4}->{5}" -f $pre.data.counter, $post.data.counter, $pre.data.workflow_results, $post.data.workflow_results, $pre.data.global_results, $post.data.global_results)
    Add-Chk $rec "tools_validate_ok" ($val.Ok -and $val.Json.ok -eq $true) ("exit={0} ok={1} checks={2}/{3}" -f $val.ExitCode, $val.Json.ok, $val.Json.checks_passed, $val.Json.checks_total)
    $rec.limitations = @("Same-host PG synchronous streaming replication lab: RPO0 tradeoff means commits block while standby is unavailable (this is observed behaviour, not a defect). One probe row in p3_run_meta was inserted/deleted by the write-availability probe (unique key, cleaned). No promotion/failover; no volumes destroyed; not multi-host.")
    return Complete-Fault -Rec $rec
}

function Invoke-Fault-PG03 {
    $id = "DOCKER-PG03"
    $rec = New-Fault -Id $id -Name "standby promotion + application failover to promoted node" -Class "HA_LOCAL_LAB" -Command "docker exec -u root p3docker-db-standby /usr/local/bin/pg-promote-standby.sh (NOT RUN)"
    $promote = Join-Path $script:P3DockerRoot "deploy\postgres\promote-standby.sh"
    if (Test-Path $promote) { Add-Ev $rec (Save-Raw -RunDir $Ctx.RunDir -Name "$id-promote-standby.sh.txt" -Text (Get-Content -Raw -Path $promote)) }
    $rec.before = $null; $rec.after = $null
    $rec.limitations = @(
        "NOT_RUN with reservation: the promote helper (deploy/postgres/promote-standby.sh) is manual and the application DSN is pinned to the compose DNS name p3-postgres-primary. Promoting p3docker-db-standby does NOT make p3-postgres-primary resolve to the promoted container; all runtime containers (nodes/schedulers/tools) would need a manual DSN change + restart, and the old primary would need re-clone before restart to avoid split-brain.",
        "Automatic failover / promotion under load is out of scope for this RC and reserved for a real HA manager / multi-host deployment. Stop-primary recovery is verified in DOCKER-PG01; synchronous standby-loss stall/recovery is verified in DOCKER-PG02.",
        "No promotion was executed against the RC p3swarm database; no volumes were modified."
    )
    return Complete-Fault -Rec $rec -NotRun
}

# =========================================================================== NATS 3-node local lab

function Invoke-Fault-NATS01 {
    $id = "DOCKER-NATS01"
    $rec = New-Fault -Id $id -Name "stop one NATS cluster node (prefer JetStream leader) -> remaining nodes healthy/routes+leader; restart -> 3-node cluster rejoin; runtime workflow unaffected (LOCAL_LAB)" -Class "HA_LOCAL_LAB" -Command "docker kill <nats node>; query monitoring /healthz /routez /jsz on remaining nodes; docker start <nats node>; wait 3-node healthy"
    $natsDir = Join-Path $script:P3DockerRoot "deploy\nats"
    $getMon = {
        param([string]$Container, [string]$Path)
        $r = Invoke-Docker -DockerArgs @("exec", $Container, "wget", "-q", "-O-", "-T", "3", "http://127.0.0.1:8222$Path")
        return $r
    }
    $getJszSummary = {
        param([string]$Container)
        $r = & $getMon $Container "/jsz"
        if ($r.Ok) {
            try {
                $j = $r.Out | ConvertFrom-Json
                return [ordered]@{ streams = $j.streams; consumers = $j.consumers; messages = $j.messages; bytes = $j.bytes; meta_cluster_leader = $(if ($j.meta_cluster) { [string]$j.meta_cluster.leader } else { "" }) }
            } catch { return [ordered]@{ error = "jsz parse" } }
        }
        return [ordered]@{ error = "jsz fetch failed" }
    }
    $waitAllHealthy = {
        param([int]$TimeoutSec = 40, [int]$MinRoutes = 2)
        $sw = [System.Diagnostics.Stopwatch]::StartNew(); $ok = $false; $snap = @{}
        while ($sw.Elapsed.TotalSeconds -lt $TimeoutSec) {
            $ok = $true; $snap = @{}
            foreach ($c in $script:NatsContainers) {
                $h = & $getMon $c "/healthz"
                $rz = & $getMon $c "/routez"
                $health = if ($h.Ok -and $h.Out -match "ok") { "ok" } else { "unhealthy" }
                $routes = $null
                if ($rz.Ok) {
                    try { $rzj = $rz.Out | ConvertFrom-Json; $routes = [int]$rzj.num_routes } catch { $routes = $null }
                }
                $snap[$c] = [ordered]@{ health = $health; routes = $routes; routez_ok = $rz.Ok; healthz_ok = $h.Ok }
                if ($health -ne "ok" -or $null -eq $routes -or $routes -lt $MinRoutes) { $ok = $false }
            }
            if ($ok) { break }
            Start-Sleep -Milliseconds 500
        }
        return [pscustomobject]@{ ok = $ok; elapsed_ms = [int]$sw.ElapsedMilliseconds; nodes = $snap }
    }
    $before = & $waitAllHealthy -TimeoutSec 40 -MinRoutes 2
    Add-Ev $rec (Save-RawJson -RunDir $Ctx.RunDir -Name "$id-cluster-before.json" -Object $before.nodes)
    # capture full monitoring before
    $monBefore = @{}
    foreach ($c in $script:NatsContainers) {
        $monBefore[$c] = [ordered]@{ healthz = (& $getMon $c "/healthz").Out; varz = (& $getMon $c "/varz").Out; routez = (& $getMon $c "/routez").Out; jsz = (& $getMon $c "/jsz").Out }
    }
    Add-Ev $rec (Save-RawJson -RunDir $Ctx.RunDir -Name "$id-monitoring-before.json" -Object $monBefore)

    # identify JetStream meta leader from each node's /varz (jetstream.meta.leader)
    $leader = ""
    $varz1 = & $getMon "p3docker-nats-1" "/varz"
    if ($varz1.Ok) {
        try {
            $vj = $varz1.Out | ConvertFrom-Json
            if ($null -ne $vj.jetstream -and $null -ne $vj.jetstream.meta -and $vj.jetstream.meta.leader) { $leader = [string]$vj.jetstream.meta.leader }
        } catch { }
    }
    if (-not $leader) {
        $leader = "p3-nats-1"
    }
    $jszBefore = & $getJszSummary "p3docker-nats-1"
    $target = ""
    foreach ($c in $script:NatsContainers) {
        $sn = $c.Replace("p3docker-", "p3-")
        if ($sn -eq $leader) { $target = $c }
    }
    if (-not $target) { $target = "p3docker-nats-1" }
    $isLeader = ($target.Replace("p3docker-", "p3-") -eq $leader)
    $rec.before = [ordered]@{ nodes = $before.nodes; jetstream_leader = $leader; target = $target; target_is_leader = $isLeader; jsz_summary = $jszBefore }
    $injectMs = Get-UtcNowMs; $rec.injected_at = Format-UtcMs $injectMs
    $stBefore = Get-ContainerState -Name $target
    $kill = Invoke-Docker -DockerArgs @("kill", $target)
    Add-Ev $rec (Save-Raw -RunDir $Ctx.RunDir -Name "$id-kill.txt" -Text ("docker kill {0} (jsz_leader={1}, target_is_leader={2}) exit={3} err={4} pid={5}" -f $target, $leader, $isLeader, $kill.ExitCode, $kill.Err, $stBefore.Pid))
    Add-Chk $rec "target_nats_node_killed" ($kill.ExitCode -eq 0) ("container={0}; pid={1}; was_leader={2}" -f $target, $stBefore.Pid, $isLeader)
    $downHealthy = @{}
    $swOut = [System.Diagnostics.Stopwatch]::StartNew()
    $electedMs = $null
    while ($swOut.Elapsed.TotalSeconds -lt 12) {
        $downHealthy = @{}
        foreach ($c in $script:NatsContainers) {
            if ($c -eq $target) { continue }
            $h = & $getMon $c "/healthz"; $rz = & $getMon $c "/routez"; $vz = & $getMon $c "/varz"
            $routes = $null; $lead2 = ""
            if ($rz.Ok) { try { $routes = [int](($rz.Out | ConvertFrom-Json).num_routes) } catch { } }
            if ($vz.Ok) { try { $vv = $vz.Out | ConvertFrom-Json; if ($vv.jetstream -and $vv.jetstream.meta -and $vv.jetstream.meta.leader) { $lead2 = [string]$vv.jetstream.meta.leader } } catch { } }
            $downHealthy[$c] = [ordered]@{ healthz = $(if ($h.Ok -and $h.Out -match "ok") { "ok" } else { "unhealthy" }); routes = $routes; jsz_leader = $lead2 }
        }
        $remNow = @($downHealthy.Keys | Where-Object { $downHealthy[$_].healthz -eq "ok" -and $downHealthy[$_].routes -ge 1 })
        $leadNow = ""
        foreach ($k in $downHealthy.Keys) { if ($downHealthy[$k].jsz_leader) { $leadNow = $downHealthy[$k].jsz_leader } }
        if ($remNow.Count -eq 2 -and $leadNow -ne "" -and (-not $isLeader -or $leadNow -ne $leader)) { $electedMs = $swOut.ElapsedMilliseconds; break }
        Start-Sleep -Milliseconds 500
    }
    if ($null -eq $electedMs) { $electedMs = $swOut.ElapsedMilliseconds }
    Add-Ev $rec (Save-RawJson -RunDir $Ctx.RunDir -Name "$id-cluster-during-outage.json" -Object $downHealthy)
    $remHealthy = @($downHealthy.Keys | Where-Object { $downHealthy[$_].healthz -eq "ok" -and $downHealthy[$_].routes -ge 1 })
    $newLeader = ""
    foreach ($k in $downHealthy.Keys) { if ($downHealthy[$k].jsz_leader) { $newLeader = $downHealthy[$k].jsz_leader } }
    Start-Sleep -Milliseconds 1500
    $start = Invoke-Docker -DockerArgs @("start", $target)
    $after = & $waitAllHealthy -TimeoutSec 50 -MinRoutes 2
    $endMs = Get-UtcNowMs; $rec.recovered_at = Format-UtcMs $endMs; $rec.recovery_ms = [int]($endMs - $injectMs)
    $monAfter = @{}
    foreach ($c in $script:NatsContainers) {
        $monAfter[$c] = [ordered]@{ healthz = (& $getMon $c "/healthz").Out; varz = (& $getMon $c "/varz").Out; routez = (& $getMon $c "/routez").Out; jsz = (& $getMon $c "/jsz").Out }
    }
    Add-Ev $rec (Save-RawJson -RunDir $Ctx.RunDir -Name "$id-cluster-after.json" -Object $after.nodes)
    Add-Ev $rec (Save-RawJson -RunDir $Ctx.RunDir -Name "$id-monitoring-after.json" -Object $monAfter)
    Add-Ev $rec (Save-ContainerLogs -RunDir $Ctx.RunDir -Id $id -Containers $script:NatsContainers -SinceIso (Format-UtcMs ($injectMs - 3000)))
    $stAfter = Get-ContainerState -Name $target
    # runtime is DB-backed (not NATS); prove a fresh workflow still completes
    $wf = "$($Ctx.Prefix)-nats01"
    $seed = Invoke-SeedWorkflow -Workflow $wf -Tasks 8 -Steps 3 -DelayMs 80 -Prefix "$($Ctx.Prefix)-nats01"
    $term = Wait-WorkflowTerminal -Workflow $wf -TimeoutSec 90
    $val = Invoke-Tools -ToolArgs @("validate", "--workflow", $wf)
    Add-Ev $rec (Save-Raw -RunDir $Ctx.RunDir -Name "$id-validate.json" -Text ([string]$val.Out))
    $jszAfter = & $getJszSummary "p3docker-nats-1"
    $rec.after = [ordered]@{ nodes = $after.nodes; jetstream_leader = $newLeader; jsz_summary = $jszAfter; target_restarted = ($stAfter.Status -eq "running" -and $stAfter.Pid -ne $stBefore.Pid); leader_elected_ms = $electedMs; cluster_rejoined_ms = ($endMs - $injectMs); workflow = $term.status }
    Add-Chk $rec "cluster_healthy_3_nodes_before" ($before.ok -and @($before.nodes.Keys | Where-Object { $before.nodes[$_].routes -ge 2 }).Count -eq 3) ("nodes_routes: {0}" -f (@($before.nodes.Keys | ForEach-Object { "$_=$($before.nodes[$_].routes)" }) -join ", "))
    Add-Chk $rec "remaining_nodes_healthy_after_kill" ($remHealthy.Count -eq 2) ("healthy_remaining={0}/2; details={1}" -f $remHealthy.Count, (($downHealthy.Keys | ForEach-Object { "$_=h:$($downHealthy[$_].healthz),routes:$($downHealthy[$_].routes),leader:$($downHealthy[$_].jsz_leader)" }) -join " | "))
    Add-Chk $rec "cluster_quorum_and_leader_present_during_outage" ($remHealthy.Count -eq 2 -and $newLeader -ne "" -and (-not $isLeader -or $newLeader -ne $leader)) ("killed_was_leader={0}; leader_during_outage={1} (before={2}); elected_ms={3}; quorum_needed=2 of 3" -f $isLeader, $newLeader, $leader, $electedMs)
    Add-Chk $rec "all_3_nodes_rejoined_after_restart" ($start.ExitCode -eq 0 -and $after.ok -and @($after.nodes.Keys | Where-Object { $after.nodes[$_].health -eq "ok" -and $after.nodes[$_].routes -ge 2 }).Count -eq 3) ("start exit={0}; rejoin_ms={1}; nodes={2}" -f $start.ExitCode, ($endMs - $injectMs), (@($after.nodes.Keys | ForEach-Object { "$_=h:$($after.nodes[$_].health),routes:$($after.nodes[$_].routes)" }) -join ", "))
    Add-Chk $rec "target_restarted_new_pid" ($stAfter.Status -eq "running" -and $stAfter.Pid -ne $stBefore.Pid) ("pid {0}->{1}" -f $stBefore.Pid, $stAfter.Pid)
    $jszMonotonic = ($null -ne $jszBefore -and $null -ne $jszAfter -and -not $jszAfter.error -and [int]$jszAfter.streams -ge [int]$jszBefore.streams -and [int]$jszAfter.consumers -ge [int]$jszBefore.consumers -and [int]$jszAfter.messages -ge [int]$jszBefore.messages)
    Add-Chk $rec "jetstream_metadata_not_lost" $jszMonotonic ("jsz streams {0}->{1}; consumers {2}->{3}; messages {4}->{5}; bytes {6}->{7}; NOTE: 0 messages existed before kill (P3 runtime does not use NATS); message-preservation under traffic is NOT exercised in Docker -> limitation" -f $jszBefore.streams, $jszAfter.streams, $jszBefore.consumers, $jszAfter.consumers, $jszBefore.messages, $jszAfter.messages, $jszBefore.bytes, $jszAfter.bytes)
    Add-Chk $rec "runtime_workflow_unaffected_and_valid" ($seed.Ok -and $term.status -eq "SUCCEEDED" -and $val.Ok -and $val.Json.ok -eq $true) ("workflow={0}; validate_exit={1}" -f $term.status, $val.ExitCode)
    $rec.limitations = @(
        "NATS 3-node cluster here is a same-host Docker LOCAL_LAB; not multi-host. It is NOT on the P3 runtime critical path: p3-node/p3-scheduler do not connect to NATS; durable state is PostgreSQL (p3_events/p3_outbox) and the runtime has no outbox publisher/NATS consumer.",
        "Messages-preserved under traffic / JetStream stream redelivery across node kill is NOT exercised in this Docker RC: the runtime image contains no NATS client/stream setup (p3-nats-lab is a separate same-host lab binary not shipped in the image) and JetStream had 0 messages at audit time. Only JetStream metadata monotonicity (streams/consumers/messages >= before) is checked; p3/artifacts/nats-lab (same-host p3-nats-lab) covers duplicate-publish dedupe, durable consumer redelivery and leader-kill message preservation outside Docker; see DOCKER-DUP01 for DB-level idempotency evidence.",
        "Cluster health/routes/leader are read from the NATS monitoring endpoint (/healthz, /routez, /jsz, /varz). Node kill is SIGKILL of one nats-server process, not a host/network failure."
    )
    return Complete-Fault -Rec $rec
}

# =========================================================================== preflight + runner + summary

$preflightFailures = @()
Write-Host "=== P3 Docker fault suite: run $RunId; phase=$Phase ===" -ForegroundColor Cyan
if (-not $SkipBuild) {
    Write-Host "[preflight] building p3-netfault:local ..."
    $build = Invoke-Docker -DockerArgs @("build", "-t", $script:NetfaultImage, (Join-Path $script:P3DockerRoot "deploy\netfault"))
    Add-Content -Path (Join-Path $runDir "raw\netfault-build.log") -Value ("exit={0}`n{1}`n{2}" -f $build.ExitCode, $build.Out, $build.Err) -Encoding utf8
    if (-not $build.Ok) { $preflightFailures += "netfault image build failed" }
}
$dockerVersion = Invoke-Docker -DockerArgs @("version", "--format", "{{.Server.Version}}")
$composePs = Invoke-Docker -DockerArgs @("compose", "-p", $script:ComposeProject, "ps", "-a", "--format", "{{.Name}}\t{{.Status}}\t{{.Image}}")
Save-TextFile -RunDir $runDir -RelPath "raw\preflight-compose-ps.txt" -Text ("exit={0}`n{1}`n{2}" -f $composePs.ExitCode, $composePs.Out, $composePs.Err) | Out-Null
$baselineWait = Restore-Baseline -Tag "preflight" -TimeoutSec 90 -ResetNetfault
Save-TextFile -RunDir $runDir -RelPath "raw\preflight-baseline.json" -Text ($baselineWait | ConvertTo-Json -Depth 8) | Out-Null
if (-not $baselineWait.ok) { $preflightFailures += ("unhealthy containers: " + ($baselineWait.unhealthy -join ",")) }
if (-not $dockerVersion.Ok) { $preflightFailures += "docker daemon unreachable" }
if (-not (Test-Path (Join-Path $runDir "raw\netfault-build.log")) -and -not $SkipBuild) { $preflightFailures += "netfault build log missing" }

if ($preflightFailures.Count -gt 0) {
    Write-Host ("[preflight] FAILED: " + ($preflightFailures -join "; ")) -ForegroundColor Red
    Save-TextFile -RunDir $runDir -RelPath "raw\preflight-failures.json" -Text ($preflightFailures | ConvertTo-Json) | Out-Null
    exit 2
}
Write-Host "[preflight] all expected containers healthy; netfault ready" -ForegroundColor Green

$keys = @($phaseMap[$Phase])
$totalSw = [System.Diagnostics.Stopwatch]::StartNew()
foreach ($k in $keys) {
    if ($MaxSeconds -gt 0 -and ((Get-UtcNowMs) - $Ctx.StartMs) -gt ($MaxSeconds * 1000)) {
        $nf = New-Fault -Id "DOCKER-$k" -Name "scenario $k NOT_RUN (time budget $MaxSeconds s exhausted)" -Class "DOCKER_CONTAINER" -Command "NOT_RUN: suite time budget exhausted before this scenario started"
        $nf.limitations = @("NOT_RUN because the suite time budget was exhausted before this scenario started; not executed, no claim made.")
        [void](Complete-Fault -Rec $nf -NotRun)
        continue
    }
    Invoke-Scenario -Key $k -Body (Get-Command "Invoke-Fault-$k").ScriptBlock
}
$totalSw.Stop()

# ---------------- final DB export -----------------------------------------------------------------
$dbExportRel = $null
if (-not $NoDbExport) {
    Write-Host "[export] p3-docker-tools export -> db/final-export ..."
    $export = Invoke-Tools -ToolArgs @("export", "--out", "/evidence/faults/$RunId/db/final-export")
    Save-TextFile -RunDir $runDir -RelPath "raw\final-export.json" -Text ([string]$export.Out) | Out-Null
    if ($export.Err) { Save-TextFile -RunDir $runDir -RelPath "raw\final-export.stderr.txt" -Text ([string]$export.Err) | Out-Null }
    $exportDir = Join-Path $runDir "db\final-export"
    if (Test-Path $exportDir) { $dbExportRel = "db/final-export" } else { Write-Host "[export] WARN: no export dir produced" -ForegroundColor Yellow }
}

# ---------------- summary + markdown -------------------------------------------------------------
$records = @($Ctx.Records)
$counts = [ordered]@{
    total   = $records.Count
    PASS    = @($records | Where-Object { $_.status -eq "PASS" }).Count
    FAIL    = @($records | Where-Object { $_.status -eq "FAIL" }).Count
    NOT_RUN = @($records | Where-Object { $_.status -eq "NOT_RUN" }).Count
    BLOCKED = @($records | Where-Object { $_.status -eq "BLOCKED" }).Count
}
$finishedMs = Get-UtcNowMs
$networkInspect = Invoke-Docker -DockerArgs @("network", "inspect", $script:NetworkName)
Save-TextFile -RunDir $runDir -RelPath "raw\network-inspect.json" -Text ($networkInspect.Out) | Out-Null
$imagesOut = Invoke-Docker -DockerArgs @("images", "--format", "{{.Repository}}:{{.Tag}} {{.ID}}")
Save-TextFile -RunDir $runDir -RelPath "raw\images.txt" -Text $imagesOut.Out | Out-Null
$summary = [ordered]@{
    run_id       = $RunId
    kind         = "p3docker-fault-suite"
    phase        = $Phase
    started_at   = $Ctx.Started
    finished_at  = Format-UtcMs $finishedMs
    duration_ms  = [int]($finishedMs - $Ctx.StartMs)
    environment  = [ordered]@{
        host                = [System.Net.Dns]::GetHostName()
        os                  = [System.Runtime.InteropServices.RuntimeInformation]::OSDescription
        docker_server       = $dockerVersion.Out.Trim()
        compose_project     = $script:ComposeProject
        network             = $script:NetworkName
        single_host         = $true
        multi_host          = $false
        classification_note = "Single Windows host + Docker Desktop Linux engine; all containers share one kernel. Not multi-host, not real network partition, not host power-off."
        netfault_image      = $script:NetfaultImage
    }
    counts       = $counts
    faults       = $records
    limitations  = @(
        "Single-host Docker multi-container deployment: NOT real multi-host, NOT host power-off, NOT a real cross-host network partition.",
        "PostgreSQL primary/standby and NATS 3-node cluster are same-host LOCAL_LAB only. Promotion/app failover is NOT_RUN (DOCKER-PG03).",
        "24h reliability soak is NOT_RUN in this suite (short workload faults only).",
        "P3 runtime has no outbox publisher and no NATS consumer; outbox relay and duplicate-delivery checks are bench-style SQL simulations / DB constraint tests. NATS JetStream message-preservation across node kill is NOT_RUN in Docker (see DOCKER-NATS01).",
        "No DB rows are deleted/truncated by this suite; the only intentional non-success task outcome is the checkpoint-corruption fail-closed task in DOCKER-CHK01 (unique workflow). The DOCKER-PG02 write-availability probe inserts and deletes one unique p3_run_meta key."
    )
    artifacts    = [ordered]@{
        summary_md = "summary.md"
        db_export  = $dbExportRel
        checksums  = "checksums.sha256"
    }
}
Write-JsonFile -Path (Join-Path $runDir "summary.json") -Object $summary

$md = New-Object System.Collections.Generic.List[string]
$md.Add("# P3 Docker fault suite — $RunId")
$md.Add("")
$md.Add("- Phase: ``$Phase``; started: $($Ctx.Started); finished: $(Format-UtcMs $finishedMs); duration: $([int]($finishedMs - $Ctx.StartMs)) ms")
$md.Add("- Environment: single host + Docker Desktop Linux engine; **NOT multi-host**, **NOT a real network partition**, **NOT host power-off**.")
$md.Add("- Counts: **PASS $($counts.PASS)** / FAIL $($counts.FAIL) / NOT_RUN $($counts.NOT_RUN) / BLOCKED $($counts.BLOCKED) (total $($counts.total))")
$md.Add("")
$md.Add("| ID | Status | Class | Recovery ms | Checks | Name |")
$md.Add("|---|---|---|---|---|---|")
foreach ($r in $records) {
    $pass = @($r.checks | Where-Object { $_.pass }).Count
    $tot = @($r.checks).Count
    $nm = ([string]$r.name).Replace("|", "/")
    $rm = if ($null -eq $r.recovery_ms) { "—" } else { [string]$r.recovery_ms }
    $md.Add("| $($r.id) | **$($r.status)** | $($r.classification) | $rm | $pass/$tot | $nm |")
}
$md.Add("")
$md.Add("## Limitations")
foreach ($l in $summary.limitations) { $md.Add("- $l") }
$md.Add("")
$md.Add("Evidence: ``faults/<ID>.json`` (per-fault), ``raw/`` (tool JSON, docker logs/inspect, probes), ``db/`` (before/after snapshots; ``db/final-export`` = p3-docker-tools export), ``checksums.sha256``.")
Save-TextFile -RunDir $runDir -RelPath "summary.md" -Text ($md -join "`n") | Out-Null
Write-RunChecksums -RunDir $runDir

Write-Host ""
Write-Host ("=== fault suite complete: {0}  PASS={1} FAIL={2} NOT_RUN={3} BLOCKED={4}  ({5} ms) ===" -f $RunId, $counts.PASS, $counts.FAIL, $counts.NOT_RUN, $counts.BLOCKED, [int]($finishedMs - $Ctx.StartMs)) -ForegroundColor $(if ($counts.FAIL -gt 0) { "Red" } else { "Green" })
Write-Host ("summary: " + (Join-Path $runDir "summary.json"))
if ($counts.FAIL -gt 0) { exit 1 }
exit 0
