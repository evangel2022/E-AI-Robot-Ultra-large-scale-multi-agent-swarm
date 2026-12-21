#requires -Version 5.1
<#
P3 runtime local smoke (p3-node + p3-scheduler), LOCAL_MULTI_PROCESS on one host.

Runs on the isolated test database `p3test_runtime` (never p3swarm/p1*/p2*):
  A. basic: scheduler grants, node loads/runs checkpointable chain, saves a
     checkpoint per step, commits result; digest recomputed independently.
  B. crash_before_checkpoint_step=2: node-a aborts (real process abort + marker
     file), node-b takes over the expired lease, resumes from checkpoint 1,
     completes; the captured old token is replayed against commit_result_fenced
     and must be rejected (rejection row recorded, no extra result/effect).
  C. multi-scheduler race + scheduler restart: two schedulers race on 16 tasks,
     both are hard-killed while nodes are active (nodes keep renewing), a third
     scheduler restarts and the remaining tasks complete exactly once each.

Run from anywhere:
  pwsh -File p3/crates/p3-node/smoke.ps1
Requires the release/debug binaries already built:
  cd p3; cargo build -p p3-node -p p3-scheduler; cargo build -p p3-node --example seed
#>
param(
    [string]$Dsn = 'postgres://p1@127.0.0.1:55432/p3test_runtime?sslmode=disable',
    [string]$EvidenceDir = (Join-Path $PSScriptRoot 'smoke-evidence')
)

$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
$debug = Join-Path $root 'target/debug'
$nodeExe = Join-Path $debug 'p3-node.exe'
$schedExe = Join-Path $debug 'p3-scheduler.exe'
$seedExe = Join-Path $debug 'examples/seed.exe'
foreach ($exe in @($nodeExe, $schedExe, $seedExe)) {
    if (-not (Test-Path $exe)) { throw "missing binary: $exe (build p3-node, p3-scheduler and the seed example first)" }
}
$env:P3_TEST_DSN = $Dsn

New-Item -ItemType Directory -Force -Path $EvidenceDir | Out-Null
$markers = Join-Path $EvidenceDir 'fault_markers'
if (Test-Path $markers) { Remove-Item -Recurse -Force $markers }
New-Item -ItemType Directory -Force -Path $markers | Out-Null
Get-ChildItem $EvidenceDir -File -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue

$script:procs = New-Object System.Collections.ArrayList
$script:checks = New-Object System.Collections.ArrayList
$script:failures = 0

function Add-Check([string]$name, [bool]$ok, $detail = $null) {
    $script:checks.Add([pscustomobject]@{ name = $name; ok = $ok; detail = $detail }) | Out-Null
    if ($ok) { Write-Host "  PASS $name" } else { $script:failures++; Write-Host "  FAIL $name :: $detail" }
}

function Start-Svc([string]$name, [string]$exe, [string[]]$arguments, [string]$logName) {
    $log = Join-Path $EvidenceDir $logName
    $p = Start-Process -FilePath $exe -ArgumentList $arguments -RedirectStandardError $log -PassThru -WindowStyle Hidden
    $script:procs.Add($p) | Out-Null
    Write-Host "  started $name pid=$($p.Id) log=$logName"
    return $p
}

function Get-Summary {
    $raw = & $seedExe summary
    if ($LASTEXITCODE -ne 0) { throw "seed summary failed: $raw" }
    return ($raw | ConvertFrom-Json)
}

function Wait-Until([string]$what, [int]$timeoutSec, [scriptblock]$probe) {
    $deadline = (Get-Date).AddSeconds($timeoutSec)
    while ((Get-Date) -lt $deadline) {
        try {
            $v = & $probe
            if ($v) { return $v }
        } catch { }
        Start-Sleep -Milliseconds 100
    }
    throw "timeout waiting for $what after ${timeoutSec}s"
}

function Invoke-Drain([string]$url) {
    try { Invoke-RestMethod -Method Post -Uri "$url/admin/drain" -TimeoutSec 3 | Out-Null; return $true } catch { return $false }
}

function Stop-Tracked {
    foreach ($p in $script:procs) {
        try { if (-not $p.HasExited) { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue } } catch { }
    }
}

try {
    Write-Host '== reset p3test_runtime =='
    & $seedExe reset | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'reset failed (is the DB p3test* and PG at 55432 up?)' }

    # =====================================================================
    # A. basic multi-step checkpointed execution
    # =====================================================================
    Write-Host '== A. basic multi-step task =='
    & $seedExe workflow wf-smoke-basic task-smoke-basic 4 80 | Out-Null
    $sched1 = Start-Svc 'sched-1' $schedExe @('--scheduler-id', 'sched-smoke-1', '--dsn', $Dsn, '--tick-ms', '40', '--lease-ttl-ms', '3000', '--claim-batch', '8', '--admin-bind', '127.0.0.1:19321') 'sched-1.log'
    $nodeA1 = Start-Svc 'node-a1' $nodeExe @('--node-id', 'node-smoke-a', '--dsn', $Dsn, '--agents', '4', '--poll-ms', '50', '--heartbeat-ms', '150', '--renew-interval-ms', '400', '--lease-ttl-ms', '3000', '--admin-bind', '127.0.0.1:19221', '--fault-marker-dir', $markers) 'node-a1.log'

    $taskA = Wait-Until 'task-smoke-basic SUCCEEDED' 25 {
        $s = Get-Summary
        $t = $s.tasks | Where-Object { $_.task_id -eq 'task-smoke-basic' }
        if ($t -and $t.status -eq 'Succeeded') { return $t }
        return $null
    }
    $sumA = Get-Summary
    Add-Check 'A.task_succeeded' ($taskA.status -eq 'Succeeded') ($taskA | ConvertTo-Json -Compress)
    Add-Check 'A.attempt_is_1' ($taskA.attempt -eq 1) "attempt=$($taskA.attempt)"
    Add-Check 'A.checkpoints_4' ($sumA.checkpoints_total -eq 4) "checkpoints=$($sumA.checkpoints_total)"
    Add-Check 'A.result_1' ($sumA.results_total -eq 1) "results=$($sumA.results_total)"
    Add-Check 'A.result_token_matches_task' ($sumA.results[0].token -eq $taskA.fencing_token) "result_token=$($sumA.results[0].token) task_token=$($taskA.fencing_token)"
    $verifyA = (& $seedExe verify) -join ' '
    Add-Check 'A.result_recomputed_by_execute_pure' ($LASTEXITCODE -eq 0) $verifyA
    Write-Host "  verify: $verifyA"

    # node admin health/stats should expose counters before drain
    try {
        $healthA = Invoke-RestMethod 'http://127.0.0.1:19221/health' -TimeoutSec 2
        $statsA = Invoke-RestMethod 'http://127.0.0.1:19221/stats' -TimeoutSec 2
        Add-Check 'A.node_health_ok' ($healthA.ok -eq $true -and $healthA.node_id -eq 'node-smoke-a') ($healthA | ConvertTo-Json -Compress)
        Add-Check 'A.node_stats_dispatched_all' ($statsA.counters.result_commits -ge 1 -and $statsA.counters.checkpoint_saved -eq 4) ($statsA.counters | ConvertTo-Json -Compress)
    } catch { Add-Check 'A.admin_health_stats' $false "$_" }

    Invoke-Drain 'http://127.0.0.1:19221' | Out-Null
    Invoke-Drain 'http://127.0.0.1:19321' | Out-Null
    $nodeA1.WaitForExit(12000) | Out-Null
    $sched1.WaitForExit(8000) | Out-Null
    Add-Check 'A.node_graceful_exit_0' ($nodeA1.HasExited -and $nodeA1.ExitCode -eq 0) "exited=$($nodeA1.HasExited) code=$($nodeA1.ExitCode)"
    Add-Check 'A.scheduler_graceful_exit_0' ($sched1.HasExited -and $sched1.ExitCode -eq 0) "exited=$($sched1.HasExited) code=$($sched1.ExitCode)"
    $sumA2 = Get-Summary
    Add-Check 'A.workflow_finalized' (($sumA2.workflows | Where-Object { $_.workflow_id -eq 'wf-smoke-basic' }).status -eq 'SUCCEEDED') (($sumA2.workflows | Where-Object { $_.workflow_id -eq 'wf-smoke-basic' }) | ConvertTo-Json -Compress)
    $healthAfter = $null
    try { $healthAfter = Invoke-RestMethod 'http://127.0.0.1:19221/health' -TimeoutSec 1 } catch { }

    # =====================================================================
    # B. crash before checkpoint step 2 -> marker + abort -> takeover resume
    # =====================================================================
    Write-Host '== B. crash_before_checkpoint_step=2 then takeover =='
    & $seedExe workflow wf-smoke-f07 task-smoke-f07 5 100 '{"crash_before_checkpoint_step":2}' | Out-Null
    $sched2 = Start-Svc 'sched-2' $schedExe @('--scheduler-id', 'sched-smoke-2', '--dsn', $Dsn, '--tick-ms', '40', '--lease-ttl-ms', '2500', '--node-offline-ms', '1500', '--claim-batch', '8', '--admin-bind', '127.0.0.1:19322') 'sched-2.log'
    $nodeA2 = Start-Svc 'node-a2' $nodeExe @('--node-id', 'node-smoke-a2', '--dsn', $Dsn, '--agents', '2', '--poll-ms', '50', '--heartbeat-ms', '150', '--renew-interval-ms', '400', '--lease-ttl-ms', '2500', '--admin-bind', '127.0.0.1:19222', '--fault-marker-dir', $markers) 'node-a2.log'

    $markerFile = Join-Path $markers 'task-smoke-f07.json'
    Wait-Until 'fault marker for task-smoke-f07' 20 { Test-Path $markerFile } | Out-Null
    $marker = Get-Content $markerFile -Raw | ConvertFrom-Json
    Add-Check 'B.marker_written' ($marker.fault -eq 'crash_before_checkpoint_step' -and $marker.step -eq 2 -and $marker.task_id -eq 'task-smoke-f07' -and $marker.node_id -eq 'node-smoke-a2') ($marker | ConvertTo-Json -Compress)
    $nodeA2.WaitForExit(10000) | Out-Null
    Add-Check 'B.node_aborted_nonzero' ($nodeA2.HasExited -and $nodeA2.ExitCode -ne 0) "exited=$($nodeA2.HasExited) exitcode=$($nodeA2.ExitCode)"

    $shownBefore = & $seedExe show task-smoke-f07 | ConvertFrom-Json
    $oldLease = $shownBefore.lease
    $taskBefore = $shownBefore.task
    Add-Check 'B.crash_after_checkpoint_1' ($taskBefore.checkpoint_version -eq 1 -and $taskBefore.attempt -eq 1) "cpv=$($taskBefore.checkpoint_version) attempt=$($taskBefore.attempt)"
    Add-Check 'B.no_result_before_takeover' ($null -eq $shownBefore.result) 'result must be null while crashed'
    Add-Check 'B.old_lease_active' ($oldLease.is_active -eq $true -and $oldLease.token -gt 0) ($oldLease | ConvertTo-Json -Compress)

    # node-b takes over after lease expiry + stale-node marking, resumes from checkpoint 1
    $nodeB2 = Start-Svc 'node-b2' $nodeExe @('--node-id', 'node-smoke-b2', '--dsn', $Dsn, '--agents', '4', '--poll-ms', '50', '--heartbeat-ms', '150', '--renew-interval-ms', '400', '--lease-ttl-ms', '2500', '--admin-bind', '127.0.0.1:19223', '--fault-marker-dir', $markers) 'node-b2.log'
    $taskB = Wait-Until 'task-smoke-f07 SUCCEEDED by node-b' 30 {
        $s = Get-Summary
        $t = $s.tasks | Where-Object { $_.task_id -eq 'task-smoke-f07' }
        if ($t -and $t.status -eq 'Succeeded') { return $t }
        return $null
    }
    $sumB = Get-Summary
    $resB = $sumB.results | Where-Object { $_.task_id -eq 'task-smoke-f07' }
    Add-Check 'B.takeover_attempt_2' ($taskB.attempt -eq 2) "attempt=$($taskB.attempt)"
    Add-Check 'B.resumed_from_checkpoint_1' ($taskB.checkpoint_version -eq 5) "final cp version=$($taskB.checkpoint_version)"
    Add-Check 'B.result_owner_node_b' ($resB.node -eq 'node-smoke-b2') ($resB | ConvertTo-Json -Compress)
    Add-Check 'B.new_token_greater' ($resB.token -gt $oldLease.token) "old=$($oldLease.token) new=$($resB.token)"
    Add-Check 'B.takeover_event_recorded' ([int]$sumB.events_by_type.TAKEOVER -ge 1) ($sumB.events_by_type | ConvertTo-Json -Compress)
    Add-Check 'B.no_duplicate_result' ($sumB.results_total -eq 2) "results=$($sumB.results_total)"

    # replay the captured old token: must be rejected, rejection recorded, no new result/effect
    $oldProbe = (& $seedExe oldtoken 'task-smoke-f07' $oldLease.lease_id $oldLease.token $oldLease.owner $oldLease.node) -join ' '
    $probeExit = $LASTEXITCODE
    Add-Check 'B.old_token_commit_rejected' ($probeExit -eq 0 -and $oldProbe -match '^rejected') "exit=$probeExit $oldProbe"
    $sumB2 = Get-Summary
    Add-Check 'B.result_still_one_for_task' (@($sumB2.results | Where-Object { $_.task_id -eq 'task-smoke-f07' }).Count -eq 1) "results=$($sumB2.results_total)"
    Add-Check 'B.rejection_recorded_for_result_commit' ([bool]($sumB2.rejections_by_op_reason.PSObject.Properties.Name | Where-Object { $_ -like 'result_commit:*' })) ($sumB2.rejections_by_op_reason | ConvertTo-Json -Compress)
    Add-Check 'B.still_no_second_result_after_probe' ($sumB2.results_total -eq 2) "results=$($sumB2.results_total)"
    $verifyB = (& $seedExe verify) -join ' '
    Add-Check 'B.results_recomputed_by_execute_pure' ($LASTEXITCODE -eq 0) $verifyB
    Write-Host "  verify: $verifyB"
    Write-Host "  old-token probe: $oldProbe"

    Invoke-Drain 'http://127.0.0.1:19223' | Out-Null
    Invoke-Drain 'http://127.0.0.1:19322' | Out-Null
    $nodeB2.WaitForExit(12000) | Out-Null
    $sched2.WaitForExit(8000) | Out-Null

    # =====================================================================
    # C. two schedulers race; both killed; nodes keep renewing; restart wins
    # =====================================================================
    Write-Host '== C. multi-scheduler race + scheduler kill/restart =='
    & $seedExe many wf-smoke-race race 16 6 100 | Out-Null
    $schedA = Start-Svc 'sched-race-a' $schedExe @('--scheduler-id', 'sched-race-a', '--dsn', $Dsn, '--tick-ms', '20', '--lease-ttl-ms', '2500', '--claim-batch', '16', '--node-offline-ms', '1500', '--admin-bind', '127.0.0.1:19323') 'sched-race-a.log'
    $schedB = Start-Svc 'sched-race-b' $schedExe @('--scheduler-id', 'sched-race-b', '--dsn', $Dsn, '--tick-ms', '20', '--lease-ttl-ms', '2500', '--claim-batch', '16', '--node-offline-ms', '1500', '--admin-bind', '127.0.0.1:19324') 'sched-race-b.log'
    $nodeC = Start-Svc 'node-c' $nodeExe @('--node-id', 'node-race-c', '--dsn', $Dsn, '--agents', '8', '--poll-ms', '40', '--heartbeat-ms', '150', '--renew-interval-ms', '400', '--lease-ttl-ms', '2500', '--admin-bind', '127.0.0.1:19224') 'node-race-c.log'
    $nodeD = Start-Svc 'node-d' $nodeExe @('--node-id', 'node-race-d', '--dsn', $Dsn, '--agents', '8', '--poll-ms', '40', '--heartbeat-ms', '150', '--renew-interval-ms', '400', '--lease-ttl-ms', '2500', '--admin-bind', '127.0.0.1:19225') 'node-race-d.log'

    Start-Sleep -Milliseconds 700
    $preKill = Get-Summary
    foreach ($p in @($schedA, $schedB)) {
        try { if (-not $p.HasExited) { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue } } catch { }
    }
    Write-Host "  killed both schedulers; results so far=$($preKill.results_total); nodes keep renewing..."
    Start-Sleep -Milliseconds 1100
    $schedC = Start-Svc 'sched-race-c(restart)' $schedExe @('--scheduler-id', 'sched-race-c', '--dsn', $Dsn, '--tick-ms', '20', '--lease-ttl-ms', '2500', '--claim-batch', '16', '--node-offline-ms', '1500', '--admin-bind', '127.0.0.1:19325') 'sched-race-c.log'

    Wait-Until '16 race tasks SUCCEEDED' 40 {
        $s = Get-Summary
        if ($s.tasks_total -eq 18 -and $s.results_total -eq 18 -and $s.tasks_by_status.Succeeded -eq 18) { return $true }
        return $false
    } | Out-Null
    Start-Sleep -Milliseconds 300
    $sumC = Get-Summary
    Add-Check 'C.all_18_results' ($sumC.results_total -eq 18 -and $sumC.tasks_by_status.Succeeded -eq 18) "results=$($sumC.results_total) by_status=$($sumC.tasks_by_status | ConvertTo-Json -Compress)"
    $raceTasks = @($sumC.tasks | Where-Object { $_.task_id -like 'race-*' })
    $multiAttempt = @($raceTasks | Where-Object { $_.attempt -ne 1 })
    Add-Check 'C.race_tasks_each_attempt_1' ($raceTasks.Count -eq 16 -and $multiAttempt.Count -eq 0) "race=$($raceTasks.Count) nonzero_attempts=$($multiAttempt.Count)"
    $raceResults = @($sumC.results | Where-Object { $_.task_id -like 'race-*' })
    Add-Check 'C.race_results_unique_16' ($raceResults.Count -eq 16 -and (@($raceResults | Select-Object -ExpandProperty task_id -Unique).Count -eq 16)) "race_results=$($raceResults.Count)"
    Add-Check 'C.checkpoints_all_steps' ($sumC.checkpoints_total -eq (4 + 5 + 16 * 6)) "checkpoints=$($sumC.checkpoints_total) expected=105"
    $acquireConflicts = @($sumC.rejections_by_op_reason.PSObject.Properties | Where-Object { $_.Name -like 'acquire:lease_held' } | ForEach-Object { [int]$_.Value } | Measure-Object -Sum).Sum
    Add-Check 'C.scheduler_race_conflicts_recorded' ($acquireConflicts -ge 1) "acquire:lease_held=$acquireConflicts all=$($sumC.rejections_by_op_reason | ConvertTo-Json -Compress)"
    $verifyC = (& $seedExe verify) -join ' '
    Add-Check 'C.results_recomputed_by_execute_pure' ($LASTEXITCODE -eq 0) $verifyC
    Write-Host "  verify: $verifyC"
    $racePres = @($preKill.results_total)
    Write-Host "  results at scheduler kill: $racePres; final: $($sumC.results_total)"

    Invoke-Drain 'http://127.0.0.1:19224' | Out-Null
    Invoke-Drain 'http://127.0.0.1:19225' | Out-Null
    Invoke-Drain 'http://127.0.0.1:19325' | Out-Null
    $nodeC.WaitForExit(12000) | Out-Null
    $nodeD.WaitForExit(12000) | Out-Null
    $schedC.WaitForExit(8000) | Out-Null

    $sumFinal = Get-Summary
    $summaryOut = [pscustomobject]@{
        label = 'LOCAL_MULTI_PROCESS'
        dsn = $Dsn
        ran_at = (Get-Date).ToString('o')
        checks = $script:checks
        passed = @($script:checks | Where-Object { $_.ok }).Count
        failed = $script:failures
        final = $sumFinal
        marker = $marker
        old_token_probe = $oldProbe
    }
    $summaryOut | ConvertTo-Json -Depth 8 | Set-Content -Path (Join-Path $EvidenceDir 'smoke-summary.json') -Encoding UTF8
    Write-Host "`n== smoke result: $($summaryOut.passed) passed, $($script:failures) failed (LOCAL_MULTI_PROCESS) =="
    if ($script:failures -gt 0) { exit 1 }
    exit 0
}
catch {
    Write-Host "SMOKE ERROR: $_"
    try {
        [pscustomobject]@{ checks = $script:checks; failed = $script:failures; error = "$_" } | ConvertTo-Json -Depth 6 | Set-Content -Path (Join-Path $EvidenceDir 'smoke-summary.json') -Encoding UTF8
    } catch { }
    exit 2
}
finally {
    Stop-Tracked
}
