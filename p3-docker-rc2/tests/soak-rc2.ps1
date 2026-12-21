#requires -Version 5.1
<#
.SYNOPSIS
  RC.2 short stability run (10-30 min; NOT 24h): continuous task batches,
  periodic node/scheduler restarts, CPU/mem sampling, final independent
  validate, and merge into scale.json short_soak.
#>
param(
    [Parameter(Mandatory=$true)][string]$RunId,
    [int]$SoakSeconds = 660,
    [string]$RunDir = ""
)
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root
if (-not $RunDir) { $RunDir = Join-Path $root "artifacts/docker-run/$RunId" }
$RunDir = [System.IO.Path]::GetFullPath($RunDir)
New-Item -ItemType Directory -Path $RunDir, (Join-Path $RunDir "logs"), (Join-Path $RunDir "evidence") -Force | Out-Null
$logPath = Join-Path $RunDir "logs/soak-console.log"
$samplesPath = Join-Path $RunDir "soak-samples.jsonl"
if (Test-Path $samplesPath) { Remove-Item -LiteralPath $samplesPath -Force }
function Log([string]$m) { $l="[{0}] {1}" -f (Get-Date -Format "HH:mm:ss"),$m; Write-Host $l; Add-Content -Path $logPath -Value $l -Encoding utf8 }
function Tools([string[]]$a) {
    $all = @("compose","-p","p3docker","--env-file",".env","-f","compose.yaml","--profile","tools","run","--rm","--no-deps","-T","p3-tools") + $a
    $o = & docker @all 2>$null; $t=($o -join "`n").Trim(); $j=$null; try { $j=$t|ConvertFrom-Json } catch { $i=$t.IndexOf("{"); if($i -ge 0){ try{$j=$t.Substring($i)|ConvertFrom-Json}catch{} } }
    return [pscustomobject]@{exit=$LASTEXITCODE; text=$t; json=$j}
}
function Sql([string]$s) { (($(& docker exec p3docker-db-primary psql -U p3 -d p3swarm -tAc $s 2>$null) -join "`n").Trim()) }
function Sample {
    $lines = & docker stats --no-stream --format '{{.Name}}|{{.CPUPerc}}|{{.MemUsage}}|{{.NetIO}}|{{.BlockIO}}' 2>$null
    $sumCpu = 0.0; $sumMem = 0.0; $n = 0; $per = @()
    foreach ($ln in $lines) {
        $parts = $ln -split '\|'
        if ($parts.Count -lt 3 -or $parts[0] -notmatch '^p3docker-') { continue }
        $name = $parts[0]
        $cpu = [double]($parts[1] -replace '%','')
        $memStr = ($parts[2] -split '/')[0].Trim()
        if ($memStr -match '^([0-9.]+)\s*([KMG]i?B)$') {
            $v = [double]$Matches[1]; $u = $Matches[2]
            if ($u -match '^K') { $v = $v / 1024.0 } elseif ($u -match '^M') { $v = $v } elseif ($u -match '^G') { $v = $v * 1024.0 }
            $memMiB = $v
        } else { $memMiB = 0.0 }
        $sumCpu += $cpu; $sumMem += $memMiB; $n++
        $per += [pscustomobject]@{name=$name;cpu=$cpu;mem_mib=[math]::Round($memMiB,2)}
    }
    $epoch = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
    $obj = [ordered]@{ ts=(Get-Date).ToString("o"); epoch_ms=$epoch; cpu_percent=[math]::Round($sumCpu,2); mem_bytes=[int64]($sumMem*1048576); mem_mb=[math]::Round($sumMem,2); containers=$n; per_container=$per }
    Add-Content -Path $samplesPath -Value ($obj | ConvertTo-Json -Compress -Depth 5) -Encoding utf8
    return $obj
}
$sw = [System.Diagnostics.Stopwatch]::StartNew()
$batches = @(); $restarts = @(); $samples = @(); $batchNo = 0
Log "soak start requested=${SoakSeconds}s (NOT 24h)"
$samples += Sample
while ($sw.Elapsed.TotalSeconds -lt $SoakSeconds) {
    $batchNo++
    $wf = "$RunId-soak-$('{0:d2}' -f $batchNo)"
    $r = Tools @("seed","--workflow",$wf,"--tasks","12","--steps","4","--delay-ms","60","--title","Docker RC.2 short soak batch $batchNo")
    if ($r.exit -ne 0) { Log "seed failed batch $batchNo exit=$($r.exit)" }
    $batches += $wf
    $elapsed = $sw.Elapsed.TotalSeconds
    $restartTargets = @{}
    if ($batchNo -eq 2) { $restartTargets["p3docker-node-4"] = "node restart" }
    if ($batchNo -eq 5) { $restartTargets["p3docker-scheduler-2"] = "scheduler restart" }
    if ($batchNo -eq 10) { $restartTargets["p3docker-node-2"] = "node restart" }
    if ($batchNo -eq 20) { $restartTargets["p3docker-scheduler-1"] = "scheduler restart" }
    if ($batchNo -eq 35) { $restartTargets["p3docker-node-3"] = "node restart" }
    foreach ($t in $restartTargets.Keys) {
        $before = & docker inspect --format '{{.State.Health.Status}}' $t 2>$null
        $rs = [System.Diagnostics.Stopwatch]::StartNew()
        & docker restart $t 2>$null | Out-Null
        $deadline=(Get-Date).AddSeconds(40); $h=""
        do { Start-Sleep -Milliseconds 700; $h=& docker inspect --format '{{.State.Health.Status}}' $t 2>$null } while ($h -ne "healthy" -and (Get-Date) -lt $deadline)
        $rs.Stop()
        $restarts += [pscustomobject]@{ at_s=[math]::Round($elapsed,1); at=(Get-Date).ToString("o"); container=$t; action=$restartTargets[$t]; health_before=$before; health_after=$h; recovery_ms=[int]$rs.ElapsedMilliseconds }
        Log "restart $t at ${elapsed}s health=$h"
    }
    $samples += Sample
    Start-Sleep -Milliseconds 8000
}
$declaredMs = [int]$sw.ElapsedMilliseconds
Log "soak loop ended batches=$batchNo duration_ms=$declaredMs; validating ..."
$allOk = $true; $validated = 0; $failedWfs = @()
foreach ($wf in $batches) {
    $w = Tools @("wait","--workflow",$wf,"--timeout-ms","120000")
    $v = Tools @("validate","--workflow",$wf)
    if ($w.exit -ne 0 -or $v.exit -ne 0 -or -not $v.json.ok) { $allOk = $false; $failedWfs += $wf }
    $validated++
}
$actualMs = [int]$sw.ElapsedMilliseconds
$stats = Sql "SELECT json_build_object('soak_tasks',count(*),'succeeded',count(*) FILTER (WHERE status='SUCCEEDED'),'failed',count(*) FILTER (WHERE status='FAILED'),'nonterminal',count(*) FILTER (WHERE status NOT IN ('SUCCEEDED','FAILED','CANCELLED')),'results',(SELECT count(*) FROM p3_results r JOIN p3_tasks t ON t.task_id=r.task_id WHERE t.workflow_id LIKE '$RunId-soak-%'),'effects',(SELECT count(*) FROM p3_side_effect_ledger e JOIN p3_tasks t ON t.task_id=e.task_id WHERE t.workflow_id LIKE '$RunId-soak-%'),'duplicate_results',(SELECT count(*) FROM (SELECT task_id FROM p3_results GROUP BY task_id HAVING count(*)>1) d),'soak_workflows',(SELECT count(*) FROM p3_workflows WHERE workflow_id LIKE '$RunId-soak-%'),'soak_succeeded_workflows',(SELECT count(*) FROM p3_workflows WHERE workflow_id LIKE '$RunId-soak-%' AND status='SUCCEEDED'),'counter',(SELECT value FROM p3_fencing_counter),'db_size_bytes',(SELECT pg_database_size('p3swarm')),'outbox_pending',(SELECT count(*) FROM p3_outbox WHERE published_at IS NULL))"
$sj = $stats | ConvertFrom-Json
if ([int]$sj.soak_tasks -ne ($batchNo*12) -or [int]$sj.succeeded -ne ($batchNo*12) -or [int]$sj.failed -ne 0 -or [int]$sj.duplicate_results -ne 0) { $allOk = $false }
$samplesSpan = 0
if ($samples.Count -ge 2) { $samplesSpan = [int]($samples[-1].epoch_ms - $samples[0].epoch_ms) }
$soak = [ordered]@{
    requested_seconds=$SoakSeconds
    actual_duration_ms=$actualMs
    actual_duration_s=[math]::Round($actualMs/1000.0,1)
    is_24h=$false
    label="DOCKER_SHORT_SOAK_NOT_24H"
    batches=$batchNo
    workflows=$batches
    restarts=$restarts
    validated_batches=$validated
    failed_workflows=$failedWfs
    all_pass=$allOk
    samples=$samples
    sample_count=$samples.Count
    samples_span_ms=$samplesSpan
    db_stats=$sj
    note="RC.2 short stability run (10-30min target; NOT 24h, not long-term certification). Real tasks across 4 node containers/3 schedulers; periodic node/scheduler docker restart; CPU/mem samples via docker stats."
}
$soak | ConvertTo-Json -Depth 8 | Set-Content (Join-Path $RunDir "soak.json") -Encoding utf8
# merge into scale.json (short_soak + check) so finalize/verifier see it in summary.scale
$scalePath = Join-Path $RunDir "scale.json"
if (Test-Path $scalePath) {
    $sc = Get-Content $scalePath -Raw | ConvertFrom-Json
    $sc | Add-Member -NotePropertyName short_soak -NotePropertyValue $soak -Force
    $checks = @($sc.checks | Where-Object { $_.name -ne 'short_soak.workflows_valid' })
    $checks += [pscustomobject]@{ name="short_soak.workflows_valid"; pass=$allOk; detail="batches=$batchNo tasks=$($sj.succeeded)/$($sj.soak_tasks) failed=$($sj.failed) samples=$($samples.Count) span_ms=$samplesSpan restarts=$($restarts.Count) actual_ms=$actualMs (NOT 24h)" }
    $sc.checks = $checks
    $sc | Add-Member -NotePropertyName all_pass -NotePropertyValue (@($checks | Where-Object { -not $_.pass }).Count -eq 0) -Force
    $sc.finished_at = (Get-Date).ToString("o")
    $sc | ConvertTo-Json -Depth 12 | Set-Content $scalePath -Encoding utf8
}
Log "soak done all_pass=$allOk actual_ms=$actualMs batches=$batchNo samples=$($samples.Count) span_ms=$samplesSpan restarts=$($restarts.Count) tasks=$($sj.succeeded)/$($sj.soak_tasks)"
if (-not $allOk) { exit 1 }
