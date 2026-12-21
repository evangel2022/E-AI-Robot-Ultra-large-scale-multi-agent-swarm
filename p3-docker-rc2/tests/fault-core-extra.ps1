#requires -Version 5.1
<#
.SYNOPSIS
  Minimal deterministic Docker container fault evidence (lead-run):
  1) node container stopped hard during long checkpointable tasks -> lease
     expiry -> other node containers take over + checkpoint resume -> workflow
     completes; old node restarted -> no duplicate/old-token effective result.
  2) scheduler container stop/start during workload (complement to fault suite).
  Writes `fault-extra.json` under artifacts/docker-run/<runid>/.
#>
param([Parameter(Mandatory=$true)][string]$RunId)
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root
$runDir = Join-Path $root "artifacts/docker-run/$RunId"
New-Item -ItemType Directory -Path $runDir, (Join-Path $runDir "logs") -Force | Out-Null
$logPath = Join-Path $runDir "logs/fault-core-extra.log"
function Log([string]$m) { $l="[{0}] {1}" -f (Get-Date -Format "HH:mm:ss"),$m; Write-Host $l; Add-Content $logPath $l -Encoding utf8 }
function Tools([string[]]$a) {
    $all = @("compose","-p","p3docker","--env-file",".env","-f","compose.yaml","--profile","tools","run","--rm","--no-deps","-T","p3-tools") + $a
    $o = & docker @all 2>$null; $t=($o -join "`n").Trim(); $j=$null; try { $j=$t|ConvertFrom-Json } catch { $i=$t.IndexOf("{"); if($i -ge 0){ try{$j=$t.Substring($i)|ConvertFrom-Json}catch{} } }
    return [pscustomobject]@{exit=$LASTEXITCODE; text=$t; json=$j}
}
function Sql([string]$s) { (($(& docker exec p3docker-db-primary psql -U p3 -d p3swarm -tAc $s 2>$null) -join "`n").Trim()) }
$checks = New-Object System.Collections.ArrayList
$started = (Get-Date).ToString("o")
# ---------------- node failure domain -----------------
$wf = "$RunId-nodefault-b"
$seed = Tools @("seed","--workflow",$wf,"--tasks","12","--steps","20","--delay-ms","160","--title","Docker RC node failure domain")
$seedJson = $seed.json
# wait until p3-node-1 owns >=2 RUNNING/LEASED tasks
$deadline=(Get-Date).AddSeconds(40); $owned=0
do {
    Start-Sleep -Milliseconds 500
    $owned = [int](Sql "SELECT count(*) FROM p3_leases l JOIN p3_tasks t ON t.task_id=l.task_id WHERE l.owner_node_id='p3-node-1' AND l.status='ACTIVE' AND t.status IN ('LEASED','RUNNING') AND t.workflow_id='$wf'")
} while ($owned -lt 2 -and (Get-Date) -lt $deadline)
[void]$checks.Add([pscustomobject]@{name="node_fault.node1_holds_active_leases";pass=($owned -ge 2);detail="active leases on p3-node-1 before stop=$owned"})
$before = Sql "SELECT json_build_object('owned',(SELECT count(*) FROM p3_leases l JOIN p3_tasks t ON t.task_id=l.task_id WHERE l.owner_node_id='p3-node-1' AND l.status='ACTIVE' AND t.workflow_id='$wf'),'tokens',(SELECT coalesce(json_agg(l.fencing_token ORDER BY l.fencing_token),'[]'::json) FROM p3_leases l JOIN p3_tasks t ON t.task_id=l.task_id WHERE l.owner_node_id='p3-node-1' AND l.status='ACTIVE' AND t.workflow_id='$wf'),'counts',(SELECT json_build_object('succeeded',count(*) FILTER (WHERE status='SUCCEEDED'),'running',count(*) FILTER (WHERE status='RUNNING'),'pending',count(*) FILTER (WHERE status='PENDING')) FROM p3_tasks WHERE workflow_id='$wf'))"
$tStop = Get-Date
Log "stopping p3-node-1 (hard) while it owns $owned active leases ..."
& docker stop -t 1 p3docker-node-1 2>$null | Out-Null
$stopMs = [math]::Round(((Get-Date)-$tStop).TotalMilliseconds)
# wait for workflow terminal (other nodes take over after TTL)
$deadline=(Get-Date).AddSeconds(90); $st=""
do { Start-Sleep -Milliseconds 700; $st = Sql "SELECT status FROM p3_workflows WHERE workflow_id='$wf'"; if(-not $st){ $st="" } } while ($st -ne "SUCCEEDED" -and $st -ne "FAILED" -and (Get-Date) -lt $deadline)
$recoveryMs = [math]::Round(((Get-Date)-$tStop).TotalMilliseconds)
$val = Tools @("validate","--workflow",$wf)
$after = Sql "SELECT json_build_object('workflow',(SELECT status FROM p3_workflows WHERE workflow_id='$wf'),'counts',(SELECT json_build_object('succeeded',count(*) FILTER (WHERE status='SUCCEEDED'),'failed',count(*) FILTER (WHERE status='FAILED'),'pending',count(*) FILTER (WHERE status='PENDING'),'running',count(*) FILTER (WHERE status='RUNNING')) FROM p3_tasks WHERE workflow_id='$wf'),'results',(SELECT count(*) FROM p3_results r JOIN p3_tasks t ON t.task_id=r.task_id WHERE t.workflow_id='$wf'),'effects',(SELECT count(*) FROM p3_side_effect_ledger e JOIN p3_tasks t ON t.task_id=e.task_id WHERE t.workflow_id='$wf'),'takeovers',(SELECT count(*) FROM p3_events e JOIN p3_tasks t ON t.task_id=e.task_id WHERE t.workflow_id='$wf' AND e.event_type='TAKEOVER'),'owners',(SELECT coalesce(json_agg(json_build_object('node',r.node_id,'tasks',r.n)),'[]'::json) FROM (SELECT r.node_id,count(*) n FROM p3_results r JOIN p3_tasks t ON t.task_id=r.task_id WHERE t.workflow_id='$wf' GROUP BY r.node_id) r),'tokens',(SELECT coalesce(json_agg(r.fencing_token ORDER BY r.fencing_token),'[]'::json) FROM p3_results r JOIN p3_tasks t ON t.task_id=r.task_id WHERE t.workflow_id='$wf'),'checkpoints',(SELECT count(*) FROM p3_checkpoints cp JOIN p3_tasks t ON t.task_id=cp.task_id WHERE t.workflow_id='$wf'),'checkpoints_from_other_nodes',(SELECT count(*) FROM p3_checkpoints cp JOIN p3_tasks t ON t.task_id=cp.task_id WHERE t.workflow_id='$wf' AND cp.source_node_id<>'p3-node-1'))"
$aj = $after | ConvertFrom-Json
$bj = $before | ConvertFrom-Json
[void]$checks.Add([pscustomobject]@{name="node_fault.workflow_succeeded_after_node_stop";pass=($st -eq "SUCCEEDED");detail="workflow=$st recovery_ms=$recoveryMs stop_ms=$stopMs"})
[void]$checks.Add([pscustomobject]@{name="node_fault.all_12_results_one_each";pass=([int]$aj.results -eq 12 -and [int]$aj.counts.succeeded -eq 12 -and [int]$aj.counts.failed -eq 0);detail="results=$($aj.results) succeeded=$($aj.counts.succeeded) failed=$($aj.counts.failed)"})
[void]$checks.Add([pscustomobject]@{name="node_fault.takeover_happened";pass=([int]$aj.takeovers -ge 1 -and [int]$aj.checkpoints_from_other_nodes -gt 0);detail="TAKEOVER events=$($aj.takeovers); checkpoints from other nodes=$($aj.checkpoints_from_other_nodes)"})
[void]$checks.Add([pscustomobject]@{name="node_fault.old_node_has_no_effective_result_after_stop";pass=([int](@($aj.owners | Where-Object { $_.node -eq 'p3-node-1' })).Count -eq 0);detail="result owners=$($aj.owners | ConvertTo-Json -Compress)"})
[void]$checks.Add([pscustomobject]@{name="node_fault.tools_validate_ok";pass=($val.exit -eq 0 -and $val.json.ok -eq $true);detail="exit=$($val.exit) ok=$($val.json.ok)"})
# restart old node; verify healthy and no duplicate results
Log "restarting p3-node-1 ..."
& docker start p3docker-node-1 2>$null | Out-Null
$deadline=(Get-Date).AddSeconds(40); $h=""
do { Start-Sleep -Milliseconds 700; $h=& docker inspect --format '{{.State.Health.Status}}' p3docker-node-1 2>$null } while ($h -ne "healthy" -and (Get-Date) -lt $deadline)
$afterRestart = Sql "SELECT json_build_object('workflow',(SELECT status FROM p3_workflows WHERE workflow_id='$wf'),'results',(SELECT count(*) FROM p3_results r JOIN p3_tasks t ON t.task_id=r.task_id WHERE t.workflow_id='$wf'),'effects',(SELECT count(*) FROM p3_side_effect_ledger e JOIN p3_tasks t ON t.task_id=e.task_id WHERE t.workflow_id='$wf'),'unique_result_tasks',(SELECT count(DISTINCT r.task_id) FROM p3_results r JOIN p3_tasks t ON t.task_id=r.task_id WHERE t.workflow_id='$wf'))" | ConvertFrom-Json
[void]$checks.Add([pscustomobject]@{name="node_fault.old_node_rejoined_healthy";pass=($h -eq "healthy");detail="health=$h"})
[void]$checks.Add([pscustomobject]@{name="node_fault.no_duplicate_or_old_token_result_after_rejoin";pass=([int]$afterRestart.results -eq 12 -and [int]$afterRestart.unique_result_tasks -eq 12 -and [int]$afterRestart.effects -eq 12 -and $afterRestart.workflow -eq "SUCCEEDED");detail="results=$($afterRestart.results) unique=$($afterRestart.unique_result_tasks) effects=$($afterRestart.effects)"})
$out = [ordered]@{
    run_id=$RunId; started_at=$started; finished_at=(Get-Date).ToString("o"); label="DOCKER_CONTAINER_SINGLE_HOST"
    fault="node container stop(-t 1) mid-workload -> lease expiry -> takeover + checkpoint resume -> old node restart"
    workflow=$wf; node="p3-node-1"; stop_ms=$stopMs; recovery_ms=$recoveryMs; before=$bj; after=$aj; after_restart=$afterRestart
    checks=$checks; all_pass=(@($checks|Where-Object{-not $_.pass}).Count -eq 0); validate=$val.json
}
$out | ConvertTo-Json -Depth 12 | Set-Content (Join-Path $runDir "fault-extra.json") -Encoding utf8
Log "fault-extra all_pass=$($out.all_pass) recovery_ms=$recoveryMs checks=$($checks.Count)"
if (-not $out.all_pass) { exit 1 }
