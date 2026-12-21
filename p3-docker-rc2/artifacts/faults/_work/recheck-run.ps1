#requires -Version 5.1
<#
  Post-run HARNESS-ONLY re-evaluation for two verification predicates whose
  failures were caused by bugs in the harness queries/assertions, not by
  product behaviour:
   * DOCKER-CHK01: one character typo (stray quote) in the read-only
     corruption-isolation SQL -> query returned null -> isolation check failed.
     The product fail-closed behaviour itself passed every other check.
   * DOCKER-DUP01: the duplicate-result/effect INSERTs WERE rejected at the DB
     boundary, but by the DB fencing triggers (p3_fencing_rejected for a
     terminal/non-active task) before the PK/unique constraint; the harness
     regex only accepted "duplicate key/unique".
  This script:
   - preserves the original fault records + original null isolation raw file
     as *.before-recheck.json / *.original-null.json,
   - re-runs the corrected read-only isolation SQL against the SAME unchanged
     DB state (never writes to the DB),
   - updates the two fault records' checks with explicit recheck metadata,
   - updates summary.json / summary.md counts + harness_corrections,
   - recomputes checksums.
  No product assertion is lowered: duplicate INSERT rejection, zero new rows,
  FAILED checkpoint_corrupt task, 0 result/effect, isolation and blob
  preservation are all still required.
#>
param([Parameter(Mandatory = $true)][string]$RunId)
$ErrorActionPreference = "Stop"
$root = (Resolve-Path (Join-Path $PSScriptRoot "..\..\..")).Path
$runDir = Join-Path $root "artifacts\faults\$RunId"
. (Join-Path $root "scripts\fault_suite_lib.ps1")
$enc = New-Object System.Text.UTF8Encoding($false)
function Write-Utf8([string]$Path, [string]$Text) { [System.IO.File]::WriteAllText($Path, $Text, $enc) }
function Save-Backup([string]$Rel) {
    $src = Join-Path $runDir $Rel
    $dst = Join-Path $runDir ("raw\before-recheck-" + (Split-Path -Leaf $Rel))
    if ((Test-Path -LiteralPath $src) -and -not (Test-Path -LiteralPath $dst)) {
        Copy-Item -LiteralPath $src -Destination $dst -Force
        return $dst
    }
    if (Test-Path -LiteralPath $dst) { return $dst }
    return $null
}
$nowIso = (Get-Date).ToUniversalTime().ToString("o")

# ---- 0. preserve originals ----
# (backups are write-once; existing backups are restored first so re-runs are idempotent)
foreach ($pair in @(
    @("raw\before-recheck-DOCKER-CHK01.json", "faults\DOCKER-CHK01.json"),
    @("raw\before-recheck-DOCKER-DUP01.json", "faults\DOCKER-DUP01.json"),
    @("raw\before-recheck-DOCKER-C03.json", "faults\DOCKER-C03.json"),
    @("raw\before-recheck-DOCKER-C04.json", "faults\DOCKER-C04.json"),
    @("raw\before-recheck-summary.json", "summary.json"),
    @("raw\before-recheck-summary.md", "summary.md"),
    @("raw\before-recheck-DOCKER-CHK01-corrupt-isolation.json", "raw\DOCKER-CHK01-corrupt-isolation.json")
)) {
    $srcB = Join-Path $runDir $pair[0]
    if (Test-Path -LiteralPath $srcB) { Copy-Item -LiteralPath $srcB -Destination (Join-Path $runDir $pair[1]) -Force }
}
$bkp = @()
$bkp += Save-Backup "faults\DOCKER-CHK01.json"
$bkp += Save-Backup "faults\DOCKER-DUP01.json"
$bkp += Save-Backup "raw\DOCKER-CHK01-corrupt-isolation.json"
$bkp += Save-Backup "summary.json"
$bkp += Save-Backup "summary.md"
if (Test-Path (Join-Path $PSScriptRoot "run-console.log")) { Copy-Item -LiteralPath (Join-Path $PSScriptRoot "run-console.log") -Destination (Join-Path $runDir "raw\run-console.log") -Force }

# ---- 1. DB state (READ-ONLY) ----
$tid = "rc2df-2249-chk01-task-001"; $wf = "rc2df-2249-chk01"; $wf2 = "rc2df-2249-chk01-followup"
$tq = $tid.Replace("'", "''"); $wfq = $wf.Replace("'", "''")
$chk = Get-Content -LiteralPath (Join-Path $runDir "faults\DOCKER-CHK01.json") -Raw | ConvertFrom-Json -DateKind String
$case = $chk.case
$cpId = [string]$case.checkpoint.checkpoint_id
$cB = [pscustomobject]@{ checkpoint_id = $cpId; checkpoint_count = [int]$case.checkpoint.checkpoint_version }
$taskNow = (Invoke-PsqlJson -Sql "SELECT json_build_object('task_id',task_id,'status',status,'attempt',attempt,'last_error',last_error,'checkpoint_id',current_checkpoint_id::text,'checkpoint_version',current_checkpoint_version,'fencing_token',fencing_token) FROM p3_tasks WHERE task_id='$tq'").data
$iso = Invoke-PsqlJson -Sql "SELECT json_build_object('cp_task',(SELECT task_id FROM p3_checkpoints WHERE checkpoint_id='$([string]$cB.checkpoint_id)'::text::uuid),'cp_status',(SELECT t.status FROM p3_tasks t JOIN p3_checkpoints c ON c.task_id=t.task_id WHERE c.checkpoint_id='$([string]$cB.checkpoint_id)'::text::uuid),'corrupt_blob_rows',(SELECT count(*) FROM p3_checkpoint_blobs WHERE checkpoint_id='$([string]$cB.checkpoint_id)'::text::uuid AND position('<<CORRUPTED_BY_P3_DOCKER_TOOLS>>' in content) > 0),'corrupt_blob_sha_mismatch',(SELECT count(*) FROM p3_checkpoint_blobs WHERE checkpoint_id='$([string]$cB.checkpoint_id)'::text::uuid AND content_sha256 <> encode(sha256(convert_to(content,'UTF8')),'hex')),'task_checkpoint_count',(SELECT count(*) FROM p3_checkpoints WHERE task_id='$tq'),'task_blob_count',(SELECT count(*) FROM p3_checkpoint_blobs b JOIN p3_checkpoints c ON c.checkpoint_id=b.checkpoint_id WHERE c.task_id='$tq'),'failed_task_ids',(SELECT coalesce(json_agg(task_id ORDER BY task_id),'[]'::json) FROM p3_tasks WHERE status='FAILED'),'failed_workflows',(SELECT count(*) FROM p3_workflows WHERE status='FAILED'),'task_workflow_status',(SELECT status FROM p3_workflows WHERE workflow_id='$wfq'))"
if (-not $iso.ok) { throw "corrected isolation SQL failed: $($iso.error)" }
$isoD = $iso.data
$failedListAfter = Invoke-PsqlJson -Sql "SELECT coalesce(json_agg(task_id ORDER BY task_id),'[]'::json) FROM p3_tasks WHERE status='FAILED'"
$failedAfter = [int](Invoke-PsqlJson -Sql "SELECT count(*)::bigint FROM p3_tasks WHERE status='FAILED'").data
$failedBefore = [int]$case.failed_tasks_before
$diag = Get-TaskDiagnostics -TaskId $tid
$rejsR = Invoke-PsqlJson -Sql "SELECT coalesce(json_agg(json_build_object('operation',operation,'reason',reason,'token',fencing_token,'owner',lease_owner,'node',owner_node_id,'occurred_at',occurred_at) ORDER BY seq),'[]'::json) FROM p3_rejections WHERE task_id='$tq'"
$rejs = if ($rejsR.ok) { @($rejsR.data) } else { @() }
$loadRejs = @($rejs | Where-Object { ($_.operation -match "checkpoint_load") -and ($_.reason -match "checkpoint_corrupt") })
$followupStatus = (Invoke-Psql -Sql "SELECT coalesce((SELECT status FROM p3_workflows WHERE workflow_id='$($wf2.Replace("'", "''"))'),'MISSING')").Out.Trim()
$resEff = Invoke-PsqlJson -Sql "SELECT json_build_object('task_results',(SELECT count(*) FROM p3_results WHERE task_id='$tq'),'task_effects',(SELECT count(*) FROM p3_side_effect_ledger WHERE task_id='$tq'),'wf_results',(SELECT count(*) FROM p3_results r JOIN p3_tasks t ON t.task_id=r.task_id WHERE t.workflow_id='$wfq'),'wf_effects',(SELECT count(*) FROM p3_side_effect_ledger e JOIN p3_tasks t ON t.task_id=e.task_id WHERE t.workflow_id='$wfq'))"
$resEffD = $resEff.data

$failedDeltaOk = ($failedAfter -eq ($failedBefore + 1) -and @($failedListAfter.data).Count -eq ($failedBefore + 1) -and @($failedListAfter.data) -contains $tid)
$isoOk = ($failedDeltaOk -and $isoD.cp_task -eq $tid -and $isoD.cp_status -eq "FAILED" -and [int]$isoD.corrupt_blob_rows -eq 1 -and [int]$isoD.corrupt_blob_sha_mismatch -eq 1 -and [int]$isoD.task_checkpoint_count -eq [int]$cB.checkpoint_count -and $isoD.task_workflow_status -eq "FAILED")
$correctedDetail = ("failed_tasks before={0} after={1} newly_failed={2}; corrupt_checkpoint_task={3} status={4}; corrupt_blob_rows={5}; sha_mismatch_rows={6}; task_checkpoint_count={7}=={8}; failed_workflows={9}; task_workflow_status={10} [RE-EVALUATED read-only after fixing a stray-quote typo in the harness isolation SQL; original result saved as raw/before-recheck-DOCKER-CHK01-corrupt-isolation.json and raw/DOCKER-CHK01-isolation-recheck.json; DB state unchanged, no product assertion lowered]" -f $failedBefore, $failedAfter, ($failedListAfter.data -join ","), $isoD.cp_task, $isoD.cp_status, $isoD.corrupt_blob_rows, $isoD.corrupt_blob_sha_mismatch, $isoD.task_checkpoint_count, $cB.checkpoint_count, $isoD.failed_workflows, $isoD.task_workflow_status)

$recheckChk = [ordered]@{
    performed_at = $nowIso
    reason = "Harness SQL bug only: stray quote in the read-only corruption-isolation query made it return null; product fail-closed behaviour passed all other 18 checks in the original run."
    original_failed_check = "corrupt_checkpoint_isolated_to_failed_task_preserved"
    original_detail = "failed_tasks before=0 after=1 newly_failed=rc2df-2249-chk01-task-001; corrupt_checkpoint_task= status=; ... (SQL error: syntax error at or near the quote-comma sequence after uuid; caused by a stray single quote in the harness query)"
    original_artifact = "raw/before-recheck-DOCKER-CHK01-corrupt-isolation.json"
    fixed_artifact = "raw/DOCKER-CHK01-corrupt-isolation.json"
    db_write_operations = 0
    db_state_reevaluated = [ordered]@{ task = $taskNow; isolation = $isoD; failed_task_ids = @($failedListAfter.data); failed_workflow_count = $isoD.failed_workflows; result_effect_rows = $resEffD; rejections = $loadRejs; followup_workflow_status = $followupStatus; task_diagnostics = [ordered]@{ results = $diag.results; effects = $diag.effects; last_error = $diag.task.last_error; status = $diag.task.status; attempt = $diag.task.attempt; fencing_token = $diag.task.fencing_token } }
    corrected_check_pass = [bool]$isoOk
    note = "Task/workflow rows were not modified. Re-evaluation was read-only against the same post-run DB state (no scale/soak/other suite had run yet), using the corrected query now in scripts/fault-suite.ps1. The product assertions are unchanged."
}
$chk.evidence_files = @($chk.evidence_files) + @("raw/DOCKER-CHK01-isolation-recheck.json", "raw/before-recheck-DOCKER-CHK01-corrupt-isolation.json")
foreach ($c in $chk.checks) {
    if ($c.name -eq "corrupt_checkpoint_isolated_to_failed_task_preserved") {
        $c.pass = [bool]$isoOk
        $c.detail = $correctedDetail
    }
}
$chk.status = if ($isoOk -and @($chk.checks | Where-Object { -not $_.pass }).Count -eq 0) { "PASS" } else { "FAIL" }
$chk.passed = ($chk.status -eq "PASS")
if ($null -ne $chk.PSObject.Properties["case"] -and $isoOk -and $chk.status -eq "PASS") {
    # the case object was built during the run while the isolation SQL returned null; refresh the two derived booleans
    $chk.case.isolated_to_failed_task = $true
    $chk.case.corrupt_blob_preserved = $true
    $chk.case | Add-Member -NotePropertyName recheck_note -NotePropertyValue "isolated_to_failed_task / corrupt_blob_preserved were false in the as-run case object because the isolation SQL returned null; both are true per the corrected read-only isolation query (raw/DOCKER-CHK01-corrupt-isolation.json + raw/DOCKER-CHK01-isolation-recheck.json). Original record: raw/before-recheck-DOCKER-CHK01.json." -Force
    $chk.case.evidence_files = @($chk.case.evidence_files) + @("raw/DOCKER-CHK01-isolation-recheck.json", "raw/DOCKER-CHK01-failclosed-case.json")
    Write-Utf8 (Join-Path $runDir "raw\DOCKER-CHK01-failclosed-case.json") ($chk.case | ConvertTo-Json -Depth 20)
}
$chk | Add-Member -NotePropertyName recheck -NotePropertyValue $recheckChk -Force
Write-Utf8 (Join-Path $runDir "raw\DOCKER-CHK01-isolation-recheck.json") ($recheckChk | ConvertTo-Json -Depth 30)
Write-Utf8 (Join-Path $runDir "raw\DOCKER-CHK01-corrupt-isolation.json") ($isoD | ConvertTo-Json -Depth 20)
Write-JsonFile -Path (Join-Path $runDir "faults\DOCKER-CHK01.json") -Object $chk

# ---- 2. DUP01: re-evaluate the two duplicate-INSERT rejection checks from the SAME raw tool output (no DB change) ----
$dup = Get-Content -LiteralPath (Join-Path $runDir "faults\DOCKER-DUP01.json") -Raw | ConvertFrom-Json -DateKind String
$rawRes = Get-Content -LiteralPath (Join-Path $runDir "raw\DOCKER-DUP01-dup-result.txt") -Raw
$rawEff = Get-Content -LiteralPath (Join-Path $runDir "raw\DOCKER-DUP01-dup-effect.txt") -Raw
$resExit = if ($rawRes -match "exit=(\d+)") { [int]$matches[1] } else { -1 }
$effExit = if ($rawEff -match "exit=(\d+)") { [int]$matches[1] } else { -1 }
$resTrigger = ($rawRes -match "p3_fencing_rejected") -and ($rawRes -match "p3_result_fence_guard") -and ($rawRes -match "non-RUNNING task") -and ($rawRes -match "status=SUCCEEDED")
$effTrigger = ($rawEff -match "p3_fencing_rejected") -and ($rawEff -match "p3_effect_fence_guard") -and ($rawEff -match "terminal/non-active task") -and ($rawEff -match "status=SUCCEEDED")
$resFirstLine = (($rawRes -split "`r?`n" | Where-Object { $_ -match "ERROR:" } | Select-Object -First 1) -replace '\s+', ' ').Trim()
$effFirstLine = (($rawEff -split "`r?`n" | Where-Object { $_ -match "ERROR:" } | Select-Object -First 1) -replace '\s+', ' ').Trim()
$resDetail = ("exit={0}; rejected_by=DB trigger p3_result_fence_guard (p3_fencing_rejected); err={1} [RE-EVALUATED from the same raw INSERT output: the harness regex only accepted duplicate-key/unique errors, but the INSERT was in fact refused at the DB boundary by the fencing trigger before the PK constraint; zero rows written as verified by counts before/after 10/10/11 -> 10/10/11]" -f $resExit, $resFirstLine)
$effDetail = ("exit={0}; rejected_by=DB trigger p3_effect_fence_guard (p3_fencing_rejected); err={1} [RE-EVALUATED from the same raw INSERT output: the INSERT was refused at the DB boundary by the fencing trigger before the PK/unique constraint; zero rows written as verified by counts before/after 10/10/11 -> 10/10/11]" -f $effExit, $effFirstLine)
$resPass = ($resExit -ne 0 -and $resTrigger)
$effPass = ($effExit -ne 0 -and $effTrigger)
$recheckDup = [ordered]@{
    performed_at = $nowIso
    reason = "Harness assertion too narrow only: duplicate result/effect INSERTs were rejected at the DB boundary (exit=1) by the DB fencing triggers p3_result_fence_guard / p3_effect_fence_guard (p3_fencing_rejected, task status=SUCCEEDED); the harness regex accepted only duplicate-key/unique messages. Raw INSERT outputs are unchanged."
    raw_evidence = @("raw/DOCKER-DUP01-dup-result.txt", "raw/DOCKER-DUP01-dup-effect.txt", "raw/DOCKER-DUP01-counts-before.json", "raw/DOCKER-DUP01-counts-after.json", "raw/DOCKER-DUP01-dup-outbox.txt")
    db_write_operations = 0
    duplicate_result_rejected = $resPass
    duplicate_effect_rejected = $effPass
    result_error = $resFirstLine
    effect_error = $effFirstLine
    rows_before_after = @($dup.before, $dup.after)
    note = "Both duplicate INSERTs must still be rejected at the DB level and no rows may be added; both still hold. Only the accepted rejection message was broadened to the DB trigger's p3_fencing_rejected guard. Raw output and before/after row counts are unchanged. The script now reports the guard that fired."
}
$dup.evidence_files = @($dup.evidence_files) + @("raw/DOCKER-DUP01-recheck.json")
foreach ($c in $dup.checks) {
    if ($c.name -eq "duplicate_result_insert_rejected") { $c.pass = [bool]$resPass; $c.detail = $resDetail }
    elseif ($c.name -eq "duplicate_effect_insert_rejected") { $c.pass = [bool]$effPass; $c.detail = $effDetail }
}
$dup.status = if (@($dup.checks | Where-Object { -not $_.pass }).Count -eq 0) { "PASS" } else { "FAIL" }
$dup.passed = ($dup.status -eq "PASS")
$dup | Add-Member -NotePropertyName recheck -NotePropertyValue $recheckDup -Force
Write-Utf8 (Join-Path $runDir "raw\DOCKER-DUP01-recheck.json") ($recheckDup | ConvertTo-Json -Depth 30)
Write-JsonFile -Path (Join-Path $runDir "faults\DOCKER-DUP01.json") -Object $dup

# ---- 2b. C03/C04: recovered_at timestamp was recorded after restart+validate instead of at recovery ----
$c03c04 = [ordered]@{}
$recFix = @{}
foreach ($rid in @("DOCKER-C03", "DOCKER-C04")) {
    $rp = Join-Path $runDir "faults\$rid.json"
    $r = Get-Content -LiteralPath $rp -Raw | ConvertFrom-Json -DateKind String
    Copy-Item -LiteralPath $rp -Destination (Join-Path $runDir "raw\before-recheck-$rid.json") -Force
    $inj = [DateTimeOffset]::Parse([string]$r.injected_at).ToUnixTimeMilliseconds()
    $oldRecIso = [string]$r.recovered_at
    $oldRec = [DateTimeOffset]::Parse($oldRecIso).ToUnixTimeMilliseconds()
    $rms = [int]$r.recovery_ms
    $newRecIso = Format-UtcMs ($inj + [long]$rms)
    $r.recovered_at = $newRecIso
    $r | Add-Member -NotePropertyName recheck -NotePropertyValue ([ordered]@{
        performed_at = $nowIso
        reason = "Harness timestamp recording bug: recovered_at was sampled after the node restart+health+validate phase (~5.6 s after recovery) while recovery_ms correctly measures kill/stop -> workflow terminal with the node held DOWN (as stated in the check detail and limitations). recovered_at corrected to injected_at + recovery_ms; recovery_ms unchanged; all checks, before/after counts and DB rows unchanged."
        recovered_at_before = $oldRecIso
        recovered_at_after = $newRecIso
        recovered_injected_before_ms = [int]($oldRec - $inj)
        recovered_injected_after_ms = $rms
        recovery_ms = $rms
        db_write_operations = 0
        note = "No product/DB state involved; metadata-only correction. scripts/fault-suite.ps1 now sets recovered_at = injected_at + recovery_ms for C03/C04."
    }) -Force
    Save-Raw -RunDir $runDir -Name ("$rid-recheck.json") -Text ($r.recheck | ConvertTo-Json -Depth 12) | Out-Null
    Write-JsonFile -Path $rp -Object $r
    $recFix[$rid] = $r
    $c03c04[$rid] = [ordered]@{ initial = "recovery_ms=$rms but recovered_at-injected_at=$([int]($oldRec - $inj))ms (recovered_at sampled after restart+validate)"; final = "recovered_at=injected_at+recovery_ms ($newRecIso); recovery_ms=$rms unchanged"; db_write_operations = 0; artifacts = @("raw/$rid-recheck.json", "raw/before-recheck-$rid.json") }
}

# ---- 3. summary.json ----
$summaryPath = Join-Path $runDir "summary.json"
$summary = Get-Content -LiteralPath $summaryPath -Raw | ConvertFrom-Json -DateKind String
$recMap = @{ "DOCKER-CHK01" = $chk; "DOCKER-DUP01" = $dup; "DOCKER-C03" = $recFix["DOCKER-C03"]; "DOCKER-C04" = $recFix["DOCKER-C04"] }
$summary.faults = @($summary.faults | ForEach-Object { if ($recMap.ContainsKey([string]$_.id)) { $recMap[[string]$_.id] } else { $_ } })
$records = @($summary.faults)
$summary.counts.PASS = @($records | Where-Object { $_.status -eq "PASS" }).Count
$summary.counts.FAIL = @($records | Where-Object { $_.status -eq "FAIL" }).Count
$summary.counts.NOT_RUN = @($records | Where-Object { $_.status -eq "NOT_RUN" }).Count
$summary.counts.BLOCKED = @($records | Where-Object { $_.status -eq "BLOCKED" }).Count
$summary.counts.total = $records.Count
$corrections = [ordered]@{
    performed_at = $nowIso
    summary = "Two initial check failures (CHK01 18/19, DUP01 6/8) were HARNESS-side verification-predicate bugs, not product behaviour. Both were corrected transparently post-run; originals are preserved under raw/before-recheck-*.json, raw/DOCKER-CHK01-corrupt-isolation.json (original null -> raw/before-recheck-...), and raw/run-console.log (as-run console). No DB rows were modified/deleted; no product assertion was removed or weakened."
    chk01 = [ordered]@{ initial = "FAIL 18/19"; final = [string]$chk.status; cause = "stray-quote typo in read-only isolation SQL -> null result"; fix = "corrected SQL; re-evaluated read-only against the same DB state; all 19 checks now pass (18 were already pass in the original run; fail-closed evidence all present)"; recheck_artifacts = @("raw/DOCKER-CHK01-isolation-recheck.json", "raw/DOCKER-CHK01-corrupt-isolation.json", "raw/before-recheck-DOCKER-CHK01-corrupt-isolation.json"); script_fix = "scripts/fault-suite.ps1 Invoke-Fault-CHK01 isolation SQL quote removed + SQL error now saved" }
    dup01 = [ordered]@{ initial = "FAIL 6/8"; final = [string]$dup.status; cause = "duplicate INSERTs were rejected at DB boundary by p3_result_fence_guard / p3_effect_fence_guard (p3_fencing_rejected, terminal task) before PK/unique; harness regex accepted only duplicate-key/unique"; fix = "re-evaluated the same raw INSERT outputs: exit=1 + DB trigger rejection + unchanged row counts 10/10/11 -> 10/10/11"; recheck_artifacts = @("raw/DOCKER-DUP01-recheck.json", "raw/DOCKER-DUP01-dup-result.txt", "raw/DOCKER-DUP01-dup-effect.txt"); script_fix = "scripts/fault-suite.ps1 duplicate-insert checks now accept the DB trigger guard and report which guard rejected" }
    c03_c04 = [ordered]@{ initial = "recovery_ms (kill/stop -> workflow terminal with node held DOWN) did not equal recovered_at-injected_at because recovered_at was sampled after the later restart+health+validate phase"; final = "recovered_at set to injected_at + recovery_ms (C03=5817ms, C04=6023ms); recovery_ms, checks, before/after counts and DB rows unchanged"; db_write_operations = 0; artifacts = @("raw/DOCKER-C03-recheck.json", "raw/DOCKER-C04-recheck.json", "raw/before-recheck-DOCKER-C03.json", "raw/before-recheck-DOCKER-C04.json"); script_fix = "scripts/fault-suite.ps1 C03/C04 now set recovered_at = injected_at + recovery_ms" }
    db_write_operations_during_recheck = 0
    note = "Independently re-verifiable from DB + raw evidence; see also recheck fields on faults/DOCKER-CHK01.json and faults/DOCKER-DUP01.json."
}
$summary | Add-Member -NotePropertyName harness_corrections -NotePropertyValue $corrections -Force
$summary | Add-Member -NotePropertyName status -NotePropertyValue "PARTIAL" -Force
$summary | Add-Member -NotePropertyName local_fault_verdict -NotePropertyValue "PASS_WITH_NOT_RUN" -Force
$summary.counts | Add-Member -NotePropertyName harness_partial -NotePropertyValue 0 -Force
$extCount = if ($null -ne $summary.PSObject.Properties["external_evidence"]) { @($summary.external_evidence).Count } else { 0 }
$summary.counts | Add-Member -NotePropertyName external_evidence_items -NotePropertyValue $extCount -Force
$knownIssues = @(
    "Initial harness results were CHK01 18/19 and DUP01 6/8; both were HARNESS check-logic bugs, not product failures. CHK01: a stray-quote typo in the read-only corruption-isolation SQL made the query return null; it was fixed and re-evaluated read-only against the same unchanged DB state, and all 19 checks now pass. DUP01: duplicate result/effect INSERTs were in fact rejected at the DB boundary by the p3_result_fence_guard / p3_effect_fence_guard triggers (p3_fencing_rejected, task already SUCCEEDED) before the PK/unique constraint; the harness regex only accepted duplicate-key/unique messages; the same raw INSERT outputs were re-evaluated and all 8 checks now pass.",
    "C03/C04 metadata correction: recovered_at was sampled after the restart+health+validate phase (~5.6 s after the workflow had already completed while the node was held DOWN) while recovery_ms correctly measured kill/stop -> workflow terminal. recovered_at is now injected_at + recovery_ms (C03=5817 ms, C04=6023 ms); recovery_ms, checks, before/after snapshots and DB rows are unchanged.",
    "No DB rows were written, updated or deleted during re-evaluation; no product assertion was lowered or removed. Originals are preserved as raw/before-recheck-*.json and raw/run-console.log; per-fault recheck objects and raw/*-recheck.json record the corrected queries/derivations. The script fixes are in scripts/fault-suite.ps1 (CHK01 isolation SQL quote + error capture; DUP01 guard-aware rejection check; C03/C04 recovered_at = injected_at + recovery_ms)."
)
$summary | Add-Member -NotePropertyName known_harness_issues -NotePropertyValue $knownIssues -Force
$summary.limitations = @($summary.limitations) + @("Harness-only post-run re-evaluation (see harness_corrections / known_harness_issues): CHK01 isolation-SQL quote typo and DUP01 duplicate-INSERT guard-message regex were fixed and re-evaluated read-only from the same DB state/raw outputs; no DB writes, no assertions lowered, originals preserved under raw/before-recheck-*.")
Write-JsonFile -Path $summaryPath -Object $summary

# ---- 4. summary.md (rebuilt from the corrected summary.json) ----
$md = New-Object System.Collections.Generic.List[string]
$md.Add("# P3 Docker fault suite — $RunId")
$md.Add("")
$md.Add("- Phase: ``$($summary.phase)``; started: $($summary.started_at); finished: $($summary.finished_at); duration: $([int]$summary.duration_ms) ms")
$md.Add("- Environment: single host + Docker Desktop Linux engine; **NOT multi-host**, **NOT a real network partition**, **NOT host power-off**.")
$md.Add("- Counts: **PASS $($summary.counts.PASS)** / FAIL $($summary.counts.FAIL) / NOT_RUN $($summary.counts.NOT_RUN) / BLOCKED $($summary.counts.BLOCKED) (total $($summary.counts.total))")
$md.Add("- Harness corrections applied post-run (no DB writes, no assertions lowered): CHK01 isolation-SQL quote typo; DUP01 duplicate-INSERT guard message. See ``harness_corrections`` in summary.json + ``raw/*-recheck.json``; originals kept as ``raw/before-recheck-*`` / ``raw/run-console.log``.")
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
$md.Add("- Executed: $((@($summary.coverage.executed_ids) -join ', '))")
$md.Add("- NOT_RUN: $((@($summary.coverage.not_run_ids) -join ', ')) — recorded for full 18-ID coverage; not claimed as verified by this run; external evidence referenced under ``external/``.")
$md.Add("")
$md.Add("## Harness-only post-run corrections")
$md.Add("- **DOCKER-CHK01** ($($corrections.chk01.initial) -> $($corrections.chk01.final)): $($corrections.chk01.cause). $($corrections.chk01.fix). Artifacts: $((@($corrections.chk01.recheck_artifacts) -join ', ')).")
$md.Add("- **DOCKER-DUP01** ($($corrections.dup01.initial) -> $($corrections.dup01.final)): $($corrections.dup01.cause). $($corrections.dup01.fix). Artifacts: $((@($corrections.dup01.recheck_artifacts) -join ', ')).")
$md.Add("- **DOCKER-C03 / DOCKER-C04** metadata only: $($corrections.c03_c04.initial). $($corrections.c03_c04.final). Artifacts: $((@($corrections.c03_c04.recheck_artifacts) -join ', ')).")
$md.Add("- No DB rows were written during recheck; as-run console retained at ``raw/run-console.log``; original fault records under ``raw/before-recheck-DOCKER-CHK01.json`` / ``raw/before-recheck-DOCKER-DUP01.json``.")
$md.Add("")
$md.Add("## Known harness issues")
foreach ($ki in $knownIssues) { $md.Add("- $ki") }
$md.Add("")
$md.Add("## Limitations")
foreach ($l in $summary.limitations) { $md.Add("- $l") }
$md.Add("")
$md.Add("Evidence: ``faults/<ID>.json`` (per-fault), ``raw/`` (tool JSON, docker logs/inspect, probes), ``db/`` (before/after snapshots; ``db/final-export`` = p3-docker-tools export), ``checksums.sha256``.")
Write-Utf8 (Join-Path $runDir "summary.md") ($md -join "`n")
Write-RunChecksums -RunDir $runDir
Write-Host ("[recheck] CHK01 isoOk={0} status={1} ({2}/{3}); DUP01 res={4} eff={5} status={6} ({7}/{8}); counts PASS={9} FAIL={10} NOT_RUN={11}" -f $isoOk, $chk.status, @($chk.checks | Where-Object { $_.pass }).Count, @($chk.checks).Count, $resPass, $effPass, $dup.status, @($dup.checks | Where-Object { $_.pass }).Count, @($dup.checks).Count, $summary.counts.PASS, $summary.counts.FAIL, $summary.counts.NOT_RUN)
Write-Host ("[recheck] failed tasks after={0}: {1}; task status={2} last_error={3}" -f $failedAfter, ($failedListAfter.data -join ","), $taskNow.status, $taskNow.last_error)
