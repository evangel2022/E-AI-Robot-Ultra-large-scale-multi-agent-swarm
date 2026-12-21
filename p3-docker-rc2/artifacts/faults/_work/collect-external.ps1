#requires -Version 5.1
<#
  Collect external RC.2 evidence references into <runDir>/external/ and fold a
  READ-ONLY, verifier-shaped summary into the fault suite's summary.json / summary.md.
  External evidence is NEVER merged into the fault run's PASS counts.
  Run AFTER the lead's core / fault-extra / scale+soak / pg-nats labs / backup-restore / security artifacts exist.
#>
param(
    [Parameter(Mandatory = $true)][string]$RunId,
    [string[]]$LabDirs = @()
)
$ErrorActionPreference = "Stop"
$root = (Resolve-Path (Join-Path $PSScriptRoot "..\..\..")).Path
$workspace = (Resolve-Path (Join-Path $root "..")).Path
$runDir = Join-Path $root "artifacts\faults\$RunId"
$extDir = Join-Path $runDir "external"
$dockerRunDir = Join-Path $root "artifacts\docker-run\$RunId"
$rc1RunDir = Join-Path $workspace "p3-docker\artifacts\faults\p3docker-rc-20261220-192940"
if (-not (Test-Path $runDir)) { throw "fault run dir missing: $runDir" }
New-Item -ItemType Directory -Path $extDir -Force | Out-Null
$enc = New-Object System.Text.UTF8Encoding($false)
function Write-Utf8([string]$Path, [string]$Text) { [System.IO.File]::WriteAllText($Path, $Text, $enc) }
function Read-Json([string]$Path) { return (Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json -DateKind String) }
function Sha256([string]$Path) { if (Test-Path -LiteralPath $Path) { return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant() } return $null }
function Copy-Into([string]$Src, [string]$Sub, [string]$Name = "") {
    if (-not (Test-Path -LiteralPath $Src)) { return $null }
    $dstDir = Join-Path $extDir $Sub
    New-Item -ItemType Directory -Path $dstDir -Force | Out-Null
    if (-not $Name) { $Name = Split-Path -Leaf $Src }
    $dst = Join-Path $dstDir $Name
    Copy-Item -LiteralPath $Src -Destination $dst -Force
    return [ordered]@{ source = $Src; copy = "external/$Sub/$Name"; sha256 = (Sha256 $dst) }
}
function Get-CheckInfo($obj) {
    <# Best-effort extraction of checks passed/total + all-pass from a JSON summary object. #>
    $info = [ordered]@{ has_checks = $false; passed = $null; total = $null; all_pass = $null; derived_from = "" }
    foreach ($k in @("all_pass", "ok", "passed", "success")) {
        if ($null -ne $obj.PSObject.Properties[$k] -and $obj.$k -is [bool]) { $info.all_pass = [bool]$obj.$k; break }
    }
    if ($null -ne $obj.PSObject.Properties["checks"] -and @($obj.checks).Count -gt 0) {
        $cs = @($obj.checks)
        $info.has_checks = $true
        $info.total = $cs.Count
        $info.passed = @($cs | Where-Object { $_.pass -eq $true -or $_.ok -eq $true }).Count
        if ($null -eq $info.all_pass) { $info.all_pass = ($info.passed -eq $info.total) }
        $info.derived_from = "checks[]"
        return $info
    }
    # heuristic for lab/backup summaries without a checks[] array: count section .result == PASS and safety booleans
    $p = 0; $t = 0; $names = @()
    foreach ($prop in $obj.PSObject.Properties) {
        $v = $prop.Value
        if ($null -eq $v -or $v -is [string] -or $v -is [ValueType] -or $v -is [array]) { continue }
        if ($null -ne $v.PSObject.Properties["result"]) {
            $t++; $r = [string]$v.result
            if ($r -match '^PASS') { $p++ }
            $names += "$($prop.Name)=$r"
        }
        if ($null -ne $v.PSObject.Properties["safety_checks"]) {
            foreach ($sp in $v.safety_checks.PSObject.Properties) {
                if ($sp.Value -is [bool]) {
                    $t++
                    # "official_db_written_by_lab=false" is a GOOD safety outcome (the lab must not write the official DB)
                    $okBool = if ($sp.Name -match 'written_by_lab|official_db_written') { -not [bool]$sp.Value } else { [bool]$sp.Value }
                    if ($okBool) { $p++ }
                    $names += "safety.$($sp.Name)=$($sp.Value)"
                }
            }
        }
    }
    if ($null -ne $obj.PSObject.Properties["safety_checks"] -and $obj.safety_checks -is [pscustomobject]) {
        foreach ($sp in $obj.safety_checks.PSObject.Properties) {
            if ($sp.Value -is [bool]) {
                $t++
                $okBool = if ($sp.Name -match 'written_by_lab|official_db_written') { -not [bool]$sp.Value } else { [bool]$sp.Value }
                if ($okBool) { $p++ }
                $names += "safety.$($sp.Name)=$($sp.Value)"
            }
        }
    }
    if ($t -gt 0) {
        $info.passed = $p; $info.total = $t; $info.derived_from = ($names -join ", ")
        if ($null -eq $info.all_pass) { $info.all_pass = ($p -eq $t) }
        return $info
    }
    if ($null -ne $info.all_pass) { $info.passed = if ($info.all_pass) { 1 } else { 0 }; $info.total = 1; $info.derived_from = "all_pass boolean" }
    return $info
}
$items = New-Object System.Collections.ArrayList      # external PASS evidence (verifier-shaped: copy/checks_passed/checks_total)
$otherRefs = New-Object System.Collections.ArrayList  # references / non-PASS / retrospective only

function Add-ExtItem {
    param([string]$Id, [string]$Kind, [string]$Title, [string]$Status, $Info, [string[]]$Copies, [string]$PrimaryCopy, [string]$Caveat, [string]$SourceNote = "", [string]$Provenance = "RC2_COLLECTED")
    $it = [ordered]@{
        id = $Id; kind = $Kind; title = $Title; status = $Status
        checks_passed = $(if ($null -ne $Info.passed) { [int]$Info.passed } else { $null })
        checks_total = $(if ($null -ne $Info.total) { [int]$Info.total } else { $null })
        copy = $PrimaryCopy
        copies = @($Copies | Where-Object { $_ })
        all_pass = $Info.all_pass
        derived_from = $Info.derived_from
        provenance = $Provenance
        source_note = $SourceNote
        caveat = $Caveat
    }
    if ($Status -like "PASS*" -and $null -ne $Info.passed -and $null -ne $Info.total -and $Info.passed -eq $Info.total -and $Info.total -gt 0) {
        [void]$items.Add($it)
    } else {
        $it["status"] = if ($Status -like "PASS*") { "REFERENCE_ONLY" } else { $Status }
        [void]$otherRefs.Add($it)
    }
}

# ---------------- 1) lead container core suite ----------------
$corePath = Join-Path $dockerRunDir "core.json"
if (Test-Path -LiteralPath $corePath) {
    $core = Read-Json $corePath
    $info = Get-CheckInfo $core
    $copies = @()
    $copies += Copy-Into $corePath "lead-core-suite"
    $copies += Copy-Into (Join-Path $dockerRunDir "run_meta.json") "lead-core-suite"
    $copies += Copy-Into (Join-Path $root "artifacts\logs\core-console.log") "lead-core-suite"
    Add-ExtItem -Id "EXTERNAL-LEAD-CORE-SUITE" -Kind "lead_container_core_suite" -Title "Lead container core suite (smoke + multi-scheduler core + renewal + lease/fence probes)" -Status $(if ($info.all_pass -eq $true -and $info.passed -eq $info.total) { "PASS_EXTERNAL" } else { "REFERENCE_ONLY" }) -Info $info -Copies @($copies | ForEach-Object { $_.copy }) -PrimaryCopy "external/lead-core-suite/core.json" -Caveat "Produced by tests/container-suite.ps1 -Phase core under the same official runid/stack; NOT produced by or merged into this fault run's PASS counts." -SourceNote "artifacts/docker-run/$RunId/core.json"
} else { Write-Host "[collect] core.json not found yet: $corePath" -ForegroundColor Yellow }

# ---------------- 2) lead fault-extra (node stop -t 1 > TTL, 12 takeovers) ----------------
$fePath = Join-Path $dockerRunDir "fault-extra.json"
if (Test-Path -LiteralPath $fePath) {
    $fe = Read-Json $fePath
    $info = Get-CheckInfo $fe
    $copies = @()
    $copies += Copy-Into $fePath "lead-fault-extra"
    $copies += Copy-Into (Join-Path $root "artifacts\logs\fault-core-extra-console.log") "lead-fault-extra"
    Add-ExtItem -Id "EXTERNAL-LEAD-FAULT-EXTRA" -Kind "lead_fault_extra" -Title "Lead deterministic node-failure fault (node stop -t 1 > TTL, held down, takeovers + checkpoint resume)" -Status $(if ($info.all_pass -eq $true -and $info.passed -eq $info.total) { "PASS_EXTERNAL" } else { "REFERENCE_ONLY" }) -Info $info -Copies @($copies | ForEach-Object { $_.copy }) -PrimaryCopy "external/lead-fault-extra/fault-extra.json" -Caveat "Produced by tests/fault-core-extra.ps1 under the same official runid/stack; independent deterministic cross-check of DOCKER-C03/C04. NOT merged into this fault run's PASS counts." -SourceNote "artifacts/docker-run/$RunId/fault-extra.json"
} else { Write-Host "[collect] fault-extra.json not found yet: $fePath" -ForegroundColor Yellow }

# ---------------- 3) PG / NATS same-host labs + backup/restore ----------------
$labCandidates = @()
foreach ($d in $LabDirs) { $cand = if ([System.IO.Path]::IsPathRooted($d)) { $d } else { Join-Path $root $d }; if (Test-Path -LiteralPath $cand) { $labCandidates += $cand } }
foreach ($d in @("artifacts\pg-nats-lab", "artifacts\ha-lab", "artifacts\nats-lab", "artifacts\pg-lab", "artifacts\labs\pg-nats-lab")) { $cand = Join-Path $root $d; if (Test-Path -LiteralPath $cand) { $labCandidates += $cand } }
if ($labCandidates.Count -eq 0) {
    $discovered = @(Get-ChildItem -LiteralPath (Join-Path $root "artifacts") -Recurse -Depth 4 -File -Filter "*.json" -ErrorAction SilentlyContinue | Where-Object { $_.FullName -notmatch '\\docker-run\\|\\faults\\|\\_work\\|\\release-candidates\\|\\security\\|\\verifier\\' -and $_.Name -match 'lab|backup|restore|nats|pg-' })
    foreach ($f in $discovered) { if ($labCandidates -notcontains $f.DirectoryName) { $labCandidates += $f.DirectoryName } }
}
$labSeen = @()
foreach ($ld in ($labCandidates | Select-Object -Unique)) {
    $jsonFiles = @(Get-ChildItem -LiteralPath $ld -File -Filter "*.json" -ErrorAction SilentlyContinue | Where-Object { $_.Name -match 'summary|result' -and $_.Name -notmatch 'state' })
    foreach ($jf in $jsonFiles) {
        $relKey = ($ld.Replace($root, "").TrimStart("\") + "/" + $jf.Name)
        if ($labSeen -contains $relKey) { continue }
        $labSeen += $relKey
        $obj = $null; try { $obj = Read-Json $jf.FullName } catch { continue }
        $info = Get-CheckInfo $obj
        $sub = "labs/" + (Split-Path -Leaf $ld)
        $copies = @(); $copies += Copy-Into $jf.FullName $sub
        $id = ("EXTERNAL-LAB-" + [System.IO.Path]::GetFileNameWithoutExtension($jf.Name)).ToUpperInvariant()
        # honest provenance: RC.1 lab artifacts carried forward (identical bytes) vs re-run in RC.2
        $rc1Lab = Join-Path $workspace ("p3-docker\artifacts\pg-nats-lab\" + $jf.Name)
        $sameAsRc1 = (Test-Path -LiteralPath $rc1Lab) -and ((Sha256 $rc1Lab) -eq (Sha256 $jf.FullName))
        $prov = if ($sameAsRc1) { "CARRIED_FORWARD_FROM_RC1_IDENTICAL_BYTES" } else { "RC2_COLLECTED" }
        $caveatLab = if ($sameAsRc1) { "Same-host PG/NATS local-lab / backup-restore evidence CARRIED FORWARD from RC.1 (identical bytes; same images/configs; NOT re-executed in RC.2), copied into RC.2 artifacts/pg-nats-lab/. Reference only; NOT produced by or merged into this fault run's PASS counts." } else { "Same-host PG/NATS local lab evidence collected for RC.2 from $relKey. NOT produced by or merged into this fault run's PASS counts." }
        $sts = if ($info.all_pass -eq $true -and $info.passed -eq $info.total -and $info.total -gt 0) { if ($sameAsRc1) { "PASS_EXTERNAL_CARRIED_FORWARD_FROM_RC1" } else { "PASS_EXTERNAL" } } else { "REFERENCE_ONLY" }
        Add-ExtItem -Id $id -Kind "same_host_lab" -Title $jf.Name -Status $sts -Info $info -Copies @($copies | Where-Object { $_ } | ForEach-Object { $_.copy }) -PrimaryCopy "external/$sub/$($jf.Name)" -Caveat $caveatLab -SourceNote $relKey -Provenance $prov
    }
}
if ($labSeen.Count -eq 0) { Write-Host "[collect] no PG/NATS lab summary JSONs found yet under candidate dirs ($($labCandidates -join '; '))" -ForegroundColor Yellow }

# ---------------- 4) short soak / scale (same runid) ----------------
$scalePath = Join-Path $dockerRunDir "scale.json"
$soakHandled = $false
foreach ($sp in @($scalePath, (Join-Path $dockerRunDir "soak.json"), (Join-Path $dockerRunDir "short-soak.json"))) {
    if (-not (Test-Path -LiteralPath $sp)) { continue }
    $sc = Read-Json $sp
    $info = Get-CheckInfo $sc
    if ($info.all_pass -ne $true) { Write-Host "[collect] $(Split-Path -Leaf $sp) all_pass=$($info.all_pass) passed=$($info.passed)/$($info.total) -> not attached as external PASS (recorded in other refs)" -ForegroundColor Yellow }
    $copies = @()
    $copies += Copy-Into $sp "lead-scale-soak"
    $copies += Copy-Into (Join-Path $dockerRunDir "perf.json") "lead-scale-soak"
    $copies += Copy-Into (Join-Path $root "artifacts\logs\scale-console.log") "lead-scale-soak"
    $copies += Copy-Into (Join-Path $root "artifacts\logs\soak-console.log") "lead-scale-soak"
    $soakHandled = $true
    $scales = @(); if ($null -ne $sc.PSObject.Properties["scales"]) { $scales = @($sc.scales | ForEach-Object { "scale=$($_.scale):$($_.succeeded)/$($_.tasks) tasks, $($_.agents_with_results) agents, $($_.duration_ms)ms" }) }
    Add-ExtItem -Id ("EXTERNAL-LEAD-SCALE-SOAK-" + [System.IO.Path]::GetFileNameWithoutExtension($sp).ToUpperInvariant()) -Kind "lead_scale_soak" -Title ("Lead scale 100/300/1000 + short soak (" + (Split-Path -Leaf $sp) + ")") -Status $(if ($info.all_pass -eq $true -and $info.passed -eq $info.total) { "PASS_EXTERNAL" } else { "REFERENCE_ONLY" }) -Info $info -Copies @($copies | Where-Object { $_ } | ForEach-Object { $_.copy }) -PrimaryCopy "external/lead-scale-soak/$(Split-Path -Leaf $sp)" -Caveat ("Produced by tests/container-suite.ps1 under the same official runid/stack; short soak, NOT 24h; NOT merged into this fault run's PASS counts. " + ($scales -join "; ")) -SourceNote "artifacts/docker-run/$RunId/$(Split-Path -Leaf $sp)"
}
if (-not $soakHandled) { Write-Host "[collect] no scale/soak json found yet under docker-run/$RunId" -ForegroundColor Yellow }

# ---------------- 5) security audit / trivy (same runid) ----------------
$secDir = Join-Path $root "artifacts\security\$RunId"
if (Test-Path -LiteralPath $secDir) {
    $secFiles = @(Get-ChildItem -LiteralPath $secDir -File -Filter "*.json" -ErrorAction SilentlyContinue)
    $secSummary = $secFiles | Where-Object { $_.Name -match 'summary' } | Select-Object -First 1
    if ($secSummary) {
        $sec = Read-Json $secSummary.FullName
        $info = Get-CheckInfo $sec
        $copies = @(); $copies += Copy-Into $secSummary.FullName "security"
        foreach ($f in ($secFiles | Where-Object { $_.Name -notmatch 'summary' } | Select-Object -First 6)) { $copies += Copy-Into $f.FullName "security" }
        Add-ExtItem -Id "EXTERNAL-SECURITY-AUDIT" -Kind "security_audit" -Title "RC.2 security audit + Trivy evidence (same runid)" -Status $(if ($info.all_pass -eq $true -and $info.passed -eq $info.total -and $info.total -gt 0) { "PASS_EXTERNAL" } else { "REFERENCE_ONLY" }) -Info $info -Copies @($copies | Where-Object { $_ } | ForEach-Object { $_.copy }) -PrimaryCopy "external/security/$($secSummary.Name)" -Caveat "Produced by scripts/security-audit.ps1 under the same runid; see artifacts/security/$RunId and artifacts/security/trivy. NOT merged into this fault run's PASS counts." -SourceNote "artifacts/security/$RunId"
    } else { Write-Host "[collect] security dir exists but no summary json yet: $secDir" -ForegroundColor Yellow }
}

# ---------------- 6) RC.1 CHK01 anomaly evidence retained untouched (copy only, never modify RC.1) ----------------
$rc1Retention = $null
if (Test-Path -LiteralPath $rc1RunDir) {
    $sub = "rc1-chk01-anomaly"
    $copies = @()
    foreach ($rel in @("faults\DOCKER-CHK01.json", "summary.json", "summary.md", "checksums.sha256", "raw\DOCKER-CHK01-corrupt-checkpoint.json", "raw\DOCKER-CHK01-corrupt-checkpoint.stderr.txt", "raw\DOCKER-CHK01-checkpoint-before.json", "raw\DOCKER-CHK01-checkpoint-after.json", "raw\DOCKER-CHK01-diagnostics.json", "raw\DOCKER-CHK01-kill.txt", "raw\DOCKER-CHK01-rejections.json", "raw\DOCKER-CHK01-schedulers-stopped.txt", "raw\DOCKER-CHK01-schedulers-started.txt", "raw\DOCKER-CHK01-validate.json", "raw\DOCKER-CHK01-followup-validate.json")) {
        $src = Join-Path $rc1RunDir $rel
        if (Test-Path -LiteralPath $src) { $copies += Copy-Into $src $sub }
    }
    # RC.2 read-only preservation copy of RC.1 anomaly evidence (ANOMALY.md, manifest, RC.1 fault summary) + RC.1 netfault sidecar self-test
    $presDir = Join-Path $root "artifacts\rc1-preservation"
    foreach ($pf in @("ANOMALY.md", "MANIFEST.json", "rc1-faults-summary.json")) {
        $srcP = Join-Path $presDir $pf
        if (Test-Path -LiteralPath $srcP) { $copies += Copy-Into $srcP $sub }
    }
    $nfSelftest = Join-Path $rc1RunDir "raw\netfault-selftest.txt"
    if (Test-Path -LiteralPath $nfSelftest) { $copies += Copy-Into $nfSelftest $sub }
    $cf = Join-Path $rc1RunDir "checksums.sha256"
    $okCount = 0; $bad = @(); $missing = @(); $total = 0
    if (Test-Path -LiteralPath $cf) {
        foreach ($line in Get-Content -LiteralPath $cf) {
            if ($line -match '^([0-9a-fA-F]{64})\s+\*?(.+)$') {
                $total++
                $h = $matches[1].ToLowerInvariant(); $rel = $matches[2].Trim()
                $p = Join-Path $rc1RunDir ($rel.Replace("/", "\"))
                if (-not (Test-Path -LiteralPath $p)) { $missing += $rel; continue }
                $actual = (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash.ToLowerInvariant()
                if ($actual -eq $h) { $okCount++ } else { $bad += $rel }
            }
        }
    }
    $rc1Retention = [ordered]@{
        source_run_dir = $rc1RunDir
        source_summary_sha256 = (Sha256 (Join-Path $rc1RunDir "summary.json"))
        source_checksums_sha256 = (Sha256 $cf)
        checksums_total = $total
        checksums_ok = $okCount
        checksums_mismatch = @($bad)
        checksums_missing = @($missing)
        retained_untouched = ($total -gt 0 -and $bad.Count -eq 0 -and $missing.Count -eq 0)
        copies = @($copies | Where-Object { $_ })
        note = "RC.1 run p3docker-rc-20261220-192940 was NOT modified; files were only read/copied. It documents the C03/C04/LEASE03/CHK01 harness-partial anomaly from RC.1 (old harness: node auto-restarted before lease expiry; CHK01 corrupted a SUCCEEDED task and reported NOT_RUN/harness-partial). RC.2 fixes are verified in THIS run; RC.1 anomaly evidence is retained as historical context only."
    }
    [void]$otherRefs.Add([ordered]@{
        id = "EXTERNAL-RC1-CHK01-ANOMALY"; kind = "rc1_anomaly_retention"; title = "RC.1 CHK01 anomaly evidence (harness-partial, retained untouched)"; status = "RETROSPECTIVE_ANOMALY"
        checks_passed = $null; checks_total = $null; copy = "external/$sub/summary.json"; copies = @($copies | Where-Object { $_ } | ForEach-Object { $_.copy })
        summary = [ordered]@{ rc1_chk01_status = "harness_partial"; rc1_summary_sha256 = $rc1Retention.source_summary_sha256; rc1_checksums_total = $total; rc1_checksums_ok = $okCount; rc1_retained_untouched = $rc1Retention.retained_untouched }
        caveat = "Historical RC.1 anomaly evidence, NOT a PASS and not part of RC.2 verification. Retained untouched per RC.2 requirement; NOT in external_evidence PASS list and NOT counted in external_evidence_items."
    })
}
$extList = @($items)
$otherList = @($otherRefs)

$manifest = [ordered]@{
    generated_at = (Get-Date).ToUniversalTime().ToString("o")
    run_id = $RunId
    note = "External evidence references for RC.2 fault run $RunId. These artifacts were produced by OTHER RC.2 suites/labs (lead container core suite, lead fault-extra, PG/NATS same-host labs, backup/restore, scale/soak, security) or retained from RC.1. They are collected here READ-ONLY with SHA-256 and are NOT merged into this fault run's PASS counts. 'external_evidence' items are verifier-shaped (copy + checks_passed/checks_total); 'other_references' are non-PASS/retrospective only."
    external_evidence_items = $extList.Count
    external_evidence = $extList
    other_references = $otherList
    rc1_anomaly_retention = $rc1Retention
}
Write-Utf8 (Join-Path $extDir "external-evidence.json") ($manifest | ConvertTo-Json -Depth 30)

# README
$md = New-Object System.Collections.Generic.List[string]
$md.Add("# External evidence references — fault run $RunId")
$md.Add("")
$md.Add("These files are **references only**. They were produced outside this fault run (lead container core suite, lead fault-extra, same-host PG/NATS labs + backup/restore, scale/soak, security) or retained from RC.1, and are **not merged into this run's PASS counts**.")
$md.Add("")
$md.Add("| Ref | Kind | Status | checks | Copy | Notes |")
$md.Add("|---|---|---|---|---|---|")
foreach ($it in @($extList + $otherList)) {
    $ck = if ($null -ne $it.checks_passed) { "$($it.checks_passed)/$($it.checks_total)" } else { "—" }
    $md.Add("| $($it.id) | $($it.kind) | $($it.status) | $ck | ``$($it.copy)`` | $($it.title) |")
}
$md.Add("")
$md.Add("Caveats:")
foreach ($it in @($extList + $otherList)) { $md.Add("- **$($it.id)**: $($it.caveat)") }
$md.Add("")
if ($rc1Retention) { $md.Add("RC.1 anomaly retention: retained untouched=``$($rc1Retention.retained_untouched)`` (checksums ok $($rc1Retention.checksums_ok)/$($rc1Retention.checksums_total)); read-only copies under ``external/rc1-chk01-anomaly/``. RC.1 was NOT modified.") }
Write-Utf8 (Join-Path $extDir "README.md") ($md -join "`n")

# ---------------- fold into summary.json / summary.md + checksums ----------------
. (Join-Path $root "scripts\fault_suite_lib.ps1")
$summaryPath = Join-Path $runDir "summary.json"
$summary = Read-Json $summaryPath
$summary | Add-Member -NotePropertyName external_evidence -NotePropertyValue @($extList) -Force
$summary | Add-Member -NotePropertyName external_other_references -NotePropertyValue @($otherList) -Force
$summary | Add-Member -NotePropertyName rc1_anomaly_retention -NotePropertyValue $rc1Retention -Force
$summary.counts | Add-Member -NotePropertyName external_evidence_items -NotePropertyValue @($extList).Count -Force
$summary.coverage.external_evidence = "external/external-evidence.json + external/README.md (" + ((@($extList + $otherList) | ForEach-Object { $_.id }) -join ", ") + ")"
Write-JsonFile -Path $summaryPath -Object $summary

$mdPath = Join-Path $runDir "summary.md"
$mdText = [System.IO.File]::ReadAllText($mdPath)
$marker = "## External evidence references (not merged into PASS counts)"
if ($mdText.Contains($marker)) { $mdText = $mdText.Substring(0, $mdText.IndexOf($marker)).TrimEnd() + "`n" }
$mdText += "`n`n$marker`n`nCollected under ``external/`` (``external-evidence.json`` + ``README.md``, with SHA-256 of copies). **References only; NOT counted in this run's PASS totals and not included in ``counts``.**`n`n"
$mdText += "| Ref | Kind | Status | checks | Copy |`n|---|---|---|---|---|`n"
foreach ($it in @($extList + $otherList)) {
    $ck = if ($null -ne $it.checks_passed) { "$($it.checks_passed)/$($it.checks_total)" } else { "—" }
    $mdText += "| $($it.id) | $($it.kind) | $($it.status) | $ck | ``$($it.copy)`` |`n"
}
$mdText += "`n"
if ($rc1Retention) { $mdText += "RC.1 anomaly evidence (run ``p3docker-rc-20261220-192940``) retained untouched: $($rc1Retention.retained_untouched) (checksums ok $($rc1Retention.checksums_ok)/$($rc1Retention.checksums_total)); read-only copies under ``external/rc1-chk01-anomaly/``.`n" }
Write-Utf8 $mdPath $mdText
Write-RunChecksums -RunDir $runDir
Write-Host ("[collect] external_evidence(PASS-shaped)={0}; other_refs={1}; rc1_retained_untouched={2} ({3}/{4}); summary counts: PASS={5} FAIL={6} NOT_RUN={7} ext_items={8}" -f $extList.Count, $otherList.Count, $(if ($rc1Retention) { $rc1Retention.retained_untouched } else { $null }), $(if ($rc1Retention) { $rc1Retention.checksums_ok } else { 0 }), $(if ($rc1Retention) { $rc1Retention.checksums_total } else { 0 }), $summary.counts.PASS, $summary.counts.FAIL, $summary.counts.NOT_RUN, $summary.counts.external_evidence_items)
Write-Host ("[collect] manifest: " + (Join-Path $extDir "external-evidence.json"))
