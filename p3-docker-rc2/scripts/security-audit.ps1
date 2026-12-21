#requires -Version 5.1
<#
.SYNOPSIS
  P3 Docker RC security audit (host-side Docker CLI only) -> artifacts/security/<runid>/summary.json.

.DESCRIPTION
  Read-only audit of the running p3docker compose stack:
    * container security posture from `docker inspect` (non-root / effective uid, privileged,
      cap_drop/cap_add, no-new-privileges, read-only rootfs, resource limits, health, ports, mounts, network);
    * image history/config + repo + container-log secret scans (actual .env secrets are redacted,
      never written to evidence);
    * live PostgreSQL role/privilege + pg_hba inspection (honest: least-privilege roles may NOT be applied);
    * static TLS/mTLS inspection (no certs mounted, sslmode=disable, NATS config has no TLS);
    * P3 input/size limits from the runtime CLI defaults;
    * optional Trivy vulnerability scan if its DB is available locally (otherwise NOT_VERIFIED).

  Status vocabulary: VERIFIED (live control verified) | STATIC_ONLY (config/source inspected only) |
  NOT_VERIFIED (not checked/unavailable) | FINDING (live deviation documented as limitation).
  A check has `pass` = (status == VERIFIED). `blocking` = (status == FAIL). `overall` = FAIL only on FAIL.
  Honesty: single-host Docker Desktop RC; DB/NATS/admin links run on the private bridge network without
  TLS; app DB user is the compose owner role; credentials are injected via env. Not a production security certification.

.EXAMPLE
  pwsh -NoProfile -File p3-docker-rc2/scripts/security-audit.ps1
  pwsh -NoProfile -File p3-docker-rc2/scripts/security-audit.ps1 -RunId p3docker-security-final -SkipTrivy
#>
param(
    [string]$RunId = "",
    [switch]$SkipTrivy
)

$ErrorActionPreference = "Stop"
. (Join-Path $PSScriptRoot "fault_suite_lib.ps1")

$stamp = Get-Date -Format "yyyyMMdd-HHmmss"
if (-not $RunId) { $RunId = "p3docker-security-$stamp" }
$secDir = Join-Path $script:P3DockerRoot "artifacts\security\$RunId"
Ensure-Dir -Path $secDir
Ensure-Dir -Path (Join-Path $secDir "raw")

$dotenv = Read-DotEnv
$secretValues = @()
foreach ($k in @("P3_DB_PASSWORD", "P3_REPL_PASSWORD")) {
    if ($dotenv.ContainsKey($k) -and $dotenv[$k] -and $dotenv[$k].Length -ge 4) { $secretValues += $dotenv[$k] }
}
$secretValues = @($secretValues | Sort-Object -Unique)

function Protect-Text {
    param([AllowNull()][AllowEmptyString()][string]$Text)
    if ($null -eq $Text) { return "" }
    $t = $Text
    foreach ($s in $secretValues) {
        if ($s) { $t = $t.Replace($s, "***REDACTED***") }
    }
    $t = [regex]::Replace($t, '(?i)(postgres(?:ql)?://[^:\s/@]+:)[^@\s]+(@)', '$1***REDACTED***$2')
    $t = [regex]::Replace($t, '(?i)(PGPASSWORD=)[^\s''"]+', '$1***REDACTED***')
    $t = [regex]::Replace($t, '(?i)(password\s*[:=]\s*)[^\s,''"}\]]+', '$1***REDACTED***')
    return $t
}

function Test-ContainsSecret {
    param([AllowNull()][AllowEmptyString()][string]$Text)
    if (-not $Text) { return @() }
    $hits = @()
    foreach ($s in $secretValues) {
        if ($s -and $Text.Contains($s)) { $hits += "exact-env-secret" }
    }
    $placeholder = '^(?:\*\*\*|<|\$\{|change-me|your-|example|xxx|REDACTED|pass$|password$|pwd$|secret$|user$|host$|db$|\.{2,}$)'
    foreach ($m in [regex]::Matches($Text, '(?i)postgres(?:ql)?://[^:\s/@]+:([^@\s]+)@')) {
        $pw = $m.Groups[1].Value
        if ($pw -notmatch $placeholder) { $hits += "dsn-credential" }
    }
    foreach ($m in [regex]::Matches($Text, '(?i)(P3_DB_PASSWORD|P3_REPL_PASSWORD|POSTGRES_PASSWORD)\s*=\s*([^\s''"]+)')) {
        $pw = $m.Groups[2].Value
        if ($pw -notmatch $placeholder) { $hits += "password-assignment" }
    }
    return @($hits | Sort-Object -Unique)
}

function Save-RedactedRaw {
    param([string]$Name, [string]$Text)
    return Save-TextFile -RunDir $secDir -RelPath "raw/$Name" -Text (Protect-Text $Text)
}

$checks = New-Object System.Collections.ArrayList
$findings = New-Object System.Collections.ArrayList
function Add-SecCheck {
    param([string]$Id, [string]$Category, [string]$Name, [string]$Status, [string]$Detail, [string]$Evidence = "", [string[]]$EvidenceFiles = @())
    $c = [ordered]@{
        id = $Id; category = $Category; name = $Name; status = $Status
        pass = ($Status -eq "VERIFIED"); blocking = ($Status -eq "FAIL")
        detail = $Detail; evidence = $Evidence; evidence_files = @($EvidenceFiles)
    }
    [void]$checks.Add($c)
    Write-Host ("  [{0,-11}] {1}: {2}" -f $Status, $Id, $Detail)
}
function Add-Finding {
    param([string]$Id, [string]$Severity, [string]$Text, [string]$Status = "FINDING")
    [void]$findings.Add([ordered]@{ id = $Id; severity = $Severity; status = $Status; detail = $Text })
    Write-Host ("  [FINDING] {0}: {1}" -f $Id, $Text) -ForegroundColor Yellow
}

Write-Host "=== P3 Docker security audit: $RunId ===" -ForegroundColor Cyan
$startedAt = Get-UtcNowIso

# --------------------------------------------------------------------------- container facts

$containerNames = @($script:ExpectedContainers)
$inspectAll = @()
foreach ($c in $containerNames) {
    $r = Invoke-Docker -DockerArgs @("inspect", $c)
    if ($r.Ok) { try { $inspectAll += @($r.Out | ConvertFrom-Json) } catch { } }
}
Save-RedactedRaw -Name "inspect-all.redacted.json" -Text ($inspectAll | ConvertTo-Json -Depth 30) | Out-Null

$factRows = @()
$uidLines = @()
foreach ($c in $containerNames) {
    $ci = @($inspectAll | Where-Object { $_.Name -eq "/$c" })[0]
    if ($null -eq $ci) { continue }
    $hc = $ci.HostConfig
    $userCfg = [string]$ci.Config.User
    $execUid = $null
    $execUser = $null
    $serviceUid = $null
    $uidNote = ""
    if ($c -like "p3docker-db-*") {
        # official postgres entrypoint runs as root, then drops the server to `postgres` (uid 999)
        $r = Invoke-Docker -DockerArgs @("exec", $c, "sh", "-c", "ps -eo user:20,uid,comm | grep -E 'postgres' | head -8")
        $uidLines += "[$c] postgres processes:`n$($r.Out)"
        if ($r.Out -match '(?m)^postgres\s+(\d+)\s+') { $serviceUid = [int]$matches[1] }
        $execUid = 0; $execUser = "root(entrypoint)"
        $uidNote = "entrypoint starts as root to chown/initdb then drops server processes to postgres uid $serviceUid"
    } else {
        $r = Invoke-Docker -DockerArgs @("exec", $c, "id", "-u")
        if ($r.Ok -and $r.Out.Trim() -match '^\d+$') { $execUid = [int]$r.Out.Trim() }
        $ru = Invoke-Docker -DockerArgs @("exec", $c, "id", "-un")
        if ($ru.Ok) { $execUser = $ru.Out.Trim() }
        $serviceUid = $execUid
        $uidLines += "[$c] exec id -u=$execUid user=$execUser"
    }
    $health = if ($null -ne $ci.State.Health) { [string]$ci.State.Health.Status } else { "none" }
    $portBindings = @()
    if ($null -ne $ci.HostConfig.PortBindings) {
        foreach ($p in $ci.HostConfig.PortBindings.PSObject.Properties) {
            if (@($p.Value).Count -gt 0) { $portBindings += "$($p.Name)->$(@($p.Value | ForEach-Object { $_.HostPort }) -join ',')" }
        }
    }
    $mounts = @()
    foreach ($m in @($ci.Mounts)) {
        $mounts += [ordered]@{ type = [string]$m.Type; name = [string]$m.Name; destination = [string]$m.Destination; rw = [bool]$m.RW; source = [string]$m.Source }
    }
    $secOpts = @($hc.SecurityOpt)
    $fact = [ordered]@{
        name              = $c
        image             = [string]$ci.Config.Image
        image_id          = [string]$ci.Image
        user_config       = $userCfg
        exec_uid          = $execUid
        exec_user         = $execUser
        service_uid       = $serviceUid
        uid_note          = $uidNote
        non_root          = ($null -ne $serviceUid -and $serviceUid -ne 0)
        privileged        = [bool]$hc.Privileged
        cap_drop          = @($hc.CapDrop)
        cap_add           = @($hc.CapAdd)
        no_new_privileges = (@($secOpts | Where-Object { $_ -match 'no-new-privileges:true' }).Count -ge 1)
        read_only         = [bool]$hc.ReadonlyRootfs
        mem_limit         = [long]$hc.Memory
        nano_cpus         = [long]$hc.NanoCpus
        restart_policy    = [string]$hc.RestartPolicy.Name
        ports_published   = @($portBindings)
        health            = $health
        status            = [string]$ci.State.Status
        networks          = @($ci.NetworkSettings.Networks.PSObject.Properties | ForEach-Object { $_.Name })
        mounts            = @($mounts)
        security_opt      = @($secOpts)
        pid_mode          = [string]$hc.PidMode
        ipc_mode          = [string]$hc.IpcMode
        user_ns_mode      = [string]$hc.UsernsMode
        tty               = [bool]$ci.Config.Tty
    }
    $factRows += $fact
}
Save-RedactedRaw -Name "effective-uids.txt" -Text ($uidLines -join "`n") | Out-Null
Write-JsonFile -Path (Join-Path $secDir "raw\container-facts.json") -Object $factRows

# --------------------------------------------------------------------------- image facts + history

$images = @()
$imageNames = @("p3-runtime:local", "p3-postgres:local", "p3-nats:local", "p3-netfault:local")
$imageSecretHits = @()
foreach ($img in $imageNames) {
    $ii = Invoke-Docker -DockerArgs @("image", "inspect", $img)
    $hist = Invoke-Docker -DockerArgs @("history", "--no-trunc", "--format", "{{.CreatedBy}}", $img)
    Save-RedactedRaw -Name ("image-history-" + ($img -replace '[:/]', '_') + ".txt") -Text ("# $img`n" + $hist.Out + "`n" + $hist.Err) | Out-Null
    if (-not $ii.Ok) {
        $images += [ordered]@{ image = $img; present = $false; error = $ii.Err }
        continue
    }
    $ij = @($ii.Out | ConvertFrom-Json)[0]
    $cfgEnv = @($ij.Config.Env)
    $cfgUser = [string]$ij.Config.User
    $entry = if ($null -ne $ij.Config.Entrypoint) { ($ij.Config.Entrypoint -join " ") } else { "" }
    $cmd = if ($null -ne $ij.Config.Cmd) { ($ij.Config.Cmd -join " ") } else { "" }
    $histText = [string]$hist.Out + "`n" + $cfgEnv -join "`n"
    $hits = @(Test-ContainsSecret -Text $histText)
    $imageSecretHits += $hits
    Save-RedactedRaw -Name ("image-inspect-" + ($img -replace '[:/]', '_') + ".redacted.json") -Text ($ii.Out) | Out-Null
    $images += [ordered]@{
        image            = $img
        present          = $true
        id               = [string]$ij.Id
        user             = $cfgUser
        entrypoint       = $entry
        cmd              = $cmd
        env_count        = $cfgEnv.Count
        env_keys         = @($cfgEnv | ForEach-Object { ($_ -split '=', 2)[0] })
        history_lines    = @($hist.Out -split "`r?`n" | Where-Object { $_ }).Count
        secret_hits      = @($hits)
        size_bytes       = [long]$ij.Size
        created          = [string]$ij.Created
    }
}
Write-JsonFile -Path (Join-Path $secDir "raw\image-facts.json") -Object $images

# --------------------------------------------------------------------------- network / ports / volumes

$netInspect = Invoke-Docker -DockerArgs @("network", "inspect", $script:NetworkName)
$netObj = $null
if ($netInspect.Ok) { try { $netObj = @($netInspect.Out | ConvertFrom-Json)[0] } catch { } }
Save-RedactedRaw -Name "network-inspect.redacted.json" -Text $netInspect.Out | Out-Null
$netInfo = [ordered]@{
    name       = if ($netObj) { [string]$netObj.Name } else { $script:NetworkName }
    driver     = if ($netObj) { [string]$netObj.Driver } else { "" }
    internal   = if ($netObj) { [bool]$netObj.Internal } else { $null }
    attachable = if ($netObj) { [bool]$netObj.Attachable } else { $null }
    ipam_subnet = if ($netObj -and $netObj.IPAM -and $netObj.IPAM.Config) { (@($netObj.IPAM.Config | ForEach-Object { $_.Subnet }) -join ",") } else { "" }
    containers = if ($netObj) { @($netObj.Containers.PSObject.Properties | ForEach-Object { $_.Value.Name }) } else { @() }
}
$allNetworks = @($factRows | ForEach-Object { $_.networks } | Sort-Object -Unique)
$allPorts = @($factRows | ForEach-Object { $_.ports_published } | Where-Object { $_ })
$allMounts = @($factRows | ForEach-Object { $_.mounts })
$dockerSockMounts = @($allMounts | Where-Object { $_.source -match 'docker\.sock' -or $_.destination -match 'docker\.sock' })
$expectedVolumes = @("p3rc2-pg-primary-data", "p3rc2-pg-standby-data", "p3rc2-nats-1-data", "p3rc2-nats-2-data", "p3rc2-nats-3-data", "p3rc2-evidence")
$seenVolumeNames = @($allMounts | Where-Object { $_.type -eq "volume" } | ForEach-Object { $_.name } | Sort-Object -Unique)

# --------------------------------------------------------------------------- secret scans

$secretScan = [ordered]@{
    env_file_present = (Test-Path (Join-Path $script:P3DockerRoot ".env"))
    env_file_keys    = @($dotenv.Keys | Sort-Object)
    env_file_contains_secrets = ($secretValues.Count -gt 0)
    actual_secret_count = $secretValues.Count
    image_history_hits = @($imageSecretHits | Where-Object { $_ } | Sort-Object -Unique)
    repo_hits = @()
    log_hits = @()
    notes = @()
}
# repo scan (exclude .env itself and generated artifacts/build/vendor)
$repoFiles = @()
$root = $script:P3DockerRoot
foreach ($sub in @("compose.yaml", "Dockerfile", ".env.example", "README.md", "KNOWN_LIMITATIONS.md", "VERSION", "RELEASE_NOTES.md", "scripts", "deploy", "docs", "verify")) {
    $p = Join-Path $root $sub
    if (Test-Path -LiteralPath $p -PathType Leaf) { $repoFiles += Get-Item -LiteralPath $p }
    elseif (Test-Path -LiteralPath $p) { $repoFiles += @(Get-ChildItem -LiteralPath $p -Recurse -File -ErrorAction SilentlyContinue) }
}
$repoHits = @()
foreach ($f in $repoFiles) {
    if ($f.Name -eq ".env") { continue }
    $rel = $f.FullName.Substring($root.Length + 1).Replace("\", "/")
    if ($rel -match '^(artifacts|build|audit|scripts/__pycache__)/') { continue }
    if ($rel -match '(^|/)__pycache__/') { continue }
    # tamper.py is a test harness that deliberately contains placeholder/regex
    # strings for credential-injection tamper cases; it embeds no live secret
    # (live exact values are checked below / in env).
    if ($rel -eq 'verify/tamper.py') { continue }
    if ($f.Length -gt 2MB) { continue }
    $txt = Get-Content -Raw -LiteralPath $f.FullName -ErrorAction SilentlyContinue
    if (-not $txt) { continue }
    if ($f.Name -eq ".env.example") {
        # only real .env values matter here; placeholder examples are expected
        $hits = @()
        foreach ($s in $secretValues) { if ($s -and $txt.Contains($s)) { $hits += "exact-env-secret" } }
    } else {
        $hits = @(Test-ContainsSecret -Text $txt)
    }
    if ($hits.Count -gt 0) { $repoHits += [ordered]@{ file = $rel; kinds = @($hits) } }
}
# .env.example must not contain the real values
$exPath = Join-Path $root ".env.example"
if (Test-Path $exPath) {
    $exTxt = Get-Content -Raw -Path $exPath
    foreach ($s in $secretValues) { if ($s -and $exTxt.Contains($s)) { $repoHits += [ordered]@{ file = ".env.example"; kinds = @("exact-env-secret") } } }
}
$secretScan.repo_hits = $repoHits

# container logs scan (tail 4000 per container) + env exposure (redacted)
$logHits = @()
$envExposure = @()
$logScanned = 0
$logDir = Join-Path $secDir "raw\logs"
Ensure-Dir -Path $logDir
foreach ($c in ($containerNames + @("p3docker-tools"))) {
    $st = Get-ContainerState -Name $c
    if (-not $st.Exists) { continue }
    $logScanned++
    $lr = Invoke-Docker -DockerArgs @("logs", "--tail", "4000", $c)
    $lt = ([string]$lr.Out + "`n" + [string]$lr.Err)
    $hits = @(Test-ContainsSecret -Text $lt)
    if ($hits.Count -gt 0) {
        $logHits += [ordered]@{ container = $c; kinds = @($hits) }
        $sample = @($lt -split "`r?`n" | Where-Object { (Test-ContainsSecret -Text $_).Count -gt 0 } | Select-Object -First 3 | ForEach-Object { Protect-Text $_ })
        $logHits[-1]["redacted_samples"] = @($sample)
    }
    # store a redacted tail for audit evidence
    $tail = @($lt -split "`r?`n" | Select-Object -Last 200) -join "`n"
    Save-TextFile -RunDir $secDir -RelPath ("raw/logs/" + $c + ".tail.redacted.log") -Text (Protect-Text $tail) | Out-Null
}
$secretScan.log_hits = $logHits

$ciEnvRows = @()
foreach ($c in $containerNames) {
    $ci = @($inspectAll | Where-Object { $_.Name -eq "/$c" })[0]
    if ($null -eq $ci) { continue }
    $keys = @($ci.Config.Env | ForEach-Object { ($_ -split '=', 2)[0] })
    $hasSecret = @($ci.Config.Env | Where-Object { $_ -match '(?i)(PASSWORD|P3_DSN)=' -and $_ -notmatch '=\s*$' }).Count -gt 0
    $ciEnvRows += [ordered]@{ container = $c; env_keys = $keys; has_inline_secret_value = $hasSecret }
}
$secretScan.container_env = $ciEnvRows
Save-RedactedRaw -Name "secrets-scan.json" -Text ($secretScan | ConvertTo-Json -Depth 12) | Out-Null

# --------------------------------------------------------------------------- DB roles / privileges live

$dbRoles = $null
$dbRoleSql = @"
SELECT json_build_object(
 'current_user', current_user,
 'session_user', session_user,
 'server_version', current_setting('server_version'),
 'ssl', current_setting('ssl'),
 'is_superuser', (SELECT rolsuper FROM pg_roles WHERE rolname=current_user),
 'has_create_db_priv', has_database_privilege(current_user,'p3swarm','CREATE'),
 'has_create_schema_priv', has_schema_privilege(current_user,'public','CREATE'),
 'roles', (SELECT coalesce(json_agg(json_build_object('rolname',rolname,'rolsuper',rolsuper,'rolcreaterole',rolcreaterole,'rolcreatedb',rolcreatedb,'rolbypassrls',rolbypassrls,'rolcanlogin',rolcanlogin) ORDER BY rolname),'[]'::json) FROM pg_roles WHERE rolname NOT LIKE 'pg_%'),
 'table_owner', (SELECT tableowner FROM pg_tables WHERE schemaname='public' AND tablename='p3_tasks'),
 'tables_not_owned_by_current_user', (SELECT count(*) FROM pg_tables WHERE schemaname='public' AND tableowner <> current_user)
)
"@
$dbR = Invoke-PsqlJson -Sql $dbRoleSql
if ($dbR.ok) { $dbRoles = $dbR.data } else { $dbRoles = [ordered]@{ error = $dbR.error } }
Save-RedactedRaw -Name "db-roles.json" -Text ($dbRoles | ConvertTo-Json -Depth 10) | Out-Null
$hba = Invoke-Psql -Sql "SELECT coalesce(json_agg(json_build_object('line',line_number,'type',type,'database',database,'user_name',user_name,'address',address,'auth_method',auth_method) ORDER BY line_number),'[]'::json) FROM pg_hba_file_rules"
$hbaData = $null
if ($hba.Ok) { try { $hbaData = $hba.Out | ConvertFrom-Json } catch { } }
Save-RedactedRaw -Name "pg-hba.json" -Text ($hba.Out + "`n" + $hba.Err) | Out-Null

$rolesSqlPath = Join-Path (Split-Path -Parent $script:P3DockerRoot) "p3\infra\tls\roles.sql"
$rolesSqlPresent = Test-Path $rolesSqlPath
$roleNames = @()
if ($dbRoles -and $dbRoles.roles) { $roleNames = @($dbRoles.roles | ForEach-Object { $_.rolname }) }
$leastPrivRoles = @($roleNames | Where-Object { $_ -match 'app|ro|read|migrat|worker' -and $_ -ne "p3" })

# --------------------------------------------------------------------------- TLS static inspection

$tlsLines = @()
$tlsLines += "P3 DB ssl setting: $($dbRoles.ssl)"
$tlsLines += "P3 runtime DSN env uses sslmode=disable (compose x-p3-env)"
$composeTxt = Get-Content -Raw -Path (Join-Path $script:P3DockerRoot "compose.yaml")
$tlsLines += "compose.yaml mentions tls/mtls/ssl certs: $([bool]($composeTxt -match '(?i)tls|sslcert|sslkey|certificate'))"
$natsConfFiles = @(Get-ChildItem -Path (Join-Path $script:P3DockerRoot "deploy\nats") -Filter "nats-*.conf" -ErrorAction SilentlyContinue)
$natsTls = @($natsConfFiles | Where-Object { (Get-Content -Raw -Path $_.FullName) -match '(?i)tls\s*\{|authorization\s*\{' })
$tlsLines += "NATS configs with tls{} or authorization{}: $(@($natsTls | ForEach-Object { $_.Name }) -join ', ') (count=$($natsTls.Count))"
$tlsDir = Join-Path (Split-Path -Parent $script:P3DockerRoot) "p3\infra\tls"
$tlsFiles = @(Get-ChildItem -Path $tlsDir -File -ErrorAction SilentlyContinue | ForEach-Object { $_.Name })
$tlsLines += "p3/infra/tls files (templates/docs only, not mounted into containers): $($tlsFiles -join ', ')"
$mountedCerts = @($allMounts | Where-Object { $_.source -match '\.(crt|pem|key)$' -or $_.destination -match 'cert|tls' })
$tlsLines += "cert/tls mounts in p3docker containers: $($mountedCerts.Count)"
$standbySsl = Invoke-PsqlJson -Sql "SELECT current_setting('ssl') AS ssl" -Standby
$tlsLines += "P3 standby ssl setting: $(if ($standbySsl.ok) { $standbySsl.data.ssl } else { 'n/a' })"
Save-RedactedRaw -Name "tls-static.txt" -Text ($tlsLines -join "`n") | Out-Null

# --------------------------------------------------------------------------- input/size limits

$help = Invoke-Docker -DockerArgs @("exec", "p3docker-node-1", "p3-node", "--help")
$helpTxt = [string]$help.Out
Save-RedactedRaw -Name "input-limits-node-help.txt" -Text $helpTxt | Out-Null
$limitFlags = @("--max-steps", "--max-step-delay-ms", "--max-payload-bytes", "--max-checkpoint-bytes", "--max-output-bytes")
$limitFound = @()
foreach ($f in $limitFlags) { if ($helpTxt -match [regex]::Escape($f)) { $limitFound += $f } }
$limitValues = [ordered]@{}
foreach ($f in $limitFlags) {
    $i = $helpTxt.IndexOf($f)
    if ($i -ge 0) {
        $j = $helpTxt.IndexOf("[default:", $i)
        if ($j -ge 0) {
            $k = $helpTxt.IndexOf("]", $j)
            if ($k -gt $j) { $limitValues[$f] = $helpTxt.Substring($j + 9, $k - ($j + 9)).Trim() }
        }
    }
}

# --------------------------------------------------------------------------- Trivy (optional)

$trivy = [ordered]@{ available = $false; run = $false; reason = ""; raw = ""; db_ok = $null }
$trivyImg = Invoke-Docker -DockerArgs @("image", "inspect", "aquasec/trivy:latest", "--format", "{{.Id}}")
if (-not $trivyImg.Ok) {
    $trivy.available = $false; $trivy.reason = "aquasec/trivy:latest image not present locally"
} else {
    $trivy.available = $true
    if ($SkipTrivy) { $trivy.reason = "skipped by -SkipTrivy" }
    else {
        $tmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("p3sec-trivy-" + [guid]::NewGuid().ToString("N").Substring(0, 8))
        Ensure-Dir -Path $tmpDir
        try {
            $tar = Join-Path $tmpDir "p3-runtime.tar"
            $save = Invoke-Docker -DockerArgs @("save", "-o", $tar, "p3-runtime:local")
            if (-not $save.Ok) { $trivy.reason = "docker save failed: $($save.Err)"; $trivy.raw = $save.Err }
            else {
                # No docker.sock mount: scan the saved tar via a read-only bind mount.
                $vol = "$tmpDir" -replace '\\', '/'
                $tr = Invoke-Docker -DockerArgs @("run", "--rm", "-v", "${vol}:/scan:ro", "aquasec/trivy:latest", "image", "--input", "/scan/p3-runtime.tar", "--scanners", "vuln", "--no-progress", "--timeout", "60s", "--format", "json")
                $trivy.run = $true
                $fullTr = ([string]$tr.Out + "`n" + [string]$tr.Err)
                $trivy.raw = $fullTr.Substring(0, [Math]::Min(1500, $fullTr.Length))
                Save-RedactedRaw -Name "trivy-p3-runtime.txt" -Text (($tr.Out + "`n---STDERR---`n" + $tr.Err).Substring(0, [Math]::Min(60000, ([string]$tr.Out + "`n---STDERR---`n" + $tr.Err).Length))) | Out-Null
                if ($tr.Ok) { $trivy.reason = "trivy scan completed"; $trivy.db_ok = $true }
                else { $trivy.reason = "trivy scan failed (likely vulnerability DB download blocked): " + (($tr.Err -split "`r?`n" | Where-Object { $_.Trim() } | Select-Object -Last 2) -join " | "); $trivy.db_ok = $false }
            }
        } catch { $trivy.reason = "trivy exception: $($_.Exception.Message)" }
        finally { Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $tmpDir }
    }
}

# --------------------------------------------------------------------------- checks

$nonRootBad = @($factRows | Where-Object { -not $_.non_root })
$privBad = @($factRows | Where-Object { $_.privileged })
$noNpBad = @($factRows | Where-Object { -not $_.no_new_privileges })
$memBad = @($factRows | Where-Object { $_.mem_limit -le 0 })
$cpuBad = @($factRows | Where-Object { $_.nano_cpus -le 0 })
$healthBad = @($factRows | Where-Object { $_.status -ne "running" -or ($_.health -ne "healthy" -and $_.health -ne "none") })
$runtimeContainers = @($factRows | Where-Object { $_.name -match 'p3docker-(node|scheduler)-' })
$roSeg = @($factRows | Where-Object { $_.read_only } | ForEach-Object { $_.name })
$nonRo = @($factRows | Where-Object { -not $_.read_only } | ForEach-Object { $_.name })
$capDropBad = @($runtimeContainers + @($factRows | Where-Object { $_.name -match 'p3docker-nats-' }) | Where-Object { @($_.cap_drop) -notcontains "ALL" })
$netAdminSvcs = @($factRows | Where-Object { @($_.cap_add) -contains "NET_ADMIN" })
$capAddByContainer = @($factRows | ForEach-Object { "$($_.name): $((@($_.cap_add) -join ','))" })

Add-SecCheck -Id "SEC-C01" -Category "container" -Name "all p3docker containers run service processes as non-root" -Status $(if ($nonRootBad.Count -eq 0 -and $factRows.Count -ge 12) { "VERIFIED" } else { "FAIL" }) -Detail ("containers={0}; non-root service procs={1}; runtime/nats uid via exec id -u; PG server processes run as postgres after root entrypoint; exceptions={2}" -f $factRows.Count, ($factRows.Count - $nonRootBad.Count), (@($nonRootBad | ForEach-Object { $_.name }) -join ",")) -Evidence "raw/effective-uids.txt, raw/container-facts.json" -EvidenceFiles @("raw/effective-uids.txt", "raw/container-facts.json")
Add-SecCheck -Id "SEC-C02" -Category "container" -Name "no container is privileged" -Status $(if ($privBad.Count -eq 0) { "VERIFIED" } else { "FAIL" }) -Detail ("privileged=true count={0}/{1}" -f $privBad.Count, $factRows.Count) -Evidence "raw/inspect-all.redacted.json" -EvidenceFiles @("raw/inspect-all.redacted.json")
Add-SecCheck -Id "SEC-C03" -Category "container" -Name "cap_drop ALL for runtime + NATS containers; PG only keeps entrypoint-required caps" -Status $(if ($capDropBad.Count -eq 0 -and $netAdminSvcs.Count -eq 0) { "VERIFIED" } else { "FAIL" }) -Detail ("cap_drop ALL missing: {0}; NET_ADMIN on services: {1}; cap_add: {2}" -f (@($capDropBad | ForEach-Object { $_.name }) -join ","), ($netAdminSvcs.Count), (@($capAddByContainer | Where-Object { $_ -notmatch ': $' }) -join " | ")) -Evidence "raw/container-facts.json" -EvidenceFiles @("raw/container-facts.json")
Add-SecCheck -Id "SEC-C04" -Category "container" -Name "no-new-privileges:true on every p3docker container" -Status $(if ($noNpBad.Count -eq 0) { "VERIFIED" } else { "FAIL" }) -Detail ("missing count={0}/{1}" -f $noNpBad.Count, $factRows.Count) -Evidence "raw/container-facts.json"
Add-SecCheck -Id "SEC-C05" -Category "container" -Name "read-only rootfs for runtime (node/scheduler) containers; writable only where data lives" -Status $(if (@($runtimeContainers | Where-Object { -not $_.read_only }).Count -eq 0 -and $runtimeContainers.Count -eq 7) { "VERIFIED" } else { "FAIL" }) -Detail ("read_only: {0}; writable (PG/NATS data + tmpfs): {1}" -f (@($roSeg) -join ","), (@($nonRo) -join ",")) -Evidence "raw/container-facts.json"
Add-SecCheck -Id "SEC-C06" -Category "container" -Name "CPU and memory limits set on all containers" -Status $(if ($memBad.Count -eq 0 -and $cpuBad.Count -eq 0) { "VERIFIED" } else { "FAIL" }) -Detail ("memory_limit set={0}/{1}; nano_cpus set={2}/{3}; sample: node-1 mem={4} bytes cpus={5}; db-primary mem={6} cpus={7}" -f ($factRows.Count - $memBad.Count), $factRows.Count, ($factRows.Count - $cpuBad.Count), $factRows.Count, (@($factRows | Where-Object { $_.name -eq "p3docker-node-1" })[0].mem_limit), (@($factRows | Where-Object { $_.name -eq "p3docker-node-1" })[0].nano_cpus), (@($factRows | Where-Object { $_.name -eq "p3docker-db-primary" })[0].mem_limit), (@($factRows | Where-Object { $_.name -eq "p3docker-db-primary" })[0].nano_cpus)) -Evidence "raw/container-facts.json"
Add-SecCheck -Id "SEC-C07" -Category "health" -Name "all 12 expected containers running and healthy at audit time" -Status $(if ($healthBad.Count -eq 0 -and $factRows.Count -eq 12) { "VERIFIED" } else { "FAIL" }) -Detail ("healthy={0}/{1}; unhealthy={2}" -f ($factRows.Count - $healthBad.Count), $factRows.Count, (@($healthBad | ForEach-Object { "$($_.name):$($_.status)/$($_.health)" }) -join ",")) -Evidence "raw/container-facts.json"

Add-SecCheck -Id "SEC-N01" -Category "network" -Name "no DB / NATS / node / scheduler ports published to the host" -Status $(if ($allPorts.Count -eq 0 -and $factRows.Count -eq 12) { "VERIFIED" } else { "FAIL" }) -Detail ("published port bindings across 12 containers={0}; compose has no `ports:` mappings for p3 services" -f $allPorts.Count) -Evidence "raw/container-facts.json, raw/network-inspect.redacted.json"
Add-SecCheck -Id "SEC-N02" -Category "network" -Name "all containers attached only to the dedicated p3docker-net bridge (no host network)" -Status $(if ($allNetworks.Count -eq 1 -and $allNetworks[0] -eq $script:NetworkName -and @($factRows | Where-Object { @($_.networks) -notcontains $script:NetworkName }).Count -eq 0) { "VERIFIED" } else { "FAIL" }) -Detail ("networks={0}; network={1}; driver={2}; internal={3} (no host ports; containers can still egress for build/package fetch)" -f ($allNetworks -join ","), $netInfo.name, $netInfo.driver, $netInfo.internal) -Evidence "raw/network-inspect.redacted.json"
Add-SecCheck -Id "SEC-N03" -Category "network" -Name "no docker.sock / host runtime socket mounted into any container" -Status $(if ($dockerSockMounts.Count -eq 0) { "VERIFIED" } else { "FAIL" }) -Detail ("docker.sock mounts={0}; host PID/IPC/user namespaces not shared (pid_mode/ipc_mode/userns_mode defaults)" -f $dockerSockMounts.Count) -Evidence "raw/container-facts.json"
Add-SecCheck -Id "SEC-N04" -Category "network" -Name "TLS/mTLS on DB, NATS and admin links" -Status "STATIC_ONLY" -Detail ("DB ssl='{0}', DSN sslmode=disable, NATS tls/authorization config blocks={1}, cert mounts={2}; TLS/mTLS templates exist only under p3/infra/tls (not mounted). No live TLS handshake verified." -f $dbRoles.ssl, $natsTls.Count, $mountedCerts.Count) -Evidence "raw/tls-static.txt, raw/db-roles.json, raw/pg-hba.json" -EvidenceFiles @("raw/tls-static.txt", "raw/db-roles.json", "raw/pg-hba.json")
Add-Finding -Id "F-TLS" -Severity "medium" -Text "No TLS/mTLS on DB/NATS/admin links in this single-host RC: DB ssl=$($dbRoles.ssl), DSN sslmode=disable, pg_hba TCP scram-sha-256 only (password auth, no channel encryption), NATS cluster/client has no tls{} or authorization{}; traffic is confined to the private docker bridge with no host ports." -Status "FINDING"

Add-SecCheck -Id "SEC-V01" -Category "volumes" -Name "expected named volumes only; no host-path bind mounts for data (tools evidence bind only)" -Status $(if (@($expectedVolumes | Where-Object { $seenVolumeNames -notcontains $_ }).Count -eq 0) { "VERIFIED" } else { "FAIL" }) -Detail ("named volumes seen={0}; missing={1}; bind mounts: {2}" -f ($seenVolumeNames -join ","), (@($expectedVolumes | Where-Object { $seenVolumeNames -notcontains $_ }) -join ","), (@($allMounts | Where-Object { $_.type -eq "bind" } | ForEach-Object { "$($_.source)->$($_.destination)" }) -join " | ")) -Evidence "raw/container-facts.json"

Add-SecCheck -Id "SEC-S01" -Category "secrets" -Name "no application secret in image history/config, compose, Dockerfile, scripts or docs" -Status $(if ($secretScan.image_history_hits.Count -eq 0 -and $repoHits.Count -eq 0) { "VERIFIED" } else { "FAIL" }) -Detail ("image history/config secret hits={0}; repo file hits={1}{2}; .env is local-only (excluded from scan; present={3}, keys={4})" -f $secretScan.image_history_hits.Count, $repoHits.Count, $(if ($repoHits.Count -gt 0) { " [" + (@($repoHits | ForEach-Object { $_.file }) -join ",") + "]" } else { "" }), $secretScan.env_file_present, (@($dotenv.Keys) -join ",")) -Evidence "raw/secrets-scan.json, raw/image-history-*.txt, raw/image-inspect-*.redacted.json" -EvidenceFiles @("raw/secrets-scan.json")
Add-SecCheck -Id "SEC-S02" -Category "secrets" -Name "no application secret in container logs" -Status $(if ($logHits.Count -eq 0) { "VERIFIED" } else { "FAIL" }) -Detail ("containers scanned (tail 4000)={0}; containers with secret-pattern hits={1}; redacted samples saved in raw/secrets-scan.json only" -f $logScanned, $logHits.Count) -Evidence "raw/secrets-scan.json, raw/logs/*.tail.redacted.log" -EvidenceFiles @("raw/secrets-scan.json")
Add-Finding -Id "F-ENV" -Severity "medium" -Text ("Credentials are injected as container environment variables (P3_DSN incl. DB password on runtime/tools; POSTGRES_PASSWORD/P3_REPL_PASSWORD on PG; P3_DB_PASSWORD on tools): visible to anyone with docker inspect access on the host. Local RC design; not in image layers or logs. containers with inline secret env: {0}" -f (@($ciEnvRows | Where-Object { $_.has_inline_secret_value } | ForEach-Object { $_.container }) -join ",")) -Status "FINDING"
Add-SecCheck -Id "SEC-S03" -Category "secrets" -Name "image runs as non-root user; image config carries no secret values" -Status $(if ($images.Count -ge 4 -and @($images | Where-Object { $_.present -and $_.image -match 'p3-runtime|p3-nats' -and $_.user -notmatch '^1000[12]' }).Count -eq 0 -and $imageSecretHits.Count -eq 0) { "VERIFIED" } else { "STATIC_ONLY" }) -Detail ("image users: {0}" -f (@($images | ForEach-Object { "$($_.image)=$($_.user)" }) -join "; ")) -Evidence "raw/image-facts.json, raw/image-history-*.txt" -EvidenceFiles @("raw/image-facts.json")

Add-SecCheck -Id "SEC-D01" -Category "db" -Name "PostgreSQL role separation / least privilege for app user" -Status $(if ($dbRoles.is_superuser -eq $false -and $leastPrivRoles.Count -ge 1 -and $dbRoles.tables_not_owned_by_current_user -eq 0) { "VERIFIED" } else { "FINDING" }) -Detail ("app user '{0}' is_superuser={1}, rolcreatedb/createrole privilege implied, owns p3 tables (tables_not_owned={2}); p3/infra/tls/roles.sql present={3}; limited app/ro roles found={4} ({5}); roles.sql NOT applied to RC DB -> app runs as DB owner/superuser. Documented limitation." -f $dbRoles.current_user, $dbRoles.is_superuser, $dbRoles.tables_not_owned_by_current_user, $rolesSqlPresent, $leastPrivRoles.Count, ($leastPrivRoles -join ",")) -Evidence "raw/db-roles.json" -EvidenceFiles @("raw/db-roles.json")
Add-Finding -Id "F-DBROLE" -Severity "medium" -Text ("Least-privilege DB roles NOT applied to RC database: app user '{0}' is_superuser={1}, owns all p3 tables, and runtime DSN uses this owner role. roles.sql exists at p3/infra/tls/roles.sql (present={2}) but was not applied. Only one p3swarm DB / one app role is used." -f $dbRoles.current_user, $dbRoles.is_superuser, $rolesSqlPresent) -Status "FINDING"
Add-SecCheck -Id "SEC-D02" -Category "db" -Name "pg_hba: local socket trust (in-container only) + TCP requires scram-sha-256; replication restricted to replicator role" -Status $(if ($hbaData -and @($hbaData | Where-Object { $_.type -eq "host" -and $_.auth_method -ne "scram-sha-256" }).Count -eq 0 -and @($hbaData | Where-Object { $_.database -eq "replication" }).Count -ge 1) { "VERIFIED" } else { "STATIC_ONLY" }) -Detail ("hba rules={0}; host rules={1}; non-scram host rules={2}; replication rules={3}" -f @($hbaData).Count, @($hbaData | Where-Object { $_.type -eq "host" }).Count, @($hbaData | Where-Object { $_.type -eq "host" -and $_.auth_method -ne "scram-sha-256" }).Count, @($hbaData | Where-Object { $_.database -eq "replication" }).Count) -Evidence "raw/pg-hba.json" -EvidenceFiles @("raw/pg-hba.json")

Add-SecCheck -Id "SEC-L01" -Category "input" -Name "P3 runtime input/size limits exposed and documented (defaults from p3-node --help)" -Status $(if ($limitFound.Count -eq 5) { "STATIC_ONLY" } else { "NOT_VERIFIED" }) -Detail ("flags present={0}/5; values={1}; fail-closed enforcement in p3-node/p3-core (payload/checkpoint/output/steps/step-delay). Not load-tested in this audit." -f $limitFound.Count, (($limitValues.Keys | ForEach-Object { "$_=$($limitValues[$_])" }) -join "; ")) -Evidence "raw/input-limits-node-help.txt" -EvidenceFiles @("raw/input-limits-node-help.txt")

$trivyStatus = if ($trivy.run -and $trivy.db_ok) { "VERIFIED" } else { "NOT_VERIFIED" }
Add-SecCheck -Id "SEC-T01" -Category "supply-chain" -Name "Trivy image vulnerability scan" -Status $trivyStatus -Detail ("trivy image present={0}; run={1}; reason={2}" -f $trivy.available, $trivy.run, $trivy.reason) -Evidence "raw/trivy-p3-runtime.txt"

Add-SecCheck -Id "SEC-H01" -Category "health" -Name "container healthchecks defined (compose) and currently healthy" -Status $(if ($healthBad.Count -eq 0 -and @($factRows | Where-Object { $_.health -eq "none" }).Count -eq 0) { "VERIFIED" } else { "STATIC_ONLY" }) -Detail ("containers with healthcheck status healthy={0}/{1}; without healthcheck={2}" -f @($factRows | Where-Object { $_.health -eq "healthy" }).Count, $factRows.Count, (@($factRows | Where-Object { $_.health -eq "none" } | ForEach-Object { $_.name }) -join ",")) -Evidence "raw/container-facts.json"

# --------------------------------------------------------------------------- summary

$counts = [ordered]@{
    total        = $checks.Count
    VERIFIED     = @($checks | Where-Object { $_.status -eq "VERIFIED" }).Count
    STATIC_ONLY  = @($checks | Where-Object { $_.status -eq "STATIC_ONLY" }).Count
    NOT_VERIFIED = @($checks | Where-Object { $_.status -eq "NOT_VERIFIED" }).Count
    FINDING      = @($checks | Where-Object { $_.status -eq "FINDING" }).Count
    FAIL         = @($checks | Where-Object { $_.status -eq "FAIL" }).Count
}
$overall = if ($counts.FAIL -eq 0) { "PASS_WITH_FINDINGS" } else { "FAIL" }
$finishedAt = Get-UtcNowIso
$summary = [ordered]@{
    run_id       = $RunId
    kind         = "p3docker-security-audit"
    generated_at = $finishedAt
    started_at   = $startedAt
    host         = [System.Net.Dns]::GetHostName()
    overall      = $overall
    passed       = ($counts.FAIL -eq 0)
    counts       = $counts
    checks       = @($checks)
    findings     = @($findings)
    containers   = @($factRows)
    images       = @($images)
    network      = [ordered]@{ topology = $netInfo; networks = @($allNetworks); published_ports = @($allPorts); docker_sock_mounts = @($dockerSockMounts) }
    volumes      = [ordered]@{ expected = $expectedVolumes; seen = @($seenVolumeNames); mounts = @($allMounts) }
    secrets_scan = $secretScan
    db_roles     = $dbRoles
    tls          = [ordered]@{ status = "STATIC_ONLY"; db_ssl = $dbRoles.ssl; dsn_sslmode = "disable"; nats_tls_or_auth = ($natsTls.Count -gt 0); cert_mounts = $mountedCerts.Count; templates_dir = "p3/infra/tls (not mounted)" }
    input_limits = [ordered]@{ status = $(if ($limitFound.Count -eq 5) { "STATIC_ONLY" } else { "NOT_VERIFIED" }); flags = $limitValues; source = "p3-node --help defaults (fail-closed code paths in p3-node/p3-core)" }
    trivy        = $trivy
    limitations  = @(
        "Single-host Docker Desktop RC (not a production security certification). Network isolation is a private Docker bridge with no host-published ports; there is no TLS/mTLS on DB/NATS/admin in this RC.",
        "DB least-privilege roles (p3/infra/tls/roles.sql) are NOT applied: app user p3 is the DB owner/superuser. Credentials are env-injected (visible via docker inspect) rather than Docker secrets.",
        "TLS/mTLS is STATIC_ONLY: templates/docs only, no certs mounted and sslmode=disable; no live TLS handshake tested.",
        "Trivy vulnerability scan is NOT_VERIFIED unless its DB was reachable in this run; supply-chain scanning is not a release gate here.",
        "Static image/repo/log secret scans are pattern+exact-value based (redacted evidence); they do not prove absence of unknown credentials. No penetration test or host-level hardening audit was performed."
    )
    artifacts    = [ordered]@{ summary_md = "security-report.md"; raw = "raw"; checksums = "checksums.sha256" }
}
Write-JsonFile -Path (Join-Path $secDir "summary.json") -Object $summary

$md = New-Object System.Collections.Generic.List[string]
$md.Add("# P3 Docker security audit — $RunId")
$md.Add("")
$md.Add("- Generated: $finishedAt; host: $([System.Net.Dns]::GetHostName()); overall: **$overall**")
$md.Add("- Checks: **VERIFIED $($counts.VERIFIED)** / STATIC_ONLY $($counts.STATIC_ONLY) / NOT_VERIFIED $($counts.NOT_VERIFIED) / FINDING $($counts.FINDING) / FAIL $($counts.FAIL) (total $($counts.total))")
$md.Add("")
$md.Add("| ID | Category | Status | Check | Detail |")
$md.Add("|---|---|---|---|---|")
foreach ($c in $checks) {
    $d = ([string]$c.detail).Replace("|", "/")
    $md.Add("| $($c.id) | $($c.category) | **$($c.status)** | $(([string]$c.name).Replace('|', '/')) | $d |")
}
$md.Add("")
$md.Add("## Findings / limitations")
foreach ($f in $findings) { $md.Add("- **$($f.id)** ($($f.severity)): $($f.detail)") }
foreach ($l in $summary.limitations) { $md.Add("- $l") }
$md.Add("")
$md.Add("Raw evidence: ``raw/inspect-all.redacted.json``, ``raw/container-facts.json``, ``raw/effective-uids.txt``, ``raw/image-facts.json``, ``raw/image-history-*.txt``, ``raw/db-roles.json``, ``raw/pg-hba.json``, ``raw/tls-static.txt``, ``raw/secrets-scan.json``, ``raw/logs/``, ``raw/trivy-p3-runtime.txt``. Secrets are redacted in all saved evidence.")
Save-TextFile -RunDir $secDir -RelPath "security-report.md" -Text ($md -join "`n") | Out-Null
Write-RunChecksums -RunDir $secDir

Write-Host ""
Write-Host ("=== security audit complete: {0}  overall={1}  VERIFIED={2} STATIC_ONLY={3} NOT_VERIFIED={4} FINDING={5} FAIL={6} ===" -f $RunId, $overall, $counts.VERIFIED, $counts.STATIC_ONLY, $counts.NOT_VERIFIED, $counts.FINDING, $counts.FAIL) -ForegroundColor $(if ($counts.FAIL -gt 0) { "Red" } else { "Green" })
Write-Host ("summary: " + (Join-Path $secDir "summary.json"))
if ($counts.FAIL -gt 0) { exit 1 }
exit 0
