#requires -Version 5.1
<#
  fault_suite_lib.ps1 — shared helpers for the P3 Docker fault suite.

  Host-side only: every interaction uses the Docker CLI (`docker ...`,
  `docker compose ... run p3-tools ...`, `docker exec ... psql`) plus
  `docker run --network container:<target> --cap-add NET_ADMIN p3-netfault:local`.
  No docker.sock mount, no host firewall/routing changes, no host network
  namespace, no direct PostgreSQL TCP connection from the host.

  Dot-sourced by fault-suite.ps1. `$script:P3DockerRoot` is the p3-docker dir.
#>

$script:P3DockerRoot = Split-Path -Parent $PSScriptRoot
$script:ComposeProject = "p3docker"
$script:NetworkName = "p3docker-net"
$script:NetfaultImage = "p3-netfault:local"
$script:DbPrimary = "p3docker-db-primary"
$script:DbStandby = "p3docker-db-standby"
$script:NodeContainers = @("p3docker-node-1", "p3docker-node-2", "p3docker-node-3", "p3docker-node-4")
$script:SchedulerContainers = @("p3docker-scheduler-1", "p3docker-scheduler-2", "p3docker-scheduler-3")
$script:NatsContainers = @("p3docker-nats-1", "p3docker-nats-2", "p3docker-nats-3")
$script:ExpectedContainers = @($script:DbPrimary, $script:DbStandby) + $script:NatsContainers + $script:SchedulerContainers + $script:NodeContainers
$script:AdminPorts = @{
    "p3docker-node-1" = 19201; "p3docker-node-2" = 19202; "p3docker-node-3" = 19203; "p3docker-node-4" = 19204;
    "p3docker-scheduler-1" = 19301; "p3docker-scheduler-2" = 19302; "p3docker-scheduler-3" = 19303
}
$script:NodeIds = @{ "p3docker-node-1" = "p3-node-1"; "p3docker-node-2" = "p3-node-2"; "p3docker-node-3" = "p3-node-3"; "p3docker-node-4" = "p3-node-4" }
$script:SchedulerIds = @{ "p3docker-scheduler-1" = "p3-scheduler-1"; "p3docker-scheduler-2" = "p3-scheduler-2"; "p3docker-scheduler-3" = "p3-scheduler-3" }

# --------------------------------------------------------------------------- time

function Get-UtcNowMs {
    return [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
}

function Format-UtcMs {
    param([long]$Ms)
    return [DateTimeOffset]::FromUnixTimeMilliseconds($Ms).UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ss.fffZ")
}

function Get-UtcNowIso {
    return [DateTimeOffset]::UtcNow.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ss.fffZ")
}

function Get-MsBetween {
    param([string]$FromIso, [string]$ToIso)
    try {
        $a = [DateTimeOffset]::Parse($FromIso).ToUnixTimeMilliseconds()
        $b = [DateTimeOffset]::Parse($ToIso).ToUnixTimeMilliseconds()
        return [int]($b - $a)
    } catch { return $null }
}

# --------------------------------------------------------------------------- env

function Read-DotEnv {
    param([string]$Path = (Join-Path $script:P3DockerRoot ".env"))
    $map = @{}
    if (Test-Path $Path) {
        foreach ($line in Get-Content -Path $Path -ErrorAction SilentlyContinue) {
            if ($line -match '^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$') {
                $k = $matches[1]; $v = $matches[2].Trim()
                if (($v.StartsWith('"') -and $v.EndsWith('"')) -or ($v.StartsWith("'") -and $v.EndsWith("'"))) {
                    $v = $v.Substring(1, $v.Length - 2)
                }
                $map[$k] = $v
            }
        }
    }
    return $map
}

# --------------------------------------------------------------------------- process

function Invoke-Proc {
    <# Run a native executable with an argv array, capturing stdout/stderr separately. #>
    param([string]$FilePath, [string[]]$ArgList = @(), [string]$StdInText = $null)
    $tmpOut = [System.IO.Path]::GetTempFileName()
    $tmpErr = [System.IO.Path]::GetTempFileName()
    $oldPref = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        if ($null -ne $StdInText) {
            $StdInText | & $FilePath @ArgList 2> $tmpErr | Out-File -FilePath $tmpOut -Encoding utf8
        } else {
            & $FilePath @ArgList 2> $tmpErr | Out-File -FilePath $tmpOut -Encoding utf8
        }
        $code = $LASTEXITCODE
        if ($null -eq $code) { $code = 0 }
        $out = if (Test-Path $tmpOut) { [System.IO.File]::ReadAllText($tmpOut) } else { "" }
        $err = if (Test-Path $tmpErr) { [System.IO.File]::ReadAllText($tmpErr) } else { "" }
        return [pscustomobject]@{
            ExitCode = [int]$code
            Out      = $out.TrimEnd("`r", "`n")
            Err      = $err.TrimEnd("`r", "`n")
            Ok       = ([int]$code -eq 0)
        }
    } catch {
        return [pscustomobject]@{ ExitCode = 127; Out = ""; Err = $_.Exception.Message; Ok = $false }
    } finally {
        $ErrorActionPreference = $oldPref
        Remove-Item -Force -ErrorAction SilentlyContinue $tmpOut, $tmpErr
    }
}

function Invoke-Docker {
    param([string[]]$DockerArgs = @(), [string]$StdInText = $null)
    if ($null -ne $StdInText) {
        return Invoke-Proc -FilePath "docker" -ArgList $DockerArgs -StdInText $StdInText
    }
    return Invoke-Proc -FilePath "docker" -ArgList $DockerArgs
}

# --------------------------------------------------------------------------- SQL (inside DB container, local trust socket; no password on argv)

function Invoke-Psql {
    param(
        [Parameter(Mandatory = $true)][string]$Sql,
        [string]$Container = $script:DbPrimary,
        [switch]$Standby
    )
    if ($Standby) { $Container = $script:DbStandby }
    # Local unix-socket auth is `trust` inside the postgres container (pg_hba.conf);
    # the script never passes PGPASSWORD or the DSN on any command line.
    return Invoke-Docker -DockerArgs @("exec", "-i", $Container, "psql", "-U", "p3", "-d", "p3swarm", "-X", "-q", "-v", "ON_ERROR_STOP=1", "-tA", "-c", $Sql)
}

function Invoke-PsqlJson {
    param(
        [Parameter(Mandatory = $true)][string]$Sql,
        [string]$Container = $script:DbPrimary,
        [switch]$Standby
    )
    $r = Invoke-Psql -Sql $Sql -Container $Container -Standby:$Standby
    if (-not $r.Ok) {
        return [pscustomobject]@{ ok = $false; error = $r.Err; raw = $r.Out; exit = $r.ExitCode }
    }
    $text = ($r.Out | Out-String).Trim()
    if (-not $text) { return [pscustomobject]@{ ok = $false; error = "empty psql output"; raw = ""; exit = $r.ExitCode } }
    try {
        $obj = $text | ConvertFrom-Json
        return [pscustomobject]@{ ok = $true; data = $obj; raw = $text; exit = 0 }
    } catch {
        return [pscustomobject]@{ ok = $false; error = "JSON parse: $($_.Exception.Message)"; raw = $text; exit = 0 }
    }
}

# --------------------------------------------------------------------------- tools (one-shot compose run)

function Invoke-Tools {
    <# Run p3-docker-tools through `docker compose --profile tools run --rm --no-deps -T p3-tools <args>`. #>
    param([Parameter(Mandatory = $true)][string[]]$ToolArgs)
    $composeFile = Join-Path $script:P3DockerRoot "compose.yaml"
    $envFile = Join-Path $script:P3DockerRoot ".env"
    $all = @("compose", "-p", $script:ComposeProject, "-f", $composeFile, "--project-directory", $script:P3DockerRoot, "--env-file", $envFile, "--profile", "tools", "run", "--rm", "--no-deps", "-T", "p3-tools") + $ToolArgs
    $r = Invoke-Docker -DockerArgs $all
    return (Convert-ToolResult -ProcResult $r)
}

function Convert-ToolResult {
    param([Parameter(Mandatory = $true)]$ProcResult)
    $json = $null
    $raw = $ProcResult.Out
    if ($raw) {
        $t = $raw.Trim()
        try { $json = $t | ConvertFrom-Json } catch {
            # tolerate a leading compose notice line: take the last JSON-looking line
            $lines = @($t -split "`r?`n" | Where-Object { $_.Trim().StartsWith("{") -and $_.Trim().EndsWith("}") })
            if ($lines.Count -gt 0) { try { $json = ($lines[-1]) | ConvertFrom-Json } catch { $json = $null } }
        }
    }
    if ($null -eq $json -and $ProcResult.Err) {
        $lines = @($ProcResult.Err -split "`r?`n" | Where-Object { $_.Trim().StartsWith("{") -and $_.Trim().EndsWith("}") })
        if ($lines.Count -gt 0) { try { $json = ($lines[-1]) | ConvertFrom-Json } catch { $json = $null } }
    }
    $ok = ($ProcResult.ExitCode -eq 0) -and ($null -ne $json)
    if ($null -ne $json -and $null -ne $json.ok -and -not $json.ok) { $ok = $false }
    return [pscustomobject]@{
        ExitCode = $ProcResult.ExitCode
        Ok       = [bool]$ok
        Json     = $json
        Out      = $ProcResult.Out
        Err      = $ProcResult.Err
    }
}

# --------------------------------------------------------------------------- docker state

function Get-ContainerState {
    param([Parameter(Mandatory = $true)][string]$Name)
    $r = Invoke-Docker -DockerArgs @("inspect", $Name)
    if (-not $r.Ok) {
        return [pscustomobject]@{ Name = $Name; Exists = $false; Status = "missing"; Health = "missing"; Pid = 0; RestartCount = 0; Policy = "missing"; StartedAt = $null; FinishedAt = $null; ExitCode = $null; Error = $r.Err }
    }
    try {
        $j = $r.Out | ConvertFrom-Json
        $c = @($j)[0]
        $health = "none"
        if ($null -ne $c.State.Health) { $health = [string]$c.State.Health.Status }
        return [pscustomobject]@{
            Name         = $Name
            Exists       = $true
            Status       = [string]$c.State.Status
            Health       = $health
            Pid          = [int]$c.State.Pid
            RestartCount = [int]$c.RestartCount
            Policy       = [string]$c.HostConfig.RestartPolicy.Name
            StartedAt    = [string]$c.State.StartedAt
            FinishedAt   = [string]$c.State.FinishedAt
            ExitCode     = $c.State.ExitCode
            BootId       = $null
            Error        = $null
        }
    } catch {
        return [pscustomobject]@{ Name = $Name; Exists = $false; Status = "inspect-error"; Health = "unknown"; Pid = 0; RestartCount = 0; Policy = "unknown"; StartedAt = $null; FinishedAt = $null; ExitCode = $null; Error = $_.Exception.Message }
    }
}

function Get-ContainerIp {
    param([Parameter(Mandatory = $true)][string]$Name, [string]$Network = $script:NetworkName)
    $r = Invoke-Docker -DockerArgs @("inspect", "-f", "{{(index .NetworkSettings.Networks `"$Network`").IPAddress}}", $Name)
    if ($r.Ok) { return $r.Out.Trim() }
    return ""
}

function Test-NetworkConnected {
    param([Parameter(Mandatory = $true)][string]$Name, [string]$Network = $script:NetworkName)
    $r = Invoke-Docker -DockerArgs @("inspect", "-f", "{{json .NetworkSettings.Networks}}", $Name)
    if (-not $r.Ok) { return $false }
    return ($r.Out -match [regex]::Escape($Network))
}

function Wait-ContainerHealthy {
    param([string]$Name, [int]$TimeoutSec = 90, [int]$MinRestartCount = -1, [switch]$AllowRestart)
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $last = $null
    while ($sw.Elapsed.TotalSeconds -lt $TimeoutSec) {
        $st = Get-ContainerState -Name $Name
        $last = $st
        $healthOk = ($st.Health -eq "healthy" -or $st.Health -eq "none")
        $restartOk = $true
        if ($MinRestartCount -ge 0) { $restartOk = ($st.RestartCount -ge $MinRestartCount) }
        if ($st.Status -eq "running" -and $healthOk -and $restartOk) {
            return [pscustomobject]@{ ok = $true; elapsed_ms = [int]$sw.ElapsedMilliseconds; state = $st }
        }
        Start-Sleep -Milliseconds 400
    }
    return [pscustomobject]@{ ok = $false; elapsed_ms = [int]$sw.ElapsedMilliseconds; state = $last }
}

function Wait-ContainerRunning {
    param([string]$Name, [int]$TimeoutSec = 30, [int]$NotPid = -1)
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $last = $null
    while ($sw.Elapsed.TotalSeconds -lt $TimeoutSec) {
        $st = Get-ContainerState -Name $Name
        $last = $st
        if ($st.Status -eq "running" -and ($NotPid -lt 0 -or $st.Pid -ne $NotPid)) {
            return [pscustomobject]@{ ok = $true; elapsed_ms = [int]$sw.ElapsedMilliseconds; state = $st }
        }
        Start-Sleep -Milliseconds 250
    }
    return [pscustomobject]@{ ok = $false; elapsed_ms = [int]$sw.ElapsedMilliseconds; state = $last }
}

function Set-ContainerRestartPolicy {
    <# Set a container's Docker restart policy (e.g. "no" during a hold-down window, "unless-stopped" to restore). #>
    param([Parameter(Mandatory = $true)][string]$Name, [Parameter(Mandatory = $true)][string]$Policy)
    return (Invoke-Docker -DockerArgs @("update", "--restart=$Policy", $Name))
}

function Wait-ContainersExited {
    <# Wait until every named container is in state "exited" and stays exited for StableMs (guards against auto-restart). #>
    param([string[]]$Names = @(), [int]$TimeoutSec = 12, [int]$StableMs = 400)
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $stableSince = $null
    $statuses = @{}
    while ($sw.Elapsed.TotalSeconds -lt $TimeoutSec) {
        $allExited = $true
        foreach ($n in $Names) {
            $st = Get-ContainerState -Name $n
            $statuses[$n] = $st.Status
            if ($st.Status -ne "exited") { $allExited = $false }
        }
        if ($allExited) {
            if ($null -eq $stableSince) { $stableSince = Get-Date }
            if (((Get-Date) - $stableSince).TotalMilliseconds -ge $StableMs) {
                return [pscustomobject]@{ ok = $true; statuses = $statuses; elapsed_ms = [int]$sw.ElapsedMilliseconds }
            }
        } else {
            $stableSince = $null
        }
        Start-Sleep -Milliseconds 120
    }
    return [pscustomobject]@{ ok = $false; statuses = $statuses; elapsed_ms = [int]$sw.ElapsedMilliseconds }
}

# --------------------------------------------------------------------------- netfault + probes

function Invoke-Netfault {
    <# Run a shell snippet in the target container's network namespace. #>
    param([Parameter(Mandatory = $true)][string]$Target, [Parameter(Mandatory = $true)][string]$Shell)
    return Invoke-Docker -DockerArgs @("run", "--rm", "--network", "container:$Target", "--cap-add", "NET_ADMIN", $script:NetfaultImage, $Shell)
}

function Reset-TargetNetfault {
    param([string]$Target)
    $r = Invoke-Netfault -Target $Target -Shell "tc qdisc del dev eth0 root 2>/dev/null; iptables -F OUTPUT 2>/dev/null; iptables -F INPUT 2>/dev/null; true"
    return $r
}

function Get-PingStats {
    param([string]$Target, [string]$PeerIp, [int]$Count = 8, [int]$TimeoutSec = 25)
    $r = Invoke-Netfault -Target $Target -Shell "ping -c $Count -q -W 2 -i 0.2 $PeerIp 2>&1"
    $text = $r.Out
    $loss = $null; $avg = $null; $min = $null; $max = $null; $recv = $null
    if ($text -match '(\d+) packets transmitted, (\d+) (?:packets )?received') {
        $recv = [int]$matches[2]
    }
    if ($text -match '([0-9.]+)% packet loss') { $loss = [double]$matches[1] }
    if ($text -match 'rtt min/avg/max(?:/mdev)? = ([0-9.]+)/([0-9.]+)/([0-9.]+)') {
        $min = [double]$matches[1]; $avg = [double]$matches[2]; $max = [double]$matches[3]
    }
    return [pscustomobject]@{ target = $Target; peer = $PeerIp; count = $Count; received = $recv; loss_pct = $loss; rtt_min_ms = $min; rtt_avg_ms = $avg; rtt_max_ms = $max; raw = $text; exit = $r.ExitCode }
}

function Get-TcpConnectProbe {
    <# TCP connect latency from inside the target's network namespace using bash /dev/tcp. #>
    param([string]$Target, [string]$HostName, [int]$Port, [double]$TimeoutSec = 3.0, [string]$Label = "")
    $t = ([string]$TimeoutSec).Replace(",", ".")
    $shell = @"
st=`$EPOCHREALTIME; timeout $t bash -c 'exec 3<>/dev/tcp/$HostName/$Port' 2>/dev/null; rc=`$?; en=`$EPOCHREALTIME; awk -v s="`$st" -v e="`$en" -v rc="`$rc" 'BEGIN{printf "rc=%d connect_ms=%.1f\n", rc, (e-s)*1000}'
"@
    $r = Invoke-Netfault -Target $Target -Shell $shell
    $rc = $null; $ms = $null
    $text = $r.Out.Trim()
    if ($text -match 'rc=(-?\d+) connect_ms=([0-9.]+)') { $rc = [int]$matches[1]; $ms = [double]$matches[2] }
    return [pscustomobject]@{ target = $Target; peer = "${HostName}:${Port}"; label = $Label; reachable = ($rc -eq 0); rc = $rc; connect_ms = $ms; raw = $text; exit = $r.ExitCode }
}

function Get-HttpProbe {
    <# HTTP probe from inside the target's network namespace (curl). #>
    param([string]$Target, [string]$Url, [double]$TimeoutSec = 3.0)
    $t = ([string]$TimeoutSec).Replace(",", ".")
    $r = Invoke-Netfault -Target $Target -Shell "curl -sS -m $t -o /dev/null -w 'http=%{http_code} time_total=%{time_total}' '$Url' 2>&1"
    $code = $null; $total = $null
    if ($r.Out -match 'http=(\d+) time_total=([0-9.]+)') { $code = [int]$matches[1]; $total = [double]$matches[2] }
    return [pscustomobject]@{ target = $Target; url = $Url; http_code = $code; time_total_s = $total; reachable = ($code -ge 200 -and $code -lt 400); raw = $r.Out.Trim(); exit = $r.ExitCode }
}

function Invoke-Admin {
    <# GET an admin endpoint from inside a p3 runtime container (loopback-only bind). #>
    param([string]$Container, [int]$Port, [string]$Path = "/health")
    # The slim runtime image has bash but no curl/wget; use bash /dev/tcp for the loopback GET.
    $shebang = "exec 3<>/dev/tcp/127.0.0.1/$Port || exit 1; printf 'GET $Path HTTP/1.0\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n' >&3; cat <&3"
    $r = Invoke-Docker -DockerArgs @("exec", $Container, "bash", "-c", $shebang)
    $body = $r.Out
    if ($r.Out -match "(?s)^HTTP/\d\.\d\s+(\d+)[^\r\n]*\r?\n.*?\r?\n\r?\n(.*)$") {
        $code = [int]$matches[1]
        $body = $matches[2].Trim()
        $ok = ($code -ge 200 -and $code -lt 300)
    } else {
        $code = 0
        $ok = $false
    }
    $json = $null
    if ($ok) { try { $json = $body | ConvertFrom-Json } catch { $json = $null } }
    return [pscustomobject]@{ ok = $ok; http_code = $code; container = $Container; path = $Path; raw = $body; err = $r.Err; json = $json; exit = $r.ExitCode }
}

function Wait-AdminReady {
    param([string]$Container, [int]$Port, [int]$TimeoutSec = 45)
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    while ($sw.Elapsed.TotalSeconds -lt $TimeoutSec) {
        $h = Invoke-Admin -Container $Container -Port $Port -Path "/health"
        if ($h.ok) { return [pscustomobject]@{ ok = $true; elapsed_ms = [int]$sw.ElapsedMilliseconds; health = $h } }
        Start-Sleep -Milliseconds 400
    }
    return [pscustomobject]@{ ok = $false; elapsed_ms = [int]$sw.ElapsedMilliseconds; health = $null }
}

# --------------------------------------------------------------------------- baseline restore

function Restore-Baseline {
    <# Reconnect any disconnected node, start stopped p3docker containers, wait healthy, clear netfault. #>
    param([string]$Tag = "restore", [int]$TimeoutSec = 150, [switch]$ResetNetfault)
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $actions = @()
    # One batch inspect (fast) instead of 12 separate docker CLI calls.
    $fmt = "{{.Name}}|{{.State.Status}}|{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}|{{.State.Pid}}|{{.RestartCount}}|{{.HostConfig.RestartPolicy.Name}}"
    $batch = Invoke-Docker -DockerArgs (@("inspect", "--format", $fmt) + $script:ExpectedContainers)
    $states = @{}
    if ($batch.Ok) {
        foreach ($line in @($batch.Out -split "`r?`n")) {
            if (-not $line.Trim()) { continue }
            $p = $line -split '\|'
            if ($p.Count -ge 6) { $states[$p[0].TrimStart("/")] = [pscustomobject]@{ Status = $p[1]; Health = $p[2]; Pid = [int]$p[3]; RestartCount = [int]$p[4]; Policy = $p[5] } }
        }
    }
    # Never leave a container with a non-standard restart policy after a fault
    # (e.g. DOCKER-CHK01/C03 temporarily set --restart=no on the stopped owner).
    foreach ($c in $script:ExpectedContainers) {
        $st = $states[$c]
        if ($null -ne $st -and $st.Policy -and $st.Policy -ne "unless-stopped") {
            $r = Set-ContainerRestartPolicy -Name $c -Policy "unless-stopped"
            if ($r.Ok) { $actions += "restart-policy unless-stopped $c (was $($st.Policy))" }
        }
    }
    # Reconnect any node missing from the p3docker network (one network inspect).
    $netr = Invoke-Docker -DockerArgs @("network", "inspect", "-f", "{{json .Containers}}", $script:NetworkName)
    $attached = @()
    if ($netr.Ok) { try { $attached = @(($netr.Out | ConvertFrom-Json).PSObject.Properties | ForEach-Object { $_.Value.Name }) } catch { } }
    foreach ($n in $script:NodeContainers) {
        if ($attached.Count -gt 0 -and $attached -notcontains $n) {
            $r = Invoke-Docker -DockerArgs @("network", "connect", $script:NetworkName, $n)
            $actions += "network connect $n -> exit $($r.ExitCode)"
        }
    }
    $deadline = (Get-Date).AddSeconds($TimeoutSec)
    $unhealthy = @()
    do {
        $unhealthy = @()
        foreach ($c in $script:ExpectedContainers) {
            $st = $states[$c]
            if ($null -eq $st -or $st.Status -ne "running") {
                $r = Invoke-Docker -DockerArgs @("start", $c)
                if ($r.Ok) { $actions += "docker start $c" }
            } elseif ($st.Health -ne "healthy" -and $st.Health -ne "none") {
                $unhealthy += $c
            }
        }
        if ($unhealthy.Count -eq 0 -and @($actions | Where-Object { $_ -like "docker start*" }).Count -eq 0) { break }
        Start-Sleep -Milliseconds 700
        $batch2 = Invoke-Docker -DockerArgs (@("inspect", "--format", $fmt) + $script:ExpectedContainers)
        if ($batch2.Ok) {
            $states = @{}
            foreach ($line in @($batch2.Out -split "`r?`n")) {
                if (-not $line.Trim()) { continue }
                $p = $line -split '\|'
                if ($p.Count -ge 6) { $states[$p[0].TrimStart("/")] = [pscustomobject]@{ Status = $p[1]; Health = $p[2]; Pid = [int]$p[3]; RestartCount = [int]$p[4]; Policy = $p[5] } }
            }
        }
        $unhealthy = @()
        $needStart = @()
        foreach ($c in $script:ExpectedContainers) {
            $st = $states[$c]
            if ($null -eq $st -or $st.Status -ne "running") { $needStart += $c; $unhealthy += $c }
            elseif ($st.Health -ne "healthy" -and $st.Health -ne "none") { $unhealthy += $c }
        }
        foreach ($c in $needStart) {
            $r = Invoke-Docker -DockerArgs @("start", $c)
            if ($r.Ok) { $actions += "docker start $c" }
        }
    } while ((Get-Date) -lt $deadline)
    if ($ResetNetfault) {
        foreach ($n in $script:NodeContainers) {
            if ($attached.Count -eq 0 -or $attached -contains $n) { Reset-TargetNetfault -Target $n | Out-Null }
        }
    }
    return [pscustomobject]@{
        ok           = ($unhealthy.Count -eq 0)
        elapsed_ms   = [int]$sw.ElapsedMilliseconds
        actions      = @($actions)
        unhealthy    = @($unhealthy)
        checked_at   = Get-UtcNowIso
    }
}

# --------------------------------------------------------------------------- evidence helpers

function Ensure-Dir {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { New-Item -ItemType Directory -Path $Path -Force | Out-Null }
}

function Protect-P3Secrets {
    <# Redact the local .env DB/replication passwords and any DSN credential from saved evidence text. #>
    param([AllowNull()][AllowEmptyString()][string]$Text)
    if ($null -eq $Text) { return "" }
    $t = [string]$Text
    if ($null -eq $script:P3SecretValues) {
        $m = Read-DotEnv
        $script:P3SecretValues = @($m['P3_DB_PASSWORD'], $m['P3_REPL_PASSWORD']) | Where-Object { $_ -and $_.Length -ge 4 }
    }
    foreach ($s in @($script:P3SecretValues)) {
        if ($s) { $t = $t.Replace($s, '***REDACTED***') }
    }
    $t = [regex]::Replace($t, '(?i)(postgres(?:ql)?://[^:\s/@]+:)[^@\s]+(@)', '${1}***REDACTED***${2}')
    return $t
}

function Save-TextFile {
    param([string]$RunDir, [string]$RelPath, [string]$Text)
    $full = Join-Path $RunDir $RelPath
    Ensure-Dir -Path (Split-Path -Parent $full)
    $enc = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($full, (Protect-P3Secrets -Text ([string]$Text)), $enc)
    return $RelPath
}

function Write-JsonFile {
    param([string]$Path, $Object, [int]$Depth = 40)
    Ensure-Dir -Path (Split-Path -Parent $Path)
    $json = $Object | ConvertTo-Json -Depth $Depth
    $enc = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($Path, $json, $enc)
}

function Save-Raw {
    param([string]$RunDir, [string]$Name, [string]$Text)
    return (Save-TextFile -RunDir $RunDir -RelPath "raw/$Name" -Text $Text)
}

function Save-RawJson {
    param([string]$RunDir, [string]$Name, $Object)
    $text = if ($Object -is [string]) { $Object } else { $Object | ConvertTo-Json -Depth 40 }
    return (Save-TextFile -RunDir $RunDir -RelPath "raw/$Name" -Text $text)
}

function Save-ContainerLogs {
    param([string]$RunDir, [string]$Id, [string[]]$Containers, [string]$SinceIso = "")
    $files = @()
    foreach ($c in $Containers) {
        $a = @("logs", "--timestamps")
        if ($SinceIso) { $a += @("--since", $SinceIso) }
        $a += $c
        $r = Invoke-Docker -DockerArgs $a
        $text = [string]$r.Out
        if ($r.Err) { $text += "`n---STDERR---`n" + $r.Err }
        $rel = Save-TextFile -RunDir $RunDir -RelPath "raw/$Id-$c.log" -Text $text
        $files += $rel
    }
    return $files
}

function Save-Inspect {
    param([string]$RunDir, [string]$Id, [string[]]$Containers)
    $files = @()
    foreach ($c in $Containers) {
        $r = Invoke-Docker -DockerArgs @("inspect", $c)
        $rel = Save-TextFile -RunDir $RunDir -RelPath "raw/$Id-inspect-$c.json" -Text $r.Out
        $files += $rel
    }
    return $files
}

function New-Check {
    param([Parameter(Mandatory = $true)][string]$Name, [Parameter(Mandatory = $true)][AllowNull()][AllowEmptyString()][bool]$Pass, [string]$Detail = "")
    return [ordered]@{ name = $Name; pass = [bool]$Pass; detail = [string]$Detail }
}

function Test-ChecksPass {
    param([object[]]$Checks = @())
    $c = @($Checks)
    if ($c.Count -eq 0) { return $false }
    foreach ($x in $c) { if (-not [bool]$x.pass) { return $false } }
    return $true
}

function Save-FaultRecord {
    <# Normalise + persist one fault record to faults/<ID>.json; returns the normalised ordered dict. #>
    param([string]$RunDir, [string]$RunId, [System.Collections.IDictionary]$Record)
    $status = [string]$Record.status
    if (-not $status) { $status = if (Test-ChecksPass -Checks $Record.checks) { "PASS" } else { "FAIL" } }
    $rec = [ordered]@{
        id             = [string]$Record.id
        name           = [string]$Record.name
        run_id         = $RunId
        classification = [string]$Record.classification
        status         = $status
        passed         = ($status -eq "PASS")
        injected_at    = $Record.injected_at
        recovered_at   = $Record.recovered_at
        recovery_ms    = $Record.recovery_ms
        command        = [string]$Record.command
        before         = $Record.before
        after          = $Record.after
        checks         = @($Record.checks)
        evidence_files = @($Record.evidence_files)
        limitations    = @($Record.limitations)
    }
    # Preserve any extra scenario-specific fields (e.g. CHK01 fail-closed target task/workflow/case).
    foreach ($k in @($Record.Keys)) {
        if (-not $rec.Contains($k)) { $rec[$k] = $Record[$k] }
    }
    Write-JsonFile -Path (Join-Path $RunDir ("faults\{0}.json" -f $rec.id)) -Object $rec
    return $rec
}

# --------------------------------------------------------------------------- DB snapshots

function Get-GlobalSnapshot {
    $sql = @"
SELECT json_build_object(
 'captured_at', clock_timestamp(),
 'counter', (SELECT value FROM p3_fencing_counter WHERE id = 1),
 'tasks', (SELECT json_build_object('total',count(*),'pending',count(*) FILTER (WHERE status='PENDING'),'leased',count(*) FILTER (WHERE status='LEASED'),'running',count(*) FILTER (WHERE status='RUNNING'),'succeeded',count(*) FILTER (WHERE status='SUCCEEDED'),'failed',count(*) FILTER (WHERE status='FAILED'),'cancelled',count(*) FILTER (WHERE status='CANCELLED')) FROM p3_tasks),
 'workflows', (SELECT json_build_object('total',count(*),'running',count(*) FILTER (WHERE status='RUNNING'),'succeeded',count(*) FILTER (WHERE status='SUCCEEDED'),'failed',count(*) FILTER (WHERE status='FAILED'),'cancelled',count(*) FILTER (WHERE status='CANCELLED')) FROM p3_workflows),
 'results', (SELECT count(*) FROM p3_results),
 'effects', (SELECT count(*) FROM p3_side_effect_ledger),
 'checkpoints', (SELECT count(*) FROM p3_checkpoints),
 'leases', (SELECT json_build_object('total',count(*),'active',count(*) FILTER (WHERE status='ACTIVE'),'expired',count(*) FILTER (WHERE status='EXPIRED'),'released',count(*) FILTER (WHERE status='RELEASED')) FROM p3_leases),
 'outbox', (SELECT json_build_object('total',count(*),'pending',count(*) FILTER (WHERE published_at IS NULL),'published',count(*) FILTER (WHERE published_at IS NOT NULL)) FROM p3_outbox),
 'rejections', (SELECT count(*) FROM p3_rejections),
 'events', (SELECT count(*) FROM p3_events),
 'schedulers', (SELECT coalesce(json_agg(json_build_object('id',scheduler_id,'status',status,'restart_count',restart_count,'boot_id',boot_id,'last_seen_at',last_seen_at) ORDER BY scheduler_id),'[]'::json) FROM p3_schedulers),
 'nodes', (SELECT coalesce(json_agg(json_build_object('node_id',node_id,'status',status,'restart_count',restart_count,'boot_id',boot_id,'last_seen_at',last_seen_at) ORDER BY node_id),'[]'::json) FROM p3_nodes)
)
"@
    $r = Invoke-PsqlJson -Sql $sql
    if ($r.ok) { return $r.data }
    return [pscustomobject]@{ error = $r.error; raw = $r.raw }
}

function Get-WorkflowSnapshot {
    param([Parameter(Mandatory = $true)][string]$Workflow)
    $w = $Workflow.Replace("'", "''")
    $sql = @"
SELECT json_build_object(
 'captured_at', clock_timestamp(),
 'workflow_id', '$w',
 'workflow', (SELECT json_build_object('status',status,'state_version',state_version,'finished_at',finished_at,'created_at',created_at) FROM p3_workflows WHERE workflow_id='$w'),
 'counts', (SELECT json_build_object('total',count(*),'pending',count(*) FILTER (WHERE status='PENDING'),'leased',count(*) FILTER (WHERE status='LEASED'),'running',count(*) FILTER (WHERE status='RUNNING'),'succeeded',count(*) FILTER (WHERE status='SUCCEEDED'),'failed',count(*) FILTER (WHERE status='FAILED'),'cancelled',count(*) FILTER (WHERE status='CANCELLED')) FROM p3_tasks WHERE workflow_id='$w'),
 'tasks', (SELECT coalesce(json_agg(json_build_object('task_id',task_id,'status',status,'attempt',attempt,'fencing_token',fencing_token,'lease_generation',lease_generation,'checkpoint_version',current_checkpoint_version,'result_ref',result_ref,'last_error',left(coalesce(last_error,''),240)) ORDER BY task_id),'[]'::json) FROM p3_tasks WHERE workflow_id='$w'),
 'leases', (SELECT coalesce(json_agg(json_build_object('task_id',l.task_id,'owner',l.lease_owner,'node',l.owner_node_id,'token',l.fencing_token,'generation',l.lease_generation,'status',l.status,'attempt',l.attempt) ORDER BY l.task_id),'[]'::json) FROM p3_leases l JOIN p3_tasks t ON t.task_id=l.task_id WHERE t.workflow_id='$w'),
 'results', (SELECT json_build_object('count',count(*),'distinct_tasks',count(DISTINCT r.task_id),'min_token',min(r.fencing_token),'max_token',max(r.fencing_token)) FROM p3_results r JOIN p3_tasks t ON t.task_id=r.task_id WHERE t.workflow_id='$w'),
 'effects', (SELECT json_build_object('count',count(*),'distinct_tasks',count(DISTINCT e.task_id)) FROM p3_side_effect_ledger e JOIN p3_tasks t ON t.task_id=e.task_id WHERE t.workflow_id='$w'),
 'checkpoints', (SELECT json_build_object('count',count(*),'tasks_with_checkpoint',count(DISTINCT task_id),'max_version',coalesce(max(checkpoint_version),0)) FROM p3_checkpoints WHERE workflow_id='$w'),
 'outbox', (SELECT json_build_object('count',count(*),'pending',count(*) FILTER (WHERE published_at IS NULL),'published',count(*) FILTER (WHERE published_at IS NOT NULL)) FROM p3_outbox WHERE envelope_json->>'workflow_id'='$w'),
 'rejections', (SELECT count(*) FROM p3_rejections WHERE task_id IN (SELECT task_id FROM p3_tasks WHERE workflow_id='$w')),
 'events', (SELECT count(*) FROM p3_events WHERE workflow_id='$w'),
 'event_types', (SELECT coalesce(json_object_agg(event_type, n),'{}'::json) FROM (SELECT event_type, count(*) AS n FROM p3_events WHERE workflow_id='$w' GROUP BY event_type) x)
)
"@
    $r = Invoke-PsqlJson -Sql $sql
    if ($r.ok) { return $r.data }
    return [pscustomobject]@{ error = $r.error; raw = $r.raw }
}

function ConvertTo-CompactWorkflow {
    <# Keep aggregate fields, drop the long task/lease lists (full snapshot lives in db/*.json). #>
    param($Snapshot)
    if ($null -eq $Snapshot) { return $null }
    if ($null -ne $Snapshot.error) { return $Snapshot }
    return [ordered]@{
        workflow_id   = $Snapshot.workflow_id
        workflow      = $Snapshot.workflow
        counts        = $Snapshot.counts
        results       = $Snapshot.results
        effects       = $Snapshot.effects
        checkpoints   = $Snapshot.checkpoints
        outbox        = $Snapshot.outbox
        rejections    = $Snapshot.rejections
        events        = $Snapshot.events
        event_types   = $Snapshot.event_types
    }
}

function Save-DbSnapshot {
    <# Write db/<Name>.json (global + optional workflow detail) and return relative path. #>
    param([string]$RunDir, [string]$Name, [string]$Workflow = "")
    $snap = Get-GlobalSnapshot
    $doc = [ordered]@{ global = $snap }
    if ($Workflow) { $doc["workflow"] = (Get-WorkflowSnapshot -Workflow $Workflow) }
    $rel = "db/$Name.json"
    Write-JsonFile -Path (Join-Path $RunDir $rel) -Object $doc
    return $rel
}

function Wait-WorkflowTerminal {
    param([Parameter(Mandatory = $true)][string]$Workflow, [int]$TimeoutSec = 150)
    $w = $Workflow.Replace("'", "''")
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $last = "MISSING"
    while ($sw.Elapsed.TotalSeconds -lt $TimeoutSec) {
        $r = Invoke-Psql -Sql "SELECT coalesce((SELECT status FROM p3_workflows WHERE workflow_id='$w'),'MISSING')"
        if ($r.Ok) { $last = $r.Out.Trim() }
        if ($last -in @("SUCCEEDED", "FAILED", "CANCELLED")) {
            return [pscustomobject]@{ status = $last; elapsed_ms = [int]$sw.ElapsedMilliseconds; timed_out = $false }
        }
        Start-Sleep -Milliseconds 250
    }
    return [pscustomobject]@{ status = $last; elapsed_ms = [int]$sw.ElapsedMilliseconds; timed_out = $true }
}

function Wait-TasksActive {
    <# Wait until >= MinActive tasks of the workflow are LEASED or RUNNING (optionally owned by NodeId). #>
    param([string]$Workflow, [int]$MinActive = 1, [int]$TimeoutSec = 25, [string]$OwnedByNode = "")
    $w = $Workflow.Replace("'", "''")
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $lastCount = 0
    while ($sw.Elapsed.TotalSeconds -lt $TimeoutSec) {
        if ($OwnedByNode) {
            $node = $OwnedByNode.Replace("'", "''")
            $sql = "SELECT count(*) FROM p3_leases l JOIN p3_tasks t ON t.task_id=l.task_id WHERE t.workflow_id='$w' AND l.status='ACTIVE' AND l.owner_node_id='$node' AND t.status IN ('LEASED','RUNNING')"
        } else {
            $sql = "SELECT count(*) FROM p3_tasks WHERE workflow_id='$w' AND status IN ('LEASED','RUNNING')"
        }
        $r = Invoke-Psql -Sql $sql
        if ($r.Ok) { $lastCount = [int]($r.Out.Trim()) }
        if ($lastCount -ge $MinActive) {
            return [pscustomobject]@{ ok = $true; count = $lastCount; elapsed_ms = [int]$sw.ElapsedMilliseconds }
        }
        Start-Sleep -Milliseconds 120
    }
    return [pscustomobject]@{ ok = $false; count = $lastCount; elapsed_ms = [int]$sw.ElapsedMilliseconds }
}

function Get-NodeLeaseSummary {
    param([string]$NodeId)
    $n = $NodeId.Replace("'", "''")
    $sql = "SELECT coalesce(json_agg(json_build_object('task_id',l.task_id,'workflow_id',t.workflow_id,'status',l.status,'fencing_token',l.fencing_token,'lease_generation',l.lease_generation,'attempt',l.attempt,'owner',l.lease_owner,'lease_until',l.lease_until,'task_status',t.status,'checkpoint_version',t.current_checkpoint_version) ORDER BY l.task_id),'[]'::json) FROM p3_leases l LEFT JOIN p3_tasks t ON t.task_id=l.task_id WHERE l.owner_node_id='$n' AND l.status='ACTIVE'"
    $r = Invoke-PsqlJson -Sql $sql
    if ($r.ok) { return @($r.data) }
    return @()
}

function Get-TaskDiagnostics {
    <# Per-task diagnostics: status, lease rows, checkpoint versions, rejections, relevant events. #>
    param([string]$TaskId)
    $t = $TaskId.Replace("'", "''")
    $sql = @"
SELECT json_build_object(
 'task_id','$t',
 'task',(SELECT json_build_object('status',status,'attempt',attempt,'fencing_token',fencing_token,'lease_generation',lease_generation,'checkpoint_version',current_checkpoint_version,'last_error',last_error,'result_ref',result_ref) FROM p3_tasks WHERE task_id='$t'),
 'lease_rows',(SELECT coalesce(json_agg(json_build_object('owner',lease_owner,'node',owner_node_id,'token',fencing_token,'generation',lease_generation,'status',status,'attempt',attempt) ORDER BY acquired_at),'[]'::json) FROM p3_leases WHERE task_id='$t'),
 'results',(SELECT count(*) FROM p3_results WHERE task_id='$t'),
 'effects',(SELECT count(*) FROM p3_side_effect_ledger WHERE task_id='$t'),
 'checkpoints',(SELECT coalesce(json_agg(json_build_object('version',checkpoint_version,'state_digest',state_digest,'source_node',source_node_id,'fencing_token',fencing_token,'created_at',created_at) ORDER BY checkpoint_version),'[]'::json) FROM p3_checkpoints WHERE task_id='$t'),
 'rejections',(SELECT coalesce(json_agg(json_build_object('operation',operation,'reason',reason,'token',fencing_token,'owner',lease_owner,'node',owner_node_id,'occurred_at',occurred_at) ORDER BY seq),'[]'::json) FROM p3_rejections WHERE task_id='$t'),
 'event_types',(SELECT coalesce(json_object_agg(event_type,n),'{}'::json) FROM (SELECT event_type,count(*) n FROM p3_events WHERE task_id='$t' GROUP BY event_type) x)
)
"@
    $r = Invoke-PsqlJson -Sql $sql
    if ($r.ok) { return $r.data }
    return [pscustomobject]@{ error = $r.error; raw = $r.raw }
}

function Get-WorkflowTaskIds {
    param([string]$Workflow)
    $w = $Workflow.Replace("'", "''")
    $r = Invoke-PsqlJson -Sql "SELECT coalesce(json_agg(task_id ORDER BY task_id),'[]'::json) FROM p3_tasks WHERE workflow_id='$w'"
    if ($r.ok) { return @($r.data) }
    return @()
}

function Get-TaskFenceEvidence {
    <# Result/effect fencing tokens + checkpoint presence for one task (old-token effectiveness check). #>
    param([string]$TaskId)
    $t = $TaskId.Replace("'", "''")
    $sql = "SELECT json_build_object('result_token',(SELECT fencing_token FROM p3_results WHERE task_id='$t'),'result_count',(SELECT count(*) FROM p3_results WHERE task_id='$t'),'effect_tokens',(SELECT coalesce(json_agg(fencing_token ORDER BY committed_at),'[]'::json) FROM p3_side_effect_ledger WHERE task_id='$t'),'effect_count',(SELECT count(*) FROM p3_side_effect_ledger WHERE task_id='$t'),'checkpoint_count',(SELECT count(*) FROM p3_checkpoints WHERE task_id='$t'),'rejections',(SELECT coalesce(json_agg(json_build_object('operation',operation,'reason',reason,'token',fencing_token,'node',owner_node_id) ORDER BY seq),'[]'::json) FROM p3_rejections WHERE task_id='$t'))"
    $r = Invoke-PsqlJson -Sql $sql
    if ($r.ok) { return $r.data }
    return [pscustomobject]@{ error = $r.error; result_token = $null; result_count = 0; effect_tokens = @(); effect_count = 0; checkpoint_count = 0; rejections = @() }
}

# --------------------------------------------------------------------------- misc

function Get-Sha256File {
    param([string]$Path)
    try { return (Get-FileHash -Path $Path -Algorithm SHA256).Hash.ToLowerInvariant() } catch { return $null }
}

function Write-RunChecksums {
    <# checksums.sha256 for every file under the run dir except checksums.sha256 itself. #>
    param([string]$RunDir)
    $root = (Resolve-Path -LiteralPath $RunDir).Path
    $lines = @()
    Get-ChildItem -LiteralPath $root -Recurse -File | Sort-Object FullName | ForEach-Object {
        if ($_.Name -ne "checksums.sha256") {
            $rel = $_.FullName.Substring($root.Length + 1).Replace("\", "/")
            $hash = Get-Sha256File -Path $_.FullName
            $lines += "$hash  $rel"
        }
    }
    $enc = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText((Join-Path $root "checksums.sha256"), ($lines -join "`n") + "`n", $enc)
}

function Pause-Schedulers {
    <# Stop all 3 schedulers (manual stop -> no auto-restart under unless-stopped) and verify they stay exited. #>
    param([string]$RunDir, [string]$Id)
    $r = Invoke-Docker -DockerArgs @("stop", "-t", "1", "p3docker-scheduler-1", "p3docker-scheduler-2", "p3docker-scheduler-3")
    $exited = Wait-ContainersExited -Names $script:SchedulerContainers -TimeoutSec 12 -StableMs 500
    $script:LastPauseSchedulersOk = $exited.ok
    $statusText = (@($script:SchedulerContainers | ForEach-Object { "$_=$($exited.statuses[$_])" }) -join "; ")
    return (Save-Raw -RunDir $RunDir -Name "$Id-schedulers-paused.txt" -Text ("docker stop -t 1 p3docker-scheduler-1..3 exit={0} err={1}`nall_exited_and_stayed_exited={2}; elapsed_ms={3}; {4}" -f $r.ExitCode, $r.Err, $exited.ok, $exited.elapsed_ms, $statusText))
}

function Resume-Schedulers {
    <# Start all 3 schedulers again and wait until healthy. #>
    param([string]$RunDir, [string]$Id)
    $files = @()
    $r = Invoke-Docker -DockerArgs @("start", "p3docker-scheduler-1", "p3docker-scheduler-2", "p3docker-scheduler-3")
    $files += Save-Raw -RunDir $RunDir -Name "$Id-schedulers-resumed.txt" -Text ("docker start p3docker-scheduler-1..3 exit={0} err={1}" -f $r.ExitCode, $r.Err)
    $allHealthy = $true
    foreach ($s in $script:SchedulerContainers) {
        $h = Wait-ContainerHealthy -Name $s -TimeoutSec 25
        if (-not $h.ok) { $allHealthy = $false; $files += Save-Raw -RunDir $RunDir -Name "$Id-resume-$s.json" -Text ($h | ConvertTo-Json -Depth 5) }
    }
    $script:LastResumeSchedulersOk = $allHealthy
    $files += Save-Raw -RunDir $RunDir -Name "$Id-schedulers-resume-state.json" -Text ([ordered]@{ all_healthy = $allHealthy; exit_code = $r.ExitCode; states = @($script:SchedulerContainers | ForEach-Object { Get-ContainerState -Name $_ }) } | ConvertTo-Json -Depth 6)
    return $files
}
