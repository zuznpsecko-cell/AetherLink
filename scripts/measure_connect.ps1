<#
.SYNOPSIS
Measure Windows client connect time, step by step, from the debug timing lines.

Runs `AetherLink.Client.exe <cfg> up` N times with AETHERLINK_DEBUG=1 and
parses `timing:` / `run:` lines from stderr. The primary number is
`timing: up_full_total`; Stopwatch is the wall-clock control.

Scenarios:
  clean  ordinary `up` after a pre-clean.
  stale  before each measured run, bring `up` to `up: tun ok` and kill it;
         the measured `up` then goes through StaleState -> cleanup + retry,
         exactly like the CLI's CoreRecovery.

Run ELEVATED (admin), V2RayN/foreign TUN off:
  .\scripts\measure_connect.ps1 -Config client.local.yaml -Runs 5
  .\scripts\measure_connect.ps1 -Scenario stale -Runs 5
  .\scripts\measure_connect.ps1 -WrongPsk -Runs 3
#>
[CmdletBinding()]
param(
  [string]$Config = "client.local.yaml",
  [int]$Runs = 5,
  [ValidateSet("clean", "stale")]
  [string]$Scenario = "clean",
  [switch]$WrongPsk
)
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$ErrorActionPreference = 'Stop'

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
  ).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { Write-Error "Restart elevated: TUN + routes + DNS need admin."; exit 1 }

$ROOT   = $PSScriptRoot | Split-Path -Parent
$CLIENT = "$ROOT\dist\win-client\AetherLink.Client.exe"
$CFG    = if ([IO.Path]::IsPathRooted($Config)) { $Config } else { Join-Path $ROOT $Config }
$LOG    = "$ROOT\logs"

if (-not (Test-Path $CLIENT)) { Write-Error "Client not found: $CLIENT"; exit 1 }
if (-not (Test-Path $CFG)) { Write-Error "Config not found: $CFG"; exit 1 }
if ($Runs -lt 1) { Write-Error "-Runs must be >= 1"; exit 1 }
New-Item -ItemType Directory -Force -Path $LOG | Out-Null

# Never print config contents: copy for the wrong-PSK case only.
$MeasureCfg = $CFG
$TempCfg = $null
if ($WrongPsk) {
  $text = Get-Content -Raw -LiteralPath $CFG
  if ($text -notmatch '(?m)^(\s*psk:\s*).*$') {
    Write-Error "Config has no psk line: $CFG"; exit 1
  }
  $text = $text -replace '(?m)^(\s*psk:\s*).*$', '${1}wrong-psk-for-measure'
  $TempCfg = Join-Path $LOG ("measure-wrong-psk-" + [Guid]::NewGuid().ToString('N') + ".yaml")
  Set-Content -LiteralPath $TempCfg -Value $text -Encoding UTF8
  $MeasureCfg = $TempCfg
}

# Open a log for shared read+write: Get-Content -Tail can hit the writer's
# lock, while FileShare.ReadWrite lets us tail a live redirected stream.
function Open-SharedLog([string]$Path) {
  $deadline = (Get-Date).AddSeconds(5)
  while (-not (Test-Path -LiteralPath $Path)) {
    if ((Get-Date) -gt $deadline) { throw "Log file did not appear: $Path" }
    Start-Sleep -Milliseconds 20
  }
  $stream = [IO.File]::Open($Path, 'Open', 'Read', 'ReadWrite')
  $reader = New-Object System.IO.StreamReader($stream, [Text.Encoding]::UTF8)
  return @{ Stream = $stream; Reader = $reader; Text = New-Object System.Text.StringBuilder }
}

function Read-SharedLog($State) {
  $chunk = $State.Reader.ReadToEnd()
  if ($chunk) { [void]$State.Text.Append($chunk) }
  return $State.Text.ToString()
}

function Close-SharedLog($State) {
  if ($State -and $State.Reader) { $State.Reader.Dispose() }
  if ($State -and $State.Stream) { $State.Stream.Dispose() }
}

function Start-UpProcess([string]$Cfg, [string]$OutPath, [string]$ErrPath) {
  return Start-Process -FilePath $CLIENT -ArgumentList @("`"$Cfg`"", "up") `
    -RedirectStandardOutput $OutPath -RedirectStandardError $ErrPath -PassThru
}

function Stop-Client([System.Diagnostics.Process]$Process) {
  if ($Process -and -not $Process.HasExited) {
    try { Stop-Process -Id $Process.Id -Force -ErrorAction Stop } catch { }
    try { [void]$Process.WaitForExit(5000) } catch { }
  }
}

# Wait until the log text contains Marker, the process exits, or time is up.
# Returns the accumulated text. Throws on timeout.
function Wait-ForLog($State, [System.Diagnostics.Process]$Process, [string]$Marker, [int]$TimeoutSec) {
  $deadline = (Get-Date).AddSeconds($TimeoutSec)
  $text = Read-SharedLog $State
  while ($true) {
    $text = Read-SharedLog $State
    if ($text.Contains($Marker)) { return $text }
    if ($Process.HasExited) { return $text }
    if ((Get-Date) -gt $deadline) { throw "Timeout waiting for '$Marker' (>$TimeoutSec s)" }
    Start-Sleep -Milliseconds 50
  }
}

function Reset-StaleDns {
  $stale = Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
    Where-Object { $_.ServerAddresses -contains '10.255.0.1' }
  foreach ($s in $stale) {
    Write-Host "Resetting stale tunnel DNS on $($s.InterfaceAlias)" -ForegroundColor Yellow
    Set-DnsClientServerAddress -InterfaceIndex $s.InterfaceIndex -ResetServerAddresses
  }
}

function Invoke-PreClean {
  Get-Process -Name "AetherLink.Client" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
  Start-Sleep -Milliseconds 500
  cmd /c "`"$CLIENT`" `"$CFG`" down >nul 2>&1"
  cmd /c "`"$CLIENT`" `"$CFG`" cleanup >nul 2>&1"
  Reset-StaleDns
}

function Get-Timings([string]$Text) {
  $map = [ordered]@{}
  foreach ($m in [regex]::Matches($Text, 'timing:\s+([A-Za-z0-9_()=]+)\s+(\d+)ms')) {
    $map[$m.Groups[1].Value] = [int]$m.Groups[2].Value
  }
  return $map
}

function Get-RunCount([string]$Text) {
  return ([regex]::Matches($Text, '(?m)^\[aetherlink-debug[^\]]*\] run: ')).Count
}

function Get-Stats([int[]]$Values) {
  if (-not $Values -or $Values.Count -eq 0) { return $null }
  $sorted = @($Values | Sort-Object)
  $n = $sorted.Count
  $median = if ($n % 2 -eq 1) {
    $sorted[[int](($n - 1) / 2)]
  } else {
    [int][math]::Round(($sorted[$n / 2 - 1] + $sorted[$n / 2]) / 2.0)
  }
  return [pscustomobject]@{
    Min = $sorted[0]; Median = $median; Max = $sorted[$n - 1]; N = $n
  }
}

$results = New-Object System.Collections.Generic.List[object]
$stamp = Get-Date -Format 'yyyyMMdd-HHmm'
$mode = if ($WrongPsk) { 'wrong-psk' } else { $Scenario }

Write-Host "=== MEASURE $mode (Runs=$Runs) ===" -ForegroundColor Cyan

try {
  Invoke-PreClean

  if ($Scenario -eq 'stale' -and -not $WrongPsk) {
    Write-Host "Scenario stale: preparing a killed-mid-up state before each run" -ForegroundColor Yellow
  }

  for ($i = 1; $i -le $Runs; $i++) {
    Write-Host "--- run $i/$Runs ---" -ForegroundColor DarkGray

    if ($Scenario -eq 'stale' -and -not $WrongPsk) {
      # Prepare: stop right after the TUN exists, leaving a live UpState.
      $prepOut = "$LOG\prep-stale-$i-out.txt"
      $prepErr = "$LOG\prep-stale-$i-err.txt"
      $prep = Start-UpProcess $CFG $prepOut $prepErr
      $prepErrState = Open-SharedLog $prepErr
      try {
        $prepText = Wait-ForLog $prepErrState $prep 'up: tun ok' 60
        if (-not $prepText.Contains('up: tun ok')) {
          throw "stale prep exited before 'up: tun ok' (see $prepErr)"
        }
      } finally {
        Stop-Client $prep
        Close-SharedLog $prepErrState
      }
      Start-Sleep -Milliseconds 800
    }

    $out = "$LOG\measure-$mode-$i-out.txt"
    $err = "$LOG\measure-$mode-$i-err.txt"
    $outState = $null
    $errState = $null
    $proc = $null
    $watch = [System.Diagnostics.Stopwatch]::StartNew()
    $wallMs = 0
    $timings = [ordered]@{}
    $procCount = 0
    $ok = $false
    try {
      $proc = Start-UpProcess $MeasureCfg $out $err
      $errState = Open-SharedLog $err
      if ($WrongPsk) {
        # A bad PSK fails before `Tunnel up`; wait for exit or a bounded timeout.
        $deadline = (Get-Date).AddSeconds(30)
        while (-not $proc.HasExited) {
          if ((Get-Date) -gt $deadline) { throw "up did not fail within 30 s" }
          Start-Sleep -Milliseconds 50
        }
        [void](Read-SharedLog $errState)
      } else {
        $outState = Open-SharedLog $out
        $upText = Wait-ForLog $outState $proc 'Tunnel up' 120
        if (-not $upText.Contains('Tunnel up')) {
          throw "up exited before 'Tunnel up' (see $out and $err)"
        }
        $ok = $true
      }
      $watch.Stop()
      $wallMs = [int][math]::Round($watch.Elapsed.TotalMilliseconds)
      # Give the writer a moment to flush the last timing line.
      Start-Sleep -Milliseconds 100
      $errText = Read-SharedLog $errState
      $timings = Get-Timings $errText
      $procCount = Get-RunCount $errText
    } finally {
      Stop-Client $proc
      Close-SharedLog $errState
      Close-SharedLog $outState
      cmd /c "`"$CLIENT`" `"$CFG`" down >nul 2>&1"
      cmd /c "`"$CLIENT`" `"$CFG`" cleanup >nul 2>&1"
      Reset-StaleDns
      Start-Sleep -Seconds 2
    }

    $row = [pscustomobject]@{
      Run = $i; Ok = $ok; WallMs = $wallMs; Timings = $timings; Processes = $procCount
    }
    $results.Add($row)
    if ($ok) {
      $upFull = if ($timings.Contains('up_full_total')) { "$($timings['up_full_total'])ms" } else { 'n/a' }
      Write-Host ("run {0}: wall {1}ms, up_full_total {2}, processes {3}" -f $i, $wallMs, $upFull, $procCount)
    } else {
      Write-Host ("run {0}: failed as expected, wall {1}ms" -f $i, $wallMs) -ForegroundColor Yellow
    }
  }
}
finally {
  Write-Host "=== CLEANUP ===" -ForegroundColor Cyan
  Get-Process -Name "AetherLink.Client" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
  cmd /c "`"$CLIENT`" `"$CFG`" down >nul 2>&1"
  cmd /c "`"$CLIENT`" `"$CFG`" cleanup >nul 2>&1"
  Reset-StaleDns
  if ($TempCfg -and (Test-Path -LiteralPath $TempCfg)) { Remove-Item -LiteralPath $TempCfg -Force }
}

# ---- aggregate + report ----
$okRows = @($results | Where-Object { $_.Ok })
$wallStats = Get-Stats @($results | ForEach-Object { $_.WallMs })
$procValues = @($okRows | ForEach-Object { $_.Processes })
$procStats = Get-Stats $procValues
$upFullStats = Get-Stats @($okRows | ForEach-Object {
  if ($_.Timings.Contains('up_full_total')) { $_.Timings['up_full_total'] }
})

$stepOrder = @(
  'wintun_load', 'wintun_open_or_create(created=false)', 'wintun_open_or_create(created=true)',
  'wintun_rename(retries=0)', 'netsh_enable(retries=0)', 'netsh_metric(retries=0)',
  'netsh_addr(retries=0)', 'netsh_mtu', 'tun_up_total', 'ipv6_block', 'tun_up',
  'pin', 'direct_rules', 'default_via_tun', 'dns', 'snapshot', 'resolve', 'up_total',
  'tcp_connect', 'tls', 'auth', 'connect_total', 'up_full_total', 'heal_total'
)
$stepKeys = New-Object System.Collections.Generic.List[string]
foreach ($k in $stepOrder) { if (@($okRows | Where-Object { $_.Timings.Contains($k) }).Count -gt 0) { $stepKeys.Add($k) } }
foreach ($row in $okRows) {
  foreach ($k in $row.Timings.Keys) { if (-not $stepKeys.Contains($k)) { $stepKeys.Add($k) } }
}

$lines = New-Object System.Collections.Generic.List[string]
$lines.Add("# Connect timing - $mode - $stamp")
$lines.Add("")
$lines.Add("- Config: $Config (contents not printed)")
$lines.Add("- Scenario: $mode; runs: $Runs; successful: $($okRows.Count)")
$lines.Add("- Wall (Stopwatch, from process start to 'Tunnel up' or exit): min $($wallStats.Min) / median $($wallStats.Median) / max $($wallStats.Max) ms")
if ($upFullStats) {
  $lines.Add("- timing: up_full_total: min $($upFullStats.Min) / median $($upFullStats.Median) / max $($upFullStats.Max) ms")
}
if ($procStats) {
  $lines.Add("- Child processes (counted from run: lines): min $($procStats.Min) / median $($procStats.Median) / max $($procStats.Max)")
}
$lines.Add("")
$lines.Add("| Step | min ms | median ms | max ms | n |")
$lines.Add("|---|---:|---:|---:|---:|")
foreach ($k in $stepKeys) {
  $vals = @($okRows | ForEach-Object { if ($_.Timings.Contains($k)) { $_.Timings[$k] } })
  $s = Get-Stats $vals
  if ($s) { $lines.Add("| $k | $($s.Min) | $($s.Median) | $($s.Max) | $($s.N) |") }
}
$lines.Add("")
$lines.Add("| Run | ok | wall ms | processes | up_full_total ms |")
$lines.Add("|---|:---:|---:|---:|---:|")
foreach ($r in $results) {
  $u = if ($r.Timings.Contains('up_full_total')) { $r.Timings['up_full_total'] } else { '' }
  $lines.Add("| $($r.Run) | $($r.Ok) | $($r.WallMs) | $($r.Processes) | $u |")
}

$reportPath = "$LOG\connect-timing-$mode-$stamp.md"
Set-Content -LiteralPath $reportPath -Value ($lines -join "`r`n") -Encoding UTF8
Write-Host ""
Write-Host ($lines -join "`n")
Write-Host ""
Write-Host "Report: $reportPath" -ForegroundColor Green
exit 0
