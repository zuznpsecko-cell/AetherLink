#!/usr/bin/env pwsh
# Exercise the actual Windows firewall address parser without blocking traffic.
# The temporary rule is disabled from creation and removed even on failure.
$ErrorActionPreference = 'Stop'
$source = Get-Content -Raw (Join-Path $PSScriptRoot '../crates/aetherlink-client/src/platform/windows.rs')
$match = [regex]::Match($source, "-RemoteAddress '([^']+)' -Profile Any -Enabled True")
if (-not $match.Success) { throw 'Cannot find the production IPv6 firewall address.' }
function Assert-FullIpv6Range([string] $range) {
    $parts = $range -split '-', 2
    if ($parts.Count -ne 2) { throw "Expected IPv6 address range, got $range" }
    $start = [System.Net.IPAddress]::Parse($parts[0])
    $end = [System.Net.IPAddress]::Parse($parts[1])
    if ($start.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetworkV6 -or
        $end.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetworkV6 -or
        $start.ToString() -ne '::' -or
        @($end.GetAddressBytes() | Where-Object { $_ -ne 255 }).Count -ne 0) {
        throw "Address range does not cover all IPv6 addresses: $range"
    }
}
$range = $match.Groups[1].Value
Assert-FullIpv6Range $range
$name = 'AetherLink-CI-IPv6-' + [guid]::NewGuid().ToString('N')
try {
    New-NetFirewallRule -Name $name -DisplayName $name -Direction Outbound -Action Block `
        -RemoteAddress $range -Profile Any -Enabled False -PolicyStore PersistentStore | Out-Null
    $rule = Get-NetFirewallRule -Name $name -PolicyStore PersistentStore
    if ($rule.Enabled -ne 'False' -or $rule.Direction -ne 'Outbound' -or $rule.Action -ne 'Block') {
        throw 'Firewall test rule has unexpected settings.'
    }
    $filter = $rule | Get-NetFirewallAddressFilter
    if (@($filter.RemoteAddress).Count -ne 1 -or $filter.RemoteAddress -eq 'Any') {
        throw "Unexpected firewall address filter: $($filter.RemoteAddress)"
    }
    Assert-FullIpv6Range ([string]$filter.RemoteAddress)
    Write-Output "Windows firewall accepted disabled IPv6 test rule: $($filter.RemoteAddress)"
} finally {
    Get-NetFirewallRule -Name $name -PolicyStore PersistentStore -ErrorAction SilentlyContinue |
        Remove-NetFirewallRule -ErrorAction Stop
}
