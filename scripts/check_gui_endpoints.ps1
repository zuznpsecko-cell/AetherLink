#!/usr/bin/env pwsh
# Windows GUI endpoint-profile contract (TDD gate).
# Fails while the multi-endpoint UI, config round-trip or thin-host rules
# regress. Complements check_thin_hosts.ps1 (which now also guards the GUI).
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$fail = 0

function Check($name, $cond) {
    if ($cond) { Write-Output "ok   $name" } else { Write-Output "FAIL $name"; $script:fail++ }
}

function Code-Text($path) {
    ((Get-Content $path) | Where-Object { $_ -notmatch '^\s*//' }) -join "`n"
}

function Has-Text($path, $pattern) {
    (Code-Text $path) -match $pattern
}

$gui = "$root/dotnet/AetherLink.Gui"
$guiCsproj = "$gui/AetherLink.Gui.csproj"
$configService = "$gui/Services/ConfigService.cs"
$mainVm = "$gui/ViewModels/MainViewModel.cs"
$window = "$gui/Views/MainWindow.axaml"
$example = "$root/configs/client.example.yaml"
$testsCsproj = "$root/dotnet/AetherLink.Gui.Tests/AetherLink.Gui.Tests.csproj"

foreach ($f in @($guiCsproj, $configService, $mainVm, $window, $example, $testsCsproj)) {
    Check "exists $f" (Test-Path -LiteralPath $f)
}
if ($fail -gt 0) { Write-Output "$fail checks failed"; exit 1 }

# --- config contract ---
Check "config writes endpoints" (Has-Text $configService '"endpoints"')
Check "config writes active_endpoint" (Has-Text $configService '"active_endpoint"')
Check "config reads endpoints" (Has-Text $configService 'TryGetValue\("endpoints"')
Check "config writes legacy mirror" (Has-Text $configService '"server_addr"')

# --- view model contract ---
Check "vm owns endpoint book" (Has-Text $mainVm "EndpointBook")
Check "vm switches profiles" (Has-Text $mainVm "EndpointSwitcher")
Check "vm exposes SelectedEndpoint" (Has-Text $mainVm "SelectedEndpoint")
Check "vm saves on selection" (Has-Text $mainVm "OnSelectedEndpointChanged")

# --- ui contract ---
Check "ui binds endpoint list" (Has-Text $window 'ItemsSource="\{Binding Endpoints\}"')
Check "ui binds selected endpoint" (Has-Text $window 'SelectedItem="\{Binding SelectedEndpoint')
foreach ($cmd in @("AddEndpointCommand", "DuplicateEndpointCommand", "DeleteEndpointCommand")) {
    Check "ui has $cmd" (Has-Text $window $cmd)
}
Check "ui shows endpoint address" (Has-Text $window "SelectedEndpoint.ServerAddr")

# DataGrid is a separate package: FluentTheme alone does not render its rows.
Check "ui loads DataGrid Fluent theme" (Has-Text "$gui/App.axaml" "Avalonia.Controls.DataGrid/Themes/Fluent.xaml")
Check "ui binds rule list" (Has-Text $window 'ItemsSource="\{Binding Rules\}"')
Check "ui selects added rule" (Has-Text $window 'SelectedItem="\{Binding SelectedRule')
Check "ui binds Add rule command" (Has-Text $window "AddRuleCommand")

# --- thin host / no skeletons ---
$sources = @(Get-ChildItem $gui -Recurse -Filter *.cs |
    Where-Object { $_.FullName -notmatch '\\(bin|obj)\\' })
$crypto = @($sources | Where-Object { (Code-Text $_.FullName) -match "(SslStream|ChaCha|HMAC|AesGcm)" })
Check "gui has no crypto stack" ($crypto.Count -eq 0)

$stubs = @($sources | Where-Object { (Code-Text $_.FullName) -match "NotImplementedException" })
Check "gui has no NotImplementedException stubs" ($stubs.Count -eq 0)

$pskLogs = @($sources | Where-Object { (Code-Text $_.FullName) -match "GuiLog\.(Info|Warn|Error)\(.*[Pp][Ss][Kk]" })
Check "gui never logs PSK" ($pskLogs.Count -eq 0)

# --- example config + tests ---
Check "example config documents endpoints" (Has-Text $example "(?m)^\s*endpoints:")
Check "example config documents active endpoint" (Has-Text $example "(?m)^\s*active_endpoint:")
Check "tests project references gui" (Has-Text $testsCsproj "AetherLink\.Gui")
Check "gui exposes internals to tests" (Has-Text $guiCsproj "InternalsVisibleTo")

# --- staging must not wipe saved profiles ---
$stageScript = "$root/scripts/stage_gui_config.ps1"
Check "staging helper exists" (Test-Path -LiteralPath $stageScript)
Check "run script uses staging helper" (Has-Text "$root/scripts/run_gui_windows.ps1" "stage_gui_config\.ps1")
if (Test-Path -LiteralPath $stageScript) {
    $tmp = Join-Path ([System.IO.Path]::GetTempPath()) ("aetherlink-stage-" + [Guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory -Path $tmp -Force | Out-Null
    try {
        $src = Join-Path $tmp "example.yaml"
        Set-Content -LiteralPath $src -Value "client:`n  server_addr: new.example:443" -Encoding utf8
        $outDir = Join-Path $tmp "out"
        New-Item -ItemType Directory -Path $outDir -Force | Out-Null
        $dst = Join-Path $outDir "client.local.yaml"
        Set-Content -LiteralPath $dst -Value "saved-profile" -Encoding utf8

        & $stageScript -Source $src -OutDir $outDir | Out-Null
        Check "staging keeps existing config" (((Get-Content -LiteralPath $dst -Raw).Trim()) -eq "saved-profile")

        & $stageScript -Source $src -OutDir $outDir -Reset | Out-Null
        Check "reset replaces config" (((Get-Content -LiteralPath $dst -Raw)) -match "new\.example:443")
        Check "reset keeps backup" (@(Get-ChildItem -LiteralPath $outDir -Filter "client.local.yaml.bak-*").Count -eq 1)
    }
    finally {
        Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
    }
}

if ($fail -gt 0) { Write-Output "$fail checks failed"; exit 1 }
Write-Output "all gui endpoint checks passed"
exit 0
