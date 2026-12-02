# AetherLink Windows uninstall: exact inverse of install.ps1.
# Runs cleanup first (routes/DNS restored), then removes everything.
$ErrorActionPreference = "Stop"

$InstallDir = if ($env:AETHERLINK_DIR) { $env:AETHERLINK_DIR } else { "$env:ProgramFiles\AetherLink" }
$StateDir = "$env:ProgramData\AetherLink"
$ClientExe = "$InstallDir\client\AetherLink.Client.exe"
$ClientCfg = "$InstallDir\client.example.yaml"

if (Test-Path -LiteralPath $ClientExe) {
    & $ClientExe $ClientCfg cleanup
    # Remove the Wintun adapter while the core (and wintun.dll) still exist.
    # Idempotent: an adapter that is already gone is success.
    & $ClientExe $ClientCfg remove-adapter
    $adapterRc = $LASTEXITCODE
    if ($adapterRc -ne 0) {
        Write-Output "Adapter remove skipped (core returned $adapterRc); falling back to pnputil."
        & pnputil.exe /remove-device "SWD\WINTUN\{07d1ebc5-ab49-47f2-97b5-3558c9803b31}" 2>$null
    }
} else {
    # Binaries already gone: the only remaining hook is the driver store.
    # The InstanceId with the fixed GUID is `SWD\WINTUN\{GUID}` (L3-verified
    # during the Windows bring-up release run).
    & pnputil.exe /remove-device "SWD\WINTUN\{07d1ebc5-ab49-47f2-97b5-3558c9803b31}" 2>$null
}

Remove-Item -LiteralPath $InstallDir -Recurse -Force -ErrorAction SilentlyContinue
Remove-Item -LiteralPath $StateDir -Recurse -Force -ErrorAction SilentlyContinue

Write-Output "AetherLink uninstalled (binaries, configs, adapter and state removed)."
