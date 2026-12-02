#!/usr/bin/env pwsh
# Propagate the repository-root icon.ico to every client.
#
#   ./scripts/sync_icons.ps1
#
# icon.ico at the repo root is the single source of truth. The .NET hosts use
# it directly for their exe icon (AetherLink.Client / AetherLink.Server) or via
# a copy in AetherLink.Gui/Assets (Avalonia needs an asset inside the project
# for the window/tray icon). Android needs platform-specific mipmaps, so this
# script rasterizes them from the largest frame of the .ico:
#
#   res/mipmap-<density>/ic_launcher.png           legacy launcher icon
#   res/mipmap-<density>/ic_launcher_foreground.png adaptive-icon foreground
#
# Re-run after replacing icon.ico and commit the regenerated files.
[CmdletBinding()]
param(
    [string]$SourceIcon
)

$ErrorActionPreference = "Stop"
Add-Type -AssemblyName System.Drawing

$root = Split-Path -Parent $PSScriptRoot
if (-not $SourceIcon) { $SourceIcon = Join-Path $root "icon.ico" }
$SourceIcon = [System.IO.Path]::GetFullPath($SourceIcon)
if (-not (Test-Path -LiteralPath $SourceIcon)) {
    throw "Source icon not found: $SourceIcon"
}

# Pull the largest (usually 256x256) frame out of the .ico. Modern .ico files
# store that frame as PNG; older ones are BMP and go through System.Drawing.
function Get-IconImage([string]$Path) {
    $bytes = [System.IO.File]::ReadAllBytes($Path)
    if ($bytes.Length -lt 6 -or [BitConverter]::ToUInt16($bytes, 2) -ne 1) {
        throw "Not an .ico file: $Path"
    }

    $count = [BitConverter]::ToUInt16($bytes, 4)
    $best = $null
    for ($i = 0; $i -lt $count; $i++) {
        $o = 6 + $i * 16
        $width = if ($bytes[$o] -eq 0) { 256 } else { [int]$bytes[$o] }
        $size = [BitConverter]::ToUInt32($bytes, $o + 8)
        $offset = [BitConverter]::ToUInt32($bytes, $o + 12)
        if ($size -eq 0 -or ($offset + $size) -gt $bytes.Length) { continue }
        if ($null -eq $best -or $width -gt $best.Width) {
            $best = [pscustomobject]@{
                Width  = $width
                Size   = $size
                Offset = $offset
                IsPng  = ($size -ge 8 -and $bytes[$offset] -eq 0x89 -and
                    $bytes[$offset + 1] -eq 0x50 -and $bytes[$offset + 2] -eq 0x4E -and
                    $bytes[$offset + 3] -eq 0x47)
            }
        }
    }
    if ($null -eq $best) { throw "No usable frame in $Path" }

    if ($best.IsPng) {
        $frame = New-Object byte[] $best.Size
        [Array]::Copy($bytes, $best.Offset, $frame, 0, $best.Size)
        $stream = [System.IO.MemoryStream]::new($frame)
        return [pscustomobject]@{ Image = [System.Drawing.Image]::FromStream($stream); Stream = $stream }
    }

    $icon = [System.Drawing.Icon]::new($Path, $best.Width, $best.Width)
    $bitmap = $icon.ToBitmap()
    $icon.Dispose()
    return [pscustomobject]@{ Image = $bitmap; Stream = $null }
}

function Save-ScaledPng {
    param(
        [System.Drawing.Image]$Source,
        [int]$Width,
        [string]$Path
    )
    $bmp = [System.Drawing.Bitmap]::new($Width, $Width, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
    $graphics = [System.Drawing.Graphics]::FromImage($bmp)
    try {
        $graphics.Clear([System.Drawing.Color]::Transparent)
        $graphics.InterpolationMode = [System.Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
        $graphics.PixelOffsetMode = [System.Drawing.Drawing2D.PixelOffsetMode]::HighQuality
        $graphics.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::HighQuality
        $graphics.CompositingQuality = [System.Drawing.Drawing2D.CompositingQuality]::HighQuality
        $graphics.DrawImage($Source, 0, 0, $Width, $Width)
    }
    finally {
        $graphics.Dispose()
    }
    New-Item -ItemType Directory -Force -Path (Split-Path -Parent $Path) | Out-Null
    try {
        $bmp.Save($Path, [System.Drawing.Imaging.ImageFormat]::Png)
    }
    finally {
        $bmp.Dispose()
    }
}

function Save-ForegroundPng {
    param(
        [System.Drawing.Image]$Source,
        [int]$Canvas,
        [string]$Path
    )
    # Adaptive icons are 108dp with a ~72dp safe circle. Keep the badge at 60%
    # of the canvas so no launcher mask (circle/squircle/rounded square) crops it.
    $inner = [int][math]::Round($Canvas * 0.60)
    $offset = [int][math]::Round(($Canvas - $inner) / 2)
    $bmp = [System.Drawing.Bitmap]::new($Canvas, $Canvas, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
    $graphics = [System.Drawing.Graphics]::FromImage($bmp)
    try {
        $graphics.Clear([System.Drawing.Color]::Transparent)
        $graphics.InterpolationMode = [System.Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
        $graphics.PixelOffsetMode = [System.Drawing.Drawing2D.PixelOffsetMode]::HighQuality
        $graphics.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::HighQuality
        $graphics.CompositingQuality = [System.Drawing.Drawing2D.CompositingQuality]::HighQuality
        $graphics.DrawImage($Source, $offset, $offset, $inner, $inner)
    }
    finally {
        $graphics.Dispose()
    }
    New-Item -ItemType Directory -Force -Path (Split-Path -Parent $Path) | Out-Null
    try {
        $bmp.Save($Path, [System.Drawing.Imaging.ImageFormat]::Png)
    }
    finally {
        $bmp.Dispose()
    }
}

$handle = Get-IconImage $SourceIcon
$source = $handle.Image
try {
    $guiAsset = Join-Path $root "dotnet/AetherLink.Gui/Assets/aetherlink.ico"
    New-Item -ItemType Directory -Force -Path (Split-Path -Parent $guiAsset) | Out-Null
    Copy-Item -LiteralPath $SourceIcon -Destination $guiAsset -Force
    Write-Host "GUI asset: $guiAsset"

    $res = Join-Path $root "apps/android/app/src/main/res"
    $densities = @(
        @{ Name = "mdpi"; Icon = 48; Canvas = 108 },
        @{ Name = "hdpi"; Icon = 72; Canvas = 162 },
        @{ Name = "xhdpi"; Icon = 96; Canvas = 216 },
        @{ Name = "xxhdpi"; Icon = 144; Canvas = 324 },
        @{ Name = "xxxhdpi"; Icon = 192; Canvas = 432 }
    )
    foreach ($d in $densities) {
        $dir = Join-Path $res "mipmap-$($d.Name)"
        Save-ScaledPng -Source $source -Width $d.Icon -Path (Join-Path $dir "ic_launcher.png")
        Save-ForegroundPng -Source $source -Canvas $d.Canvas -Path (Join-Path $dir "ic_launcher_foreground.png")
        Write-Host "Android $($d.Name): ic_launcher.png ($($d.Icon)px), ic_launcher_foreground.png ($($d.Canvas)px)"
    }
}
finally {
    $handle.Image.Dispose()
    if ($null -ne $handle.Stream) { $handle.Stream.Dispose() }
}

Write-Host "Icon synced from $SourceIcon"
