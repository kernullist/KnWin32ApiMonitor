param(
    [ValidateSet("Debug", "Release", "RelWithDebInfo", "MinSizeRel")]
    [string]$Configuration = "Release",

    [string]$OutputDir = "dist\release",

    [switch]$IncludeWin32,

    [switch]$NoUi,

    [switch]$Overwrite
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

$repoRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$versionPath = Join-Path $repoRoot "VERSION"

function Get-FullPath
{
    param(
        [string]$Path
    )

    return [System.IO.Path]::GetFullPath($Path)
}

function Assert-PathInsideRepo
{
    param(
        [string]$Path
    )

    $fullPath = Get-FullPath -Path $Path
    $separator = [System.IO.Path]::DirectorySeparatorChar
    $fullRepo = (Get-FullPath -Path $repoRoot).TrimEnd($separator) + $separator

    if (!$fullPath.StartsWith($fullRepo, [System.StringComparison]::OrdinalIgnoreCase))
    {
        throw "Refusing to operate outside repository: $fullPath"
    }
}

function Assert-KnMonImage
{
    param(
        [string]$Path,
        [int]$Machine,
        [string]$ExpectedVersion
    )

    if (!(Test-Path -LiteralPath $Path -PathType Leaf))
    {
        throw "Required image is missing: $Path"
    }
    $reader = [System.IO.BinaryReader]::new([System.IO.File]::OpenRead($Path))
    try
    {
        if ($reader.BaseStream.Length -lt 64 -or $reader.ReadUInt16() -ne 0x5A4D)
        {
            throw "Invalid PE header: $Path"
        }
        $reader.BaseStream.Position = 0x3C
        $offset = $reader.ReadUInt32()
        if ($offset -gt $reader.BaseStream.Length - 24)
        {
            throw "Invalid PE offset: $Path"
        }
        $reader.BaseStream.Position = $offset
        if ($reader.ReadUInt32() -ne 0x4550 -or $reader.ReadUInt16() -ne $Machine)
        {
            throw "Unexpected PE signature or architecture: $Path"
        }
    }
    finally
    {
        $reader.Dispose()
    }
    if ($ExpectedVersion -and [System.Diagnostics.FileVersionInfo]::GetVersionInfo($Path).FileVersion -ne $ExpectedVersion)
    {
        throw "Native version mismatch. Expected $ExpectedVersion in $Path"
    }
}

function Read-KnMonVersionText
{
    if (!(Test-Path -LiteralPath $versionPath))
    {
        throw "VERSION file is missing: $versionPath"
    }

    $text = (Get-Content -LiteralPath $versionPath -Raw).Trim()
    if ($text -notmatch '^\d+\.\d+\.\d+\.\d+$')
    {
        throw "VERSION must use MAJOR.MINOR.PATCH.BUILD numeric format. Current value: $text"
    }

    return $text
}

function Copy-FileSet
{
    param(
        [string]$SourceDir,
        [string]$DestinationDir,
        [switch]$Win32
    )

    if (!(Test-Path -LiteralPath $SourceDir))
    {
        throw "Required build output directory is missing: $SourceDir"
    }

    New-Item -ItemType Directory -Path $DestinationDir -Force | Out-Null

    $files = @(Get-ChildItem -LiteralPath $SourceDir -File -Filter "knmon-*" | Where-Object -FilterScript {
        $_.Extension -in ".exe", ".dll" -and $_.Name -ne "knmon-ui.exe"
    })
    if ($files.Count -eq 0)
    {
        throw "No release files found in $SourceDir"
    }

    foreach ($file in $files)
    {
        Copy-Item -LiteralPath $file.FullName -Destination (Join-Path $DestinationDir $file.Name) -Force
    }

    $machine = 0x8664
    $agent = "knmon-agent64.dll"
    if ($Win32)
    {
        $machine = 0x014C
        $agent = "knmon-agent32.dll"
    }
    foreach ($required in "knmon-native-helper.exe", "knmon-collector.exe", $agent)
    {
        Assert-KnMonImage -Path (Join-Path $DestinationDir $required) -Machine $machine -ExpectedVersion $version
    }
    return $files.Count
}

function Copy-DirectoryIfPresent
{
    param(
        [string]$SourceDir,
        [string]$DestinationDir
    )

    if (Test-Path -LiteralPath $SourceDir)
    {
        New-Item -ItemType Directory -Path (Split-Path -Parent $DestinationDir) -Force | Out-Null
        Copy-Item -LiteralPath $SourceDir -Destination $DestinationDir -Recurse -Force
        return $true
    }

    return $false
}

$version = Read-KnMonVersionText
$outputRoot = Get-FullPath -Path (Join-Path $repoRoot $OutputDir)
$packageName = "KnWin32ApiMonitor-$version-$Configuration"
$stageRoot = Join-Path $repoRoot ".tmp\release\$packageName-$([Guid]::NewGuid().ToString('N'))"
$zipPath = Join-Path $outputRoot "$packageName.zip"

Assert-PathInsideRepo -Path $outputRoot
Assert-PathInsideRepo -Path $stageRoot

if (!$Overwrite -and (Test-Path -LiteralPath $zipPath))
{
    throw "Release zip already exists: $zipPath. Use -Overwrite to replace it."
}

New-Item -ItemType Directory -Path $stageRoot | Out-Null
New-Item -ItemType Directory -Path $outputRoot -Force | Out-Null

function Resolve-NativeOutputDir
{
    param(
        [string]$BaseDir,
        [string]$ConfigurationName
    )

    $configuredDir = Join-Path $BaseDir $ConfigurationName
    if (Test-Path -LiteralPath $configuredDir)
    {
        return $configuredDir
    }

    # Single-config generators (Ninja/NMake) write directly into the build root.
    if (Test-Path -LiteralPath $BaseDir)
    {
        return $BaseDir
    }

    return $configuredDir
}

$pendingZip = Join-Path $outputRoot "$packageName-$([Guid]::NewGuid().ToString('N')).tmp.zip"
try
{
    $x64Dir = Resolve-NativeOutputDir -BaseDir (Join-Path $repoRoot "build\native") -ConfigurationName $Configuration
    $x64Count = Copy-FileSet -SourceDir $x64Dir -DestinationDir $stageRoot

    $win32Count = 0
    if ($IncludeWin32)
    {
        $win32Dir = Resolve-NativeOutputDir -BaseDir (Join-Path $repoRoot "build\native-win32") -ConfigurationName $Configuration
        $win32Count = Copy-FileSet -SourceDir $win32Dir -DestinationDir (Join-Path $stageRoot "win32") -Win32
    }

    $uiCopied = $false
    $entryPoint = $null
    if (!$NoUi)
    {
        # Build.ps1 uses an explicit x64 target. Plain Cargo builds use the host directory.
        $tauriTargetRoot = Join-Path $repoRoot "apps\knmon-ui\src-tauri\target"
        $profile = "release"
        if ($Configuration -eq "Debug")
        {
            $profile = "debug"
        }
        $tauriDir = Join-Path $tauriTargetRoot "x86_64-pc-windows-msvc\$profile"
        $entryPoint = "knmon-ui.exe"
        if (!(Test-Path -LiteralPath (Join-Path $tauriDir $entryPoint) -PathType Leaf))
        {
            $tauriDir = Join-Path $tauriTargetRoot $profile
        }
        $desktop = Join-Path $tauriDir $entryPoint
        Assert-KnMonImage -Path $desktop -Machine 0x8664
        Copy-Item -LiteralPath $desktop -Destination $stageRoot
        $uiCopied = Copy-DirectoryIfPresent -SourceDir (Join-Path $repoRoot "apps\knmon-ui\dist") -DestinationDir (Join-Path $stageRoot "ui")
        $null = Copy-DirectoryIfPresent -SourceDir (Join-Path $tauriDir "bundle") -DestinationDir (Join-Path $stageRoot "bundle")
    }

    Copy-Item -LiteralPath (Join-Path $repoRoot "README.md") -Destination $stageRoot
    Copy-Item -LiteralPath (Join-Path $repoRoot "LICENSE") -Destination $stageRoot
    Copy-Item -LiteralPath $versionPath -Destination $stageRoot

    $buildInfo = [ordered]@{
        product = "KN Win32 API Monitor"
        version = $version
        configuration = $Configuration
        createdAt = (Get-Date).ToUniversalTime().ToString("o")
        nativeX64Files = $x64Count
        nativeWin32Files = $win32Count
        layout = "portable-flat"
        entryPoint = $entryPoint
        uiIncluded = $uiCopied
        tauriIncluded = !$NoUi
    }

    $buildInfo | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $stageRoot "BUILD-INFO.json") -Encoding UTF8
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    [System.IO.Compression.ZipFile]::CreateFromDirectory($stageRoot, $pendingZip)
    if ($Overwrite -and (Test-Path -LiteralPath $zipPath -PathType Leaf))
    {
        [System.IO.File]::Replace($pendingZip, $zipPath, [System.Management.Automation.Language.NullString]::Value)
    }
    else
    {
        [System.IO.File]::Move($pendingZip, $zipPath)
    }
}
finally
{
    if (Test-Path -LiteralPath $pendingZip -PathType Leaf)
    {
        Remove-Item -LiteralPath $pendingZip -Force
    }
    $resolvedStage = (Resolve-Path -LiteralPath $stageRoot).ProviderPath
    Assert-PathInsideRepo -Path $resolvedStage
    Remove-Item -LiteralPath $resolvedStage -Recurse -Force
}

Write-Host "Release package created: $zipPath"
