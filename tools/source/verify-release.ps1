param(
    [string]$NativeDir = "build\native\Debug"
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest
$repo = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$version = (Get-Content -LiteralPath (Join-Path $repo "VERSION") -Raw).Trim()
$root = Join-Path $repo "build\release-check-$([Guid]::NewGuid().ToString('N'))"
$native = Join-Path $root "build\native\Release"
$target = Join-Path $root "apps\knmon-ui\src-tauri\target"
$desktop = Join-Path $target "x86_64-pc-windows-msvc\release"
$other = Join-Path $target "i686-pc-windows-msvc\release"
$output = Join-Path $root "dist\release\KnWin32ApiMonitor-$version-Release.zip"
$pack = Join-Path $root "Release.ps1"

function Assert-KnMonFailure
{
    param([string]$Expected, [hashtable]$Options = @{})

    try
    {
        & $pack @Options
    }
    catch
    {
        if ($_.Exception.Message -notlike "*$Expected*")
        {
            throw
        }
        return
    }
    throw "Packaging unexpectedly succeeded. Expected $Expected"
}

function Read-KnMonPackageInfo
{
    param([string]$Name)

    $folder = Join-Path $root $Name
    Expand-Archive -LiteralPath $output -DestinationPath $folder
    return Get-Content -LiteralPath (Join-Path $folder "BUILD-INFO.json") -Raw | ConvertFrom-Json
}

New-Item -ItemType Directory -Path $native, $desktop, $other -Force | Out-Null
foreach ($file in "Build.ps1", "Release.ps1", "VERSION", "README.md", "LICENSE")
{
    Copy-Item -LiteralPath (Join-Path $repo $file) -Destination $root
}
foreach ($file in "knmon-agent64.dll", "knmon-native-helper.exe", "knmon-collector.exe")
{
    Copy-Item -LiteralPath (Join-Path $NativeDir $file) -Destination $native
}

# Exercise clean scope in the isolated workspace without starting a compiler.
$sourceTools = New-Item -ItemType Directory -Path (Join-Path $root "tools\source") -Force
Set-Content -LiteralPath (Join-Path $sourceTools.FullName "preflight.mjs") -Value "// Isolated build fixture." -Encoding ASCII
Copy-Item -LiteralPath (Join-Path $repo "toolchain.json") -Destination $root
& (Join-Path $root "Build.ps1") -Clean -SkipUi -SkipNative
if (!(Test-Path -LiteralPath (Join-Path $native "knmon-native-helper.exe") -PathType Leaf))
{
    throw "-Clean removed outputs for a skipped native build."
}

# A known x64 executable stands in for the UI. No fixture binary is executed.
$sample = Join-Path $NativeDir "knmon-sample-fileio.exe"
$ui = Join-Path $desktop "knmon-ui.exe"
Copy-Item -LiteralPath $sample -Destination $ui
Set-Content -LiteralPath (Join-Path $other "knmon-ui.exe") -Value "other target"
Set-Content -LiteralPath (Join-Path $other "other.exe") -Value "unrelated"
Set-Content -LiteralPath (Join-Path $desktop "unrelated.exe") -Value "unrelated"
& $pack
$info = Read-KnMonPackageInfo -Name "desktop"
if (!$info.tauriIncluded -or $info.entryPoint -ne "knmon-ui.exe" -or
    (Get-FileHash -LiteralPath (Join-Path $root "desktop\knmon-ui.exe")).Hash -ne (Get-FileHash -LiteralPath $sample).Hash -or
    (Test-Path -LiteralPath (Join-Path $root "desktop\other.exe")) -or
    (Test-Path -LiteralPath (Join-Path $root "desktop\unrelated.exe")))
{
    throw "Package mixed desktop targets or unrelated executables."
}

$original = (Get-FileHash -LiteralPath $output).Hash
Assert-KnMonFailure "already exists"
Assert-KnMonFailure "outside repository" @{ OutputDir = "..\$(Split-Path -Leaf $root)-other" }
Assert-KnMonFailure "missing" @{ IncludeWin32 = $true; Overwrite = $true }
Remove-Item -LiteralPath $ui
Assert-KnMonFailure "knmon-ui.exe" @{ Overwrite = $true }
Set-Content -LiteralPath $ui -Value "invalid"
Assert-KnMonFailure "PE" @{ Overwrite = $true }
if ((Get-FileHash -LiteralPath $output).Hash -ne $original)
{
    throw "A failed overwrite destroyed the previous ZIP."
}
& $pack -NoUi -Overwrite
$nativeInfo = Read-KnMonPackageInfo -Name "native"
if ($nativeInfo.tauriIncluded -or $nativeInfo.uiIncluded -or $nativeInfo.entryPoint -or
    (Test-Path -LiteralPath (Join-Path $root "native\knmon-ui.exe")))
{
    throw "Native-only package advertised a missing UI."
}
Set-Content -LiteralPath (Join-Path $root "VERSION") -Value "0.0.0.0"
Assert-KnMonFailure "version mismatch" @{ NoUi = $true }
Write-Output "Release checks passed: target selection, path bounds, missing inputs, overwrite, native-only metadata and version."
