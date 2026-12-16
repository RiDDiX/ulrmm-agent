# SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
# SPDX-License-Identifier: FSL-1.1-ALv2

[CmdletBinding()]
param(
    [ValidateSet('Build','Catalog','Package')][string]$Step = 'Build',
    [ValidatePattern('^[a-zA-Z0-9._-]+\\[a-zA-Z0-9_&.-]+$')]
    [string]$VolumeHardwareId = 'ULRMM\CBTTestVolume',
    [string]$SignedDriver,
    [string]$SignedCatalog
)
$ErrorActionPreference = 'Stop'
function Invoke-DriverTool([string]$Tool, [string[]]$Arguments) {
    & $Tool @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$Tool failed with code $LASTEXITCODE" }
}
$build = Join-Path $PSScriptRoot 'build'
$driver = Join-Path $build 'driver'
if ($Step -eq 'Build') {
    Invoke-DriverTool 'MSBuild.exe' @((Join-Path $PSScriptRoot 'ulrmmcbt.vcxproj'), '/t:Rebuild', '/p:Configuration=Release', '/p:Platform=x64')
    return
}
if ($Step -eq 'Catalog') {
    if ($VolumeHardwareId -in @('STORAGE\Volume','STORAGE\VolumeSnapshot','ROOT\Volume')) {
        throw 'Use an isolated test volume hardware ID.'
    }
    New-Item -ItemType Directory -Force -Path $driver | Out-Null
    $inf = Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot 'ulrmmcbt.inf')
    $inf.Replace('ULRMM\CBTTestVolume',$VolumeHardwareId) | Set-Content -LiteralPath "$driver\ulrmmcbt.inf" -Encoding ASCII
    if (!$SignedDriver) { $SignedDriver = Join-Path $build 'ulrmmcbt.sys' }
    Copy-Item -LiteralPath $SignedDriver -Destination "$driver\ulrmmcbt.sys" -Force
    Copy-Item -LiteralPath "$build\ulrmmcbt.pdb" -Destination $driver -Force
    Invoke-DriverTool 'InfVerif.exe' @('/w', "$driver\ulrmmcbt.inf")
    Invoke-DriverTool 'Inf2Cat.exe' @("/driver:$driver", '/os:10_X64')
    return
}
if ($SignedCatalog) {
    Copy-Item -LiteralPath $SignedCatalog -Destination "$driver\ulrmmcbt.cat" -Force
    foreach ($extension in 'sys','inf') {
        Invoke-DriverTool 'SignTool.exe' @('verify','/pa','/c',"$driver\ulrmmcbt.cat","$driver\ulrmmcbt.$extension")
    }
}
$files = 'sys','inf','cat','pdb' | ForEach-Object { Get-Item -LiteralPath "$driver\ulrmmcbt.$_" }
Compress-Archive -LiteralPath $files.FullName -DestinationPath "$build\ulrmmcbt.zip" -Force
Push-Location $build
try {
    $directives = @('.OPTION EXPLICIT','.Set CabinetNameTemplate=ulrmmcbt.cab','.Set DiskDirectoryTemplate=.',
        '.Set Cabinet=on','.Set Compress=on','.Set CompressionType=MSZIP','.Set DestinationDir=driver')
    $directives += $files | ForEach-Object { "driver\$($_.Name)" }
    $directives | Set-Content -LiteralPath 'package.ddf' -Encoding ASCII
    Invoke-DriverTool 'MakeCab.exe' @('/F','package.ddf')
} finally {
    Pop-Location
}
