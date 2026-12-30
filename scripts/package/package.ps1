# Copyright 2026 by Nedim Sabic Sabic
# https://www.fibratus.io
# All Rights Reserved.
#
# Licensed under the Apache License, Version 2.0 (the "License"); you may
# not use this file except in compliance with the License. You may obtain
# a copy of the License at
#
# http://www.apache.org/licenses/LICENSE-2.0

#Requires -Version 5.1
<#
.SYNOPSIS
    Builds the Fibratus MSI package from the already compiled binaries.

.PARAMETER Version
    Version of the package.

.PARAMETER Slim
    Leaves out the YARA scanner, the filaments and the embedded Python distribution.
#>

[CmdletBinding()]
param(
    [string]$Version = '0.0.0',
    [switch]$Slim
)

$ErrorActionPreference = 'Stop'
$ProgressPreference    = 'SilentlyContinue'

$PythonVersion = '3.7.9'
$WixVersion    = '5.0.0'

$root   = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$msiDir = Join-Path $root 'build\msi'
$name   = "fibratus-$Version"
if ($Slim) { $name += '-slim' }
$release = Join-Path $msiDir $name
$bin     = Join-Path $release 'Bin'

# Native commands don't raise errors on their own.
function Invoke-Native {
    param([string]$Command, [string[]]$Arguments)
    & $Command @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$Command failed with exit code $LASTEXITCODE" }
}

function Copy-Tree {
    param([string]$Source, [string]$Destination, [string[]]$Options)
    & robocopy (Join-Path $root $Source) (Join-Path $release $Destination) /E /NJH /NJS /NFL /NDL /NP @Options
    # robocopy reports failures with exit codes of 8 and above
    if ($LASTEXITCODE -ge 8) { throw "copying $Source failed with exit code $LASTEXITCODE" }
}

function Add-Python {
    $python = Join-Path $release 'Python'
    $zip    = Join-Path $release 'python.zip'
    $getPip = Join-Path $release 'get-pip.py'

    Write-Host "Downloading Python $PythonVersion..."
    Invoke-WebRequest "https://www.python.org/ftp/python/$PythonVersion/python-$PythonVersion-embed-amd64.zip" -OutFile $zip -UseBasicParsing
    Expand-Archive -LiteralPath $zip -DestinationPath $python

    # pip requires the site module, which the embedded distribution disables.
    # https://stackoverflow.com/questions/42666121/pip-with-embedded-python
    $pth = (Get-Item (Join-Path $python 'python*._pth')).FullName
    (Get-Content -LiteralPath $pth -Raw) -replace '#import', 'import' | Set-Content -LiteralPath $pth

    Write-Host 'Downloading get-pip.py...'
    Invoke-WebRequest "https://bootstrap.pypa.io/pip/$($PythonVersion -replace '\.\d+$')/get-pip.py" -OutFile $getPip -UseBasicParsing
    Invoke-Native (Join-Path $python 'python.exe') $getPip
    Remove-Item -LiteralPath $zip, $getPip

    # Windows searches for the DLLs in the directory of fibratus.exe.
    Move-Item (Join-Path $python '*.dll') $bin
}

$scanner = Join-Path $root 'scanner\target\release\fibratus-scanner.exe'
if (-not $Slim -and -not (Test-Path -LiteralPath $scanner)) {
    throw "$scanner is missing. Run 'make.bat release' in the scanner directory first."
}

# Files left over from a previous build would end up in the package.
if (Test-Path -LiteralPath $release) {
    Remove-Item -LiteralPath $release -Recurse -Force
}
foreach ($dir in 'Bin', 'Config', 'Rules') {
    New-Item -ItemType Directory -Force (Join-Path $release $dir) | Out-Null
}

Write-Host 'Copying artifacts...'
Copy-Item (Join-Path $root 'cmd\fibratus\fibratus.exe'), (Join-Path $root 'cmd\fibratus\fibratus.ico') $bin
Copy-Item (Join-Path $env:SystemRoot 'System32\dbghelp.dll') $bin
# The sensor runs with the built-in defaults. The config file is only a template.
Copy-Item (Join-Path $root 'configs\fibratus.yml') (Join-Path $release 'Config\fibratus.default.yml')
Copy-Tree 'rules' 'Rules' '/XF', '*.md', '*.png', '/XD', 'linux'

if (-not $Slim) {
    Copy-Item $scanner $bin
    Copy-Tree 'filaments' 'Filaments' '/XF', '*.md', '/XD', '__pycache__', '.idea'
    Add-Python
}

Write-Host 'Building MSI package...'
Push-Location $msiDir
try {
    foreach ($ext in 'WixToolset.UI.wixext', 'WixToolset.Util.wixext') {
        Invoke-Native wix 'extension', 'add', "$ext/$WixVersion"
    }
    Invoke-Native wix 'build', '-ext', 'WixToolset.UI.wixext', '-ext', 'WixToolset.Util.wixext',
        '-b', "dir=$name", 'fibratus.wxs', '-arch', 'x64', '-d', "VERSION=$Version", '-o', "$name-amd64.msi"
} finally {
    Pop-Location
}
Write-Host "$name-amd64.msi MSI package built successfully"
