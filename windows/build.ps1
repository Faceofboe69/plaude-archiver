<#
.SYNOPSIS
  Build Plaude Archiver for Windows.

.DESCRIPTION
  Needs the .NET 8 SDK (winget install Microsoft.DotNet.SDK.8).
  By default makes one self-contained PlaudeArchiver.exe in .\dist that runs on any Windows 11 PC
  without installing .NET. Optional: runs the core tests first if Python with `cryptography` is present.

.PARAMETER Arch
  x64 (default) or arm64.

.PARAMETER Folder
  Publish to a folder (many files) instead of one exe. Use this if the sign-in window fails to
  start from the single-file build.

.PARAMETER FrameworkDependent
  Smaller exe that needs the .NET 8 Desktop Runtime installed.

.PARAMETER SkipTests
  Do not run the core tests.

.EXAMPLE
  .\build.ps1
  .\build.ps1 -Arch arm64
#>
param(
    [ValidateSet('x64', 'arm64')] [string] $Arch = 'x64',
    [switch] $Folder,
    [switch] $FrameworkDependent,
    [switch] $SkipTests
)
$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot

if (-not (Get-Command dotnet -ErrorAction SilentlyContinue)) {
    throw 'The .NET 8 SDK is not installed. Run: winget install Microsoft.DotNet.SDK.8'
}

if (-not $SkipTests) {
    $py = Get-Command py -ErrorAction SilentlyContinue
    if (-not $py) { $py = Get-Command python -ErrorAction SilentlyContinue }
    $vectors = Join-Path $PSScriptRoot 'tests\vectors\out'
    $haveCrypto = $false
    if ($py) {
        # Windows PowerShell 5.1 turns native stderr into a terminating error under 'Stop'.
        try { & $py.Source -c 'import cryptography' 2>$null; $haveCrypto = ($LASTEXITCODE -eq 0) }
        catch { $haveCrypto = $false }
    }
    if ($haveCrypto) {
        Write-Host 'Running core tests...' -ForegroundColor Cyan
        & $py.Source tests\vectors\make_vectors.py $vectors
        if ($LASTEXITCODE -ne 0) { throw 'making test vectors failed' }
        dotnet run -c Release --project tests\PlaudeArchiver.Core.Tests -- $vectors
        if ($LASTEXITCODE -ne 0) { throw 'core tests failed' }
    } else {
        Write-Host 'Skipping core tests (needs Python with: py -m pip install cryptography).' -ForegroundColor Yellow
    }
}

$rid = "win-$Arch"
$out = Join-Path $PSScriptRoot "dist\$rid"
$pubArgs = @('publish', 'src\PlaudeArchiver\PlaudeArchiver.csproj', '-c', 'Release', '-r', $rid, '-o', $out)
if ($FrameworkDependent) { $pubArgs += @('--self-contained', 'false') } else { $pubArgs += @('--self-contained', 'true') }
if (-not $Folder) {
    $pubArgs += @('-p:PublishSingleFile=true', '-p:IncludeNativeLibrariesForSelfExtract=true')
    if (-not $FrameworkDependent) { $pubArgs += '-p:EnableCompressionInSingleFile=true' }
}

Write-Host "Publishing $rid..." -ForegroundColor Cyan
dotnet @pubArgs
if ($LASTEXITCODE -ne 0) { throw 'publish failed' }
Write-Host ''
Write-Host "Done: $out\PlaudeArchiver.exe" -ForegroundColor Green
