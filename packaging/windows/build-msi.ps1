# Requires Windows and the WiX .NET tool: dotnet tool install --tool-path <dir> wix --version 4.0.6
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Version,
    [Parameter(Mandatory)][string]$BinDir,
    [Parameter(Mandatory)][string]$Output,
    [Parameter(Mandatory)][string]$Wix
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

# MSI compares just three integers (8, 8 and 16 bits). Reserve the low byte
# for the prerelease so beta.N -> beta.N+1 -> stable -> next patch orders
# correctly; never truncate, hash, or silently publish colliding versions.
if ($Version -cnotmatch '^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-(alpha|beta|rc)\.(0|[1-9][0-9]*))?$') {
    throw "Unsupported MSI release version '$Version'. Expected X.Y.Z or X.Y.Z-{alpha,beta,rc}.N."
}
$major, $minor, $patch = [int]$Matches[1], [int]$Matches[2], [int]$Matches[3]
if ([Math]::Max($patch, [Math]::Max($major, $minor)) -gt 255) { throw 'MSI version components must be <= 255' }
$rank = 255
if ($Matches.ContainsKey(4)) {
    $revision = [int]$Matches[5]
    if ($revision -gt 63) { throw 'MSI prerelease numbers must be <= 63' }
    $rank = @{alpha=0; beta=64; rc=128}[$Matches[4]] + $revision
}
$msiVersion = "$major.$minor.$($patch * 256 + $rank)"

$bin = (Resolve-Path -LiteralPath $BinDir).ProviderPath
$icon = (Resolve-Path -LiteralPath "$PSScriptRoot/../../crates/vexor-gui/assets/vexor.ico").ProviderPath
$out = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Output)
[IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($out)) | Out-Null
$temp = [IO.Directory]::CreateDirectory([IO.Path]::Combine([IO.Path]::GetTempPath(), [Guid]::NewGuid().ToString())).FullName
$oldRollForward = $env:DOTNET_ROLL_FORWARD
try {
    $env:DOTNET_ROLL_FORWARD = 'Major'
    $actual = & $Wix --version
    if ($LASTEXITCODE -ne 0 -or $actual -notmatch '^4\.0\.6(?:\.0)?(?:\+|\s|$)') { throw "Expected WiX 4.0.6, got '$actual'" }
    & $Wix build "$PSScriptRoot/vexor.wxs" -arch x64 -intermediateFolder $temp -pdbtype none `
        -d "ReleaseVersion=$Version" -d "MsiVersion=$msiVersion" -d "BinDir=$bin" -d "IconFile=$icon" -out $out
    if ($LASTEXITCODE -ne 0) { throw "WiX build failed ($LASTEXITCODE)" }
} finally {
    $env:DOTNET_ROLL_FORWARD = $oldRollForward
    Remove-Item -LiteralPath $temp -Force -Recurse
}
