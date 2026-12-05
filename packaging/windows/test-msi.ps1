# Run on a clean Windows x64 CI user. Optional -PreviousMsi exercises a real
# major upgrade and a rejected downgrade using an older release artifact.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Msi,
    [string]$PreviousMsi
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$Msi = (Resolve-Path -LiteralPath $Msi).ProviderPath
if ($PreviousMsi) { $PreviousMsi = (Resolve-Path -LiteralPath $PreviousMsi).ProviderPath }
$programs = [Environment]::GetFolderPath('Programs', 'Create')
$installDir = Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'Programs\Vexor'
$msiLink = Join-Path $programs 'Vexor.lnk'
$cargoLink = Join-Path $programs 'Vexor (Cargo).lnk'
foreach ($path in @($installDir, $msiLink, $cargoLink)) {
    if (Test-Path -LiteralPath $path) { throw "Refusing to disturb an existing installation: $path" }
}
$work = [IO.Directory]::CreateDirectory([IO.Path]::Combine([IO.Path]::GetTempPath(), "Vexor smoke $([Guid]::NewGuid())")).FullName
$shell = New-Object -ComObject WScript.Shell
$installer = New-Object -ComObject WindowsInstaller.Installer

function Invoke-Msi([string]$action, [string]$package, [int]$expected = 0) {
    $log = Join-Path $work "$([Guid]::NewGuid()).log"
    $process = Start-Process "$env:SystemRoot\System32\msiexec.exe" -ArgumentList "$action `"$package`" /qn /norestart /l*v `"$log`"" -PassThru -Wait
    if ($process.ExitCode -ne $expected) {
        if (Test-Path -LiteralPath $log) { Get-Content -LiteralPath $log | Write-Host }
        throw "msiexec $action $package returned $($process.ExitCode); expected $expected"
    }
}
function Get-ProductCode([string]$package) {
    $database = $installer.OpenDatabase($package, 0)
    $view = $database.OpenView('SELECT `Value` FROM `Property` WHERE `Property` = ''ProductCode''')
    $view.Execute()
    $row = $view.Fetch()
    return $row.StringData(1)
}
function Assert-Shortcut([string]$path, [string]$target) {
    if (!(Test-Path -LiteralPath $path -PathType Leaf)) { throw "Missing shortcut: $path" }
    $link = $shell.CreateShortcut($path)
    if ($link.TargetPath -ne $target -or $link.Arguments -or $link.WorkingDirectory.TrimEnd('\') -ne [IO.Path]::GetDirectoryName($target)) {
        throw "Wrong shortcut $path -> $($link.TargetPath) $($link.Arguments) (working directory '$($link.WorkingDirectory)')"
    }
    $icon = ($link.IconLocation -replace ',\s*0$', '').Trim('"')
    if (!(Test-Path -LiteralPath $icon -PathType Leaf)) { throw "Missing shortcut icon for ${path}: $icon" }
}
function Assert-GuiSubsystem([string]$exe) {
    # Inspect the installed PE rather than starting the interactive proxy in CI.
    $reader = [IO.BinaryReader]::new([IO.File]::OpenRead($exe))
    try {
        $reader.BaseStream.Position = 0x3c
        $pe = $reader.ReadInt32()
        $reader.BaseStream.Position = $pe
        if ($reader.ReadUInt32() -ne 0x4550 -or $reader.ReadUInt16() -ne 0x8664) { throw "$exe is not an x64 PE" }
        $reader.BaseStream.Position = $pe + 24 + 68  # OptionalHeader.Subsystem
        if ($reader.ReadUInt16() -ne 2) { throw "$exe does not use the Windows GUI subsystem" }
    } finally {
        $reader.Dispose()
    }
}
function Register-Cargo([string]$exe) {
    $savedLocal = $env:LOCALAPPDATA
    try {
        # Isolate Cargo's icon from real application data; the actual current-user
        # Programs known folder is intentional, and checked for collisions above.
        $env:LOCALAPPDATA = Join-Path $work 'Local App Data'
        $process = Start-Process -FilePath $exe -ArgumentList '--install-app' -PassThru -Wait
        if ($process.ExitCode -ne 0) { throw "--install-app returned $($process.ExitCode)" }
    } finally {
        $env:LOCALAPPDATA = $savedLocal
    }
    Assert-Shortcut $cargoLink $exe
}

$installed = $null
$sentinel = Join-Path $installDir 'unmanaged-user-file.txt'
try {
    $code = Get-ProductCode $Msi
    if ($installer.ProductState($code) -ne -1) { throw "MSI product already registered: $code" }
    if ($PreviousMsi) {
        $previousCode = Get-ProductCode $PreviousMsi
        if ($installer.ProductState($previousCode) -ne -1) { throw "Previous MSI already registered: $previousCode" }
        Invoke-Msi /i $PreviousMsi
        $installed = $PreviousMsi
    }
    Invoke-Msi /i $Msi
    $installed = $Msi
    if ($installer.ProductState($code) -ne 5) { throw 'Current product not registered as installed' }
    if ($PreviousMsi) {
        if ($installer.ProductState($previousCode) -ne -1) { throw 'Upgrade left the previous product registered' }
        Invoke-Msi /i $PreviousMsi 1603
    }
    $gui = Join-Path $installDir 'vexor-gui.exe'
    $cli = Join-Path $installDir 'vexor.exe'
    foreach ($path in @($gui, $cli)) {
        if (!(Test-Path -LiteralPath $path -PathType Leaf)) { throw "Missing installed binary: $path" }
    }
    Assert-Shortcut $msiLink $gui
    Assert-GuiSubsystem $gui
    [IO.File]::WriteAllText($sentinel, 'keep me')

    # Register twice, moving the Cargo root between runs. No PATH or fixed .cargo
    # assumption, no shell interpolation, and only one shortcut after the update.
    $root = [IO.Directory]::CreateDirectory((Join-Path $work 'Cargo root')).FullName
    Copy-Item -LiteralPath $gui -Destination $root
    Register-Cargo (Join-Path $root 'vexor-gui.exe')
    $moved = Join-Path $work "Cargo's second & final root"
    Move-Item -LiteralPath $root -Destination $moved
    $cargoExe = Join-Path $moved 'vexor-gui.exe'
    Register-Cargo $cargoExe

    Invoke-Msi /x $Msi
    $installed = $null
    if ($installer.ProductState($code) -ne -1) { throw 'Uninstall left the product registered' }
    foreach ($path in @($gui, $cli, $msiLink)) {
        if (Test-Path -LiteralPath $path) { throw "Uninstall left an owned file: $path" }
    }
    if ([IO.File]::ReadAllText($sentinel) -cne 'keep me') { throw 'Uninstall changed an unmanaged file' }
    Assert-Shortcut $cargoLink $cargoExe
} finally {
    if ($installed) { Invoke-Msi /x $installed }
    foreach ($path in @($cargoLink, $sentinel)) {
        if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path -Force }
    }
    if ((Test-Path -LiteralPath $installDir) -and ![IO.Directory]::GetFileSystemEntries($installDir).Length) {
        [IO.Directory]::Delete($installDir)
    }
    Remove-Item -Recurse -Force -LiteralPath $work
}
