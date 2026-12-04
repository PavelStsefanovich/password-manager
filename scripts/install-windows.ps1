$ErrorActionPreference = 'Stop'
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path

if (Test-Path (Join-Path $ScriptDir 'spm.exe')) {
    $SrcDir = $ScriptDir
} elseif (Test-Path (Join-Path $ScriptDir '..\dist\windows\spm.exe')) {
    $SrcDir = Resolve-Path (Join-Path $ScriptDir '..\dist\windows')
} else {
    throw "Built binaries not found. Run .\scripts\build-windows.ps1 first."
}

$InstallDir = Join-Path $env:LOCALAPPDATA 'Programs\SimplePasswordManager'
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null

Copy-Item (Join-Path $SrcDir 'spm.exe') $InstallDir -Force
Unblock-File -Path (Join-Path $InstallDir 'spm.exe') -ErrorAction SilentlyContinue
if (Test-Path (Join-Path $SrcDir 'SimplePasswordManager.exe')) {
    Copy-Item (Join-Path $SrcDir 'SimplePasswordManager.exe') $InstallDir -Force
    Unblock-File -Path (Join-Path $InstallDir 'SimplePasswordManager.exe') -ErrorAction SilentlyContinue
}
Copy-Item (Join-Path $SrcDir 'favicon.ico') $InstallDir -Force

# Add InstallDir to User PATH so 'spm' works in any terminal
$UserPath = [Environment]::GetEnvironmentVariable('Path', 'User')
if ($UserPath -notlike "*$InstallDir*") {
    [Environment]::SetEnvironmentVariable('Path', "$UserPath;$InstallDir", 'User')
}

# Create Start Menu shortcut if GUI binary is present
$GuiExe = Join-Path $InstallDir 'SimplePasswordManager.exe'
if (Test-Path $GuiExe) {
    $StartMenu = [Environment]::GetFolderPath('Programs')
    $ShortcutPath = Join-Path $StartMenu 'Simple Password Manager.lnk'
    $WshShell = New-Object -ComObject WScript.Shell
    $Shortcut = $WshShell.CreateShortcut($ShortcutPath)
    $Shortcut.TargetPath = $GuiExe
    $Shortcut.IconLocation = Join-Path $InstallDir 'favicon.ico'
    $Shortcut.WorkingDirectory = $InstallDir
    $Shortcut.Save()
}

Write-Host "Installed Simple Password Manager to $InstallDir" -ForegroundColor Green
Write-Host "Restart your terminal to run 'spm' from anywhere."
