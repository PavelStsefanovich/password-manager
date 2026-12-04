$ErrorActionPreference = 'Stop'
$InstallDir = Join-Path $env:LOCALAPPDATA 'Programs\SimplePasswordManager'
$ShortcutPath = Join-Path ([Environment]::GetFolderPath('Programs')) 'Simple Password Manager.lnk'

if (Test-Path $ShortcutPath) { Remove-Item $ShortcutPath -Force }
if (Test-Path $InstallDir) { Remove-Item $InstallDir -Recurse -Force }

$UserPath = [Environment]::GetEnvironmentVariable('Path', 'User')
$Filtered = ($UserPath -split ';' | Where-Object { $_ -and $_ -ne $InstallDir }) -join ';'
[Environment]::SetEnvironmentVariable('Path', $Filtered, 'User')

Write-Host "Uninstalled Simple Password Manager. (Vault files and %LOCALAPPDATA%\SimplePasswordManager\config.json were preserved.)" -ForegroundColor Cyan
