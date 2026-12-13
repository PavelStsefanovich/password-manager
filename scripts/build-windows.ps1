param (
    [switch]$CliOnly,
    [switch]$SkipTests,
    [switch]$Package
)

$ErrorActionPreference = 'Stop'
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RootDir = Resolve-Path (Join-Path $ScriptDir '..')
Set-Location $RootDir

if (-not (Get-Command go -ErrorAction SilentlyContinue)) {
    throw "Go compiler ('go') not found in PATH. Install via: winget install GoLang.Go"
}

Write-Host "==> Verifying zero network imports in core vault & CLI..." -ForegroundColor Cyan
$deps = & go list -deps ./pkg/vault/... ./pkg/mobile/... ./internal/cli/... ./cmd/spm-cli
if ($LASTEXITCODE -ne 0) { throw "Dependency inspection failed." }
if ($deps -match '^(net|net/http)$') {
    throw "SECURITY ERROR: prohibited network package detected in vault/CLI dependency tree!"
}

if (-not $SkipTests) {
    Write-Host "==> Running unit & WebView security tests..." -ForegroundColor Cyan
    $env:CGO_ENABLED = '0'
    & go test ./pkg/... ./internal/... ./packaging/windows/gensyso
    if ($LASTEXITCODE -ne 0) { throw "Unit tests failed." }
}

$TargetArch = (& go env GOARCH).Trim()
if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($TargetArch)) {
    $TargetArch = 'amd64'
}

$OutDir = Join-Path $RootDir 'dist\windows'
if (Test-Path $OutDir) { Remove-Item $OutDir -Recurse -Force }
New-Item -ItemType Directory -Path $OutDir | Out-Null

Write-Host "==> Building pure-Go Windows CLI binary (dist\windows\spm.exe)..." -ForegroundColor Cyan
$env:CGO_ENABLED = '0'
$CliSysoPath = Join-Path $RootDir "cmd\spm-cli\rsrc_windows_$TargetArch.syso"
& go run ./packaging/windows/gensyso `
    -arch $TargetArch `
    -rc (Join-Path $RootDir 'packaging\windows\app.rc') `
    -description 'Simple Password Manager CLI' `
    -internal-name 'spm' `
    -original-filename 'spm.exe' `
    -out $CliSysoPath
if ($LASTEXITCODE -ne 0) { throw "CLI Windows resource generation failed." }
try {
    # Omit -s -w on Windows so PE symbol tables remain intact for Windows Defender / Smart App Control heuristics
    & go build -trimpath -o (Join-Path $OutDir 'spm.exe') ./cmd/spm-cli
    if ($LASTEXITCODE -ne 0) { throw "CLI build failed." }
} finally {
    if (Test-Path $CliSysoPath) { Remove-Item $CliSysoPath -Force }
}

if (-not $CliOnly) {
    Write-Host "==> Building pure-Go Windows Desktop GUI binary via Wails v2 WebView2 (dist\windows\SimplePasswordManager.exe)..." -ForegroundColor Cyan
    $SysoPath = Join-Path $RootDir "cmd\spm\rsrc_windows_$TargetArch.syso"
    & go run ./packaging/windows/gensyso `
        -arch $TargetArch `
        -rc (Join-Path $RootDir 'packaging\windows\app.rc') `
        -out $SysoPath
    if ($LASTEXITCODE -ne 0) { throw "Desktop GUI Windows resource generation failed." }
    try {
        $env:CGO_ENABLED = '0'
        & go build -tags desktop,production -trimpath -ldflags="-H=windowsgui" -o (Join-Path $OutDir 'SimplePasswordManager.exe') ./cmd/spm
        if ($LASTEXITCODE -ne 0) { throw "Desktop GUI build failed." }
    } finally {
        if (Test-Path $SysoPath) { Remove-Item $SysoPath -Force }
    }
}

Copy-Item (Join-Path $RootDir 'packaging\icons\favicon.ico') (Join-Path $OutDir 'favicon.ico')
Copy-Item (Join-Path $ScriptDir 'install-windows.ps1') (Join-Path $OutDir 'install-windows.ps1')
Copy-Item (Join-Path $ScriptDir 'uninstall-windows.ps1') (Join-Path $OutDir 'uninstall-windows.ps1')
Copy-Item (Join-Path $RootDir 'README.md') (Join-Path $OutDir 'README.md')

Get-FileHash (Join-Path $OutDir '*.exe') -Algorithm SHA256 |
    ForEach-Object { "$($_.Hash.ToLower())  $(Split-Path $_.Path -Leaf)" } |
    Set-Content (Join-Path $OutDir 'SHA256SUMS.txt') -Encoding ascii

if ($Package) {
    $ZipPath = Join-Path $RootDir 'dist\SimplePasswordManager-windows-amd64.zip'
    if (Test-Path $ZipPath) { Remove-Item $ZipPath -Force }
    Compress-Archive -Path (Join-Path $OutDir '*') -DestinationPath $ZipPath -Optimal
    $zipHash = (Get-FileHash $ZipPath -Algorithm SHA256).Hash.ToLower()
    "$zipHash  $(Split-Path $ZipPath -Leaf)" | Set-Content "$ZipPath.sha256" -Encoding ascii
    Write-Host "==> Created archive: $ZipPath" -ForegroundColor Green
}

Write-Host "==> Windows build succeeded! Artifacts are in: $OutDir" -ForegroundColor Green
