# Сборка VPN Check: Windows 11 x64 (exe и zip), Linux amd64/arm64 и macOS (универсальная) в tar.gz,
# контрольные суммы и описания для Scoop, Homebrew и winget.
# Требуется Go 1.27+ (https://go.dev/dl/). Запуск: .\build.ps1 [-Version 1.0.0] [-SkipTests]
[CmdletBinding()]
param(
    [string]$Version = "",
    [switch]$SkipTests,
    [switch]$Console   # собрать с консольным окном (для отладки), по умолчанию -H windowsgui
)

$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

if (-not (Get-Command go -ErrorAction SilentlyContinue)) {
    throw "Go не найден в PATH. Установите Go 1.27+ (winget install GoLang.Go) и откройте новый терминал."
}
$goVersion = (go version)
Write-Host "Go: $goVersion"

if ($Version -eq "") {
    # Версия по умолчанию берётся из internal/app/app.go (правило: большое изменение +1.0, остальные +0.1).
    $m = Select-String -Path (Join-Path $PSScriptRoot "internal\app\app.go") -Pattern 'var Version = "([^"]+)"'
    $Version = if ($m) { $m.Matches[0].Groups[1].Value } else { "1.0" }
}

# Ресурсы Windows (значок, сведения о версии) лежат в cmd\vpncheck\rsrc_windows_amd64.syso и
# подхватываются go build автоматически. Пересоздать после смены значка или версии:
#   go run tools/mkicon/main.go winres/icon.png
#   go run github.com/tc-hib/go-winres@v0.3.3 make --in winres/winres.json --out cmd/vpncheck/rsrc --arch amd64

$dist = Join-Path $PSScriptRoot "dist"
New-Item -ItemType Directory -Force $dist | Out-Null
$exe = Join-Path $dist "VPNCheck.exe"

if (-not $SkipTests) {
    Write-Host "== go vet ./..."
    go vet ./...
    if ($LASTEXITCODE -ne 0) { throw "go vet завершился с ошибкой" }
    Write-Host "== go test ./..."
    go test ./...
    if ($LASTEXITCODE -ne 0) { throw "тесты не прошли" }
}

$ldflags = "-s -w -X vpncheck/internal/app.Version=$Version"
if (-not $Console) { $ldflags += " -H windowsgui" }

Write-Host "== go build ($Version)"
$env:GOOS = "windows"; $env:GOARCH = "amd64"; $env:CGO_ENABLED = "0"
go build -trimpath -ldflags $ldflags -o $exe ./cmd/vpncheck
if ($LASTEXITCODE -ne 0) { throw "сборка не удалась" }

$size = (Get-Item $exe).Length
$hash = (Get-FileHash -Algorithm SHA256 $exe).Hash
Write-Host ("VPNCheck.exe: {0:N2} МБ, SHA-256 {1}" -f ($size / 1MB), $hash)

# Имена архивов без номера версии: ссылка .../releases/latest/download/<имя> всегда ведёт на
# последний выпуск (README, сайт, Scoop, Homebrew, winget).
$docs = @((Join-Path $PSScriptRoot "README.md"), (Join-Path $PSScriptRoot "README.ru.md"), (Join-Path $PSScriptRoot "LICENSE"), (Join-Path $PSScriptRoot "docs\REGISTRY.md"))
Get-ChildItem $dist -Filter "VPNCheck-*" -File | Where-Object { $_.Name -match '\.(zip|tar\.gz)$' } | Remove-Item

# Windows: ZIP с exe, README, документацией по реестру и контрольной суммой.
$zip = Join-Path $dist "VPNCheck-windows-amd64.zip"
$stage = Join-Path $dist "stage"
Remove-Item -Recurse -Force $stage -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force $stage | Out-Null
Copy-Item $exe $stage
Copy-Item $docs $stage
"$hash *VPNCheck.exe" | Set-Content -Encoding ascii (Join-Path $stage "VPNCheck.exe.sha256")
Compress-Archive -Path (Join-Path $stage "*") -DestinationPath $zip
Remove-Item -Recurse -Force $stage
Write-Host "ZIP: $zip"

$ldUnix = "-s -w -X vpncheck/internal/app.Version=$Version"
function Build-Unix([string]$goos, [string]$arch, [string]$out) {
    $env:GOOS = $goos; $env:GOARCH = $arch; $env:CGO_ENABLED = "0"
    go build -trimpath -ldflags $ldUnix -o $out ./cmd/vpncheck
    $code = $LASTEXITCODE
    $env:GOOS = ""; $env:GOARCH = ""
    if ($code -ne 0) { throw "сборка для $goos $arch не удалась" }
}
function Pack-Unix([string]$stageDir, [string]$tgz) {
    $bin = Join-Path $stageDir "vpncheck"
    $binHash = (Get-FileHash -Algorithm SHA256 $bin).Hash.ToLower()
    "$binHash  vpncheck" | Set-Content -Encoding ascii -NoNewline (Join-Path $stageDir "vpncheck.sha256")
    Copy-Item $docs $stageDir
    go run ./tools/tarball -out $tgz -dir "VPNCheck-$Version" -exec vpncheck (Get-ChildItem $stageDir | ForEach-Object FullName)
    if ($LASTEXITCODE -ne 0) { throw "архив $tgz не собран" }
    Remove-Item -Recurse -Force $stageDir
    return $binHash
}

# Linux: amd64 и arm64, статический бинарник без CGO, архив tar.gz с правами 0755 на программу.
foreach ($arch in @("amd64", "arm64")) {
    $linStage = Join-Path $dist "stage-linux-$arch"
    Remove-Item -Recurse -Force $linStage -ErrorAction SilentlyContinue
    New-Item -ItemType Directory -Force $linStage | Out-Null
    Build-Unix "linux" $arch (Join-Path $linStage "vpncheck")
    $tgz = Join-Path $dist "VPNCheck-linux-$arch.tar.gz"
    $h = Pack-Unix $linStage $tgz
    Write-Host ("Linux {0}: {1}, SHA-256 программы {2}" -f $arch, $tgz, $h)
}

# macOS: одна универсальная программа для Apple M1–M4 и Intel (tools/lipo склеивает две сборки).
$macStage = Join-Path $dist "stage-macos"
Remove-Item -Recurse -Force $macStage -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force $macStage | Out-Null
$macAmd = Join-Path $dist "vpncheck-darwin-amd64.tmp"
$macArm = Join-Path $dist "vpncheck-darwin-arm64.tmp"
Build-Unix "darwin" "amd64" $macAmd
Build-Unix "darwin" "arm64" $macArm
go run ./tools/lipo -out (Join-Path $macStage "vpncheck") $macAmd $macArm
if ($LASTEXITCODE -ne 0) { throw "универсальная программа для macOS не собрана" }
Remove-Item $macAmd, $macArm
$tgz = Join-Path $dist "VPNCheck-macos.tar.gz"
$h = Pack-Unix $macStage $tgz
Write-Host ("macOS (универсальная): {0}, SHA-256 программы {1}" -f $tgz, $h)
$env:GOOS = ""; $env:GOARCH = ""; $env:CGO_ENABLED = ""

# Контрольные суммы выпуска и описания для менеджеров пакетов (Scoop, Homebrew, winget).
$assets = @("VPNCheck-windows-amd64.zip", "VPNCheck.exe", "VPNCheck-macos.tar.gz", "VPNCheck-linux-amd64.tar.gz", "VPNCheck-linux-arm64.tar.gz")
$sums = foreach ($a in $assets) { "{0}  {1}" -f (Get-FileHash -Algorithm SHA256 (Join-Path $dist $a)).Hash.ToLower(), $a }
$sums | Set-Content -Encoding ascii (Join-Path $dist "SHA256SUMS.txt")
go run ./tools/manifests -version $Version -sums (Join-Path $dist "SHA256SUMS.txt")
if ($LASTEXITCODE -ne 0) { throw "описания для менеджеров пакетов не записаны" }
Write-Host "SHA256SUMS: $(Join-Path $dist 'SHA256SUMS.txt')"
Write-Host "Программы не подписаны: Windows (SmartScreen) и macOS (Gatekeeper) могут предупредить. Не отключайте защиту; сверьте SHA-256 и разрешите запуск только при совпадении."
