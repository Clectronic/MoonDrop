#Requires -Version 5.1
[CmdletBinding(SupportsShouldProcess)]
param(
    [string]$InstallDir = 'C:\Program Files\MoonDrop',
    [string]$DataDir = 'C:\ProgramData\MoonDrop',
    [string]$TargetDir = [Environment]::GetFolderPath('Desktop'),
    [string]$CoordPrimaryUrl,
    [string]$CoordBackupUrl,
    [ValidatePattern('^[0-9a-fA-F]{64}$')][string[]]$CoordCertPins,
    [ValidateRange(1, 65535)][int]$TransferPort = 29876,
    [ValidateRange(1, 65535)][int]$MeshPort = 11010,
    [string]$SourceRoot,
    [string]$CaptureWebUrl,
    [string]$CaptureUser,
    [string]$CapturePass,
    [switch]$SkipServiceStart
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'MoonDrop.Common.ps1')

function Show-MoonDropReadiness([string]$AppDir, [string]$CaptureDataDir) {
    $svc = Get-MoonDropServiceRecord 'MoonDropService'
    if ($svc) {
        Write-Host "MoonDropService 启动类型：$($svc.StartMode)，当前状态：$($svc.State)。" -ForegroundColor Cyan
    } else {
        Write-Warning '未检测到 MoonDropService 服务，请检查服务注册状态。'
    }
    $captureExe = Join-Path $AppDir 'runtime\capture\moondrop-capture.exe'
    if ([IO.File]::Exists($captureExe)) {
        Write-Host "内置捕获引擎已就绪：$captureExe（数据目录：$CaptureDataDir）。" -ForegroundColor Cyan
    } else {
        Write-Warning "未检测到内置捕获引擎：$captureExe。"
    }
    $missingMedia = @(Get-MoonDropMediaWhitelist | Where-Object {
        -not [IO.File]::Exists((Join-Path $AppDir "runtime\media\$_"))
    })
    if ($missingMedia.Count) {
        Write-Warning ("缺少内置媒体解码运行库：{0}" -f ($missingMedia -join ', '))
    } else {
        Write-Host "内置媒体解码运行库已就绪：$(Join-Path $AppDir 'runtime\media')。" -ForegroundColor Cyan
    }
}

$startPlan = if ($SkipServiceStart) { '暂不启动服务' } else { '启动 MoonDropService' }
$plan = "安装或更新 MoonDrop 3.0 主程序、内置捕获与媒体运行库、daemon.toml、MoonDropService 服务，$startPlan，设置开机自启和 MoonDrop 防火墙规则组（TCP/UDP $TransferPort、$MeshPort 与捕获媒体端口）"
if (-not $PSCmdlet.ShouldProcess("$InstallDir | $DataDir | $TargetDir", $plan)) { return }

Assert-MoonDropAdministrator
$InstallDir = Get-MoonDropDirectory $InstallDir
$DataDir = Get-MoonDropDirectory $DataDir
Assert-MoonDropLayout

if ($TargetDir -notmatch '^[a-z]:[\\/]' -or -not [IO.Directory]::Exists($TargetDir)) {
    throw '未找到本机桌面，请用 -TargetDir 指定已存在并允许 SYSTEM 写入的本地目录。'
}
$TargetDir = [IO.Path]::GetFullPath($TargetDir).TrimEnd('\')
if ((Test-MoonDropInside $TargetDir $InstallDir) -or (Test-MoonDropInside $TargetDir $DataDir)) {
    throw '接收目录不能位于安装或数据目录中。'
}
if ($CoordBackupUrl -and -not $CoordPrimaryUrl) { throw '请同时指定 -CoordPrimaryUrl。' }
foreach ($url in $CoordPrimaryUrl, $CoordBackupUrl, $CaptureWebUrl) {
    if (-not $url) { continue }
    $uri = [uri]$url
    if (-not $uri.IsAbsoluteUri -or $uri.UserInfo -or $uri.Query -or $uri.Fragment -or
        ($uri.Scheme -ne 'https' -and -not ($uri.Scheme -eq 'http' -and $uri.IsLoopback))) {
        throw '请使用无凭据、无查询参数的 HTTPS 基础 URL。仅本机回环可使用 HTTP。'
    }
}
if ($CaptureWebUrl) {
    $capUri = [uri]$CaptureWebUrl
    if (-not $capUri.IsLoopback) {
        throw '捕获管理地址仅允许绑定本机回环（127.0.0.1）。'
    }
}

$candidateSources = @()
if ($SourceRoot) {
    $candidateSources += [IO.Path]::GetFullPath($ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($SourceRoot))
}
$candidateSources += @(
    $PSScriptRoot
    'F:\moondrop-build-cache\stage'
    'F:\moondrop-build-cache\target\release'
)
$source = $candidateSources | Where-Object {
    $_ -and [IO.File]::Exists((Join-Path $_ 'MoonDrop.exe'))
} | Select-Object -First 1
if (-not $source) {
    throw '未找到 MoonDrop.exe。请先通过 build-allinone-installer.ps1 构建或使用 -SourceRoot 指定暂存目录。'
}
Assert-MoonDropNoReparsePoints $source
$sourceApp = Join-Path $source 'MoonDrop.exe'

$app = Join-Path $InstallDir 'MoonDrop.exe'
$config = Join-Path $DataDir 'daemon.toml'
$ipcDir = Get-MoonDropDirectory (Join-Path $env:ProgramData 'MoonDrop')
Assert-MoonDropOwnership $InstallDir install -Installing
Assert-MoonDropOwnership $DataDir data -Installing
if ($ipcDir -ne $DataDir) {
    if (Test-MoonDropInside $TargetDir $ipcDir) {
        throw '接收目录不能位于 ProgramData\MoonDrop 发现或捕获目录中。'
    }
    if ((Test-MoonDropInside $InstallDir $ipcDir) -or (Test-MoonDropInside $ipcDir $InstallDir) -or
        (Test-MoonDropInside $DataDir $ipcDir) -or (Test-MoonDropInside $ipcDir $DataDir)) {
        throw '自定义目录必须与 ProgramData\MoonDrop 发现目录分开。'
    }
    Assert-MoonDropOwnership $ipcDir ipc -Installing
}

$changes = @{
    data_dir      = $DataDir
    target_dir    = $TargetDir
    listen_addr   = "[::]:$TransferPort"
    transfer_port = $TransferPort
}
if ($CoordPrimaryUrl) {
    $changes.coord_urls = @($CoordPrimaryUrl.TrimEnd('/'))
    if ($CoordBackupUrl) { $changes.coord_urls += $CoordBackupUrl.TrimEnd('/') }
}
if ($PSBoundParameters.ContainsKey('CoordCertPins')) { $changes.coord_cert_pins = @($CoordCertPins) }
$captureCfg = @{}
if ($CaptureWebUrl) { $captureCfg.web_url = $CaptureWebUrl }
if ($PSBoundParameters.ContainsKey('CaptureUser')) { $captureCfg.username = $CaptureUser }
if ($PSBoundParameters.ContainsKey('CapturePass')) { $captureCfg.password = $CapturePass }
if ($captureCfg.Count) { $changes.capture = $captureCfg }

Write-Host '准备受保护的程序、数据与捕获目录，停止旧版本…' -ForegroundColor Cyan
Initialize-MoonDropDirectory $InstallDir install
Initialize-MoonDropDirectory $DataDir data
if ($ipcDir -ne $DataDir) { Initialize-MoonDropDirectory $ipcDir ipc }
# 捕获进程固定使用 %ProgramData%\MoonDrop\capture，与 daemon 的自定义数据目录无关。
$captureDataDir = Initialize-MoonDropCaptureDataDirectory $ipcDir

Stop-MoonDropProcesses -Upgrade
if (Get-Service -Name 'MoonDropDaemon' -ErrorAction SilentlyContinue) {
    Invoke-MoonDropSc delete 'MoonDropDaemon'
    Write-Host '已移除旧版 MoonDropDaemon 服务。' -ForegroundColor Green
}

# 通过标准输入传递 UTF-8 JSON。Rust 校验并原子替换 TOML，保留既有凭据与用户自定义配置。
$OutputEncoding = [Text.UTF8Encoding]::new($false)
$changes | ConvertTo-Json -Compress -Depth 5 | & $sourceApp install-config --config $config
if ($LASTEXITCODE -ne 0) { throw '合并 daemon.toml 失败，请检查原配置与安装包版本。' }

if (-not [string]::Equals($sourceApp, $app, [StringComparison]::OrdinalIgnoreCase)) {
    [IO.File]::Copy($sourceApp, $app, $true)
}
foreach ($scriptName in 'uninstall-moondrop.ps1', 'MoonDrop.Common.ps1') {
    $srcScript = Join-Path $PSScriptRoot $scriptName
    $dstScript = Join-Path $InstallDir $scriptName
    if ([IO.File]::Exists($srcScript) -and -not [string]::Equals($srcScript, $dstScript, [StringComparison]::OrdinalIgnoreCase)) {
        [IO.File]::Copy($srcScript, $dstScript, $true)
    }
}

# 可选安装 Wintun 驱动库
$srcWintun = Join-Path $source 'wintun.dll'
if ([IO.File]::Exists($srcWintun)) {
    $dstWintun = Join-Path $InstallDir 'wintun.dll'
    if (-not [string]::Equals($srcWintun, $dstWintun, [StringComparison]::OrdinalIgnoreCase)) {
        [IO.File]::Copy($srcWintun, $dstWintun, $true)
    }
}

# 部署内置捕获引擎精确 36 文件白名单
$srcCaptureRoot = @((Join-Path $source 'runtime\capture'), (Join-Path $source 'capture')) |
    Where-Object { Test-Path -LiteralPath $_ -PathType Container } |
    Select-Object -First 1
if ($srcCaptureRoot) {
    Assert-MoonDropNoReparsePoints $srcCaptureRoot
    $dstCaptureRoot = Join-Path $InstallDir 'runtime\capture'
    [void][IO.Directory]::CreateDirectory($dstCaptureRoot)
    foreach ($rel in Get-MoonDropCaptureWhitelist) {
        $srcFile = Join-Path $srcCaptureRoot ($rel.Replace('/', '\'))
        if (-not [IO.File]::Exists($srcFile)) {
            throw "源目录缺少捕获引擎白名单文件：$srcFile"
        }
        $dstFile = Join-Path $dstCaptureRoot ($rel.Replace('/', '\'))
        [void][IO.Directory]::CreateDirectory((Split-Path -Parent $dstFile))
        if (-not [string]::Equals($srcFile, $dstFile, [StringComparison]::OrdinalIgnoreCase)) {
            [IO.File]::Copy($srcFile, $dstFile, $true)
        }
    }
}

# 部署内置媒体解码运行库（avcodec-63.dll, avutil-61.dll, swresample-7.dll）
$srcMediaRoot = Join-Path $source 'runtime\media'
if (Test-Path -LiteralPath $srcMediaRoot -PathType Container) {
    Assert-MoonDropNoReparsePoints $srcMediaRoot
    $dstMediaRoot = Join-Path $InstallDir 'runtime\media'
    [void][IO.Directory]::CreateDirectory($dstMediaRoot)
    foreach ($dll in Get-MoonDropMediaWhitelist) {
        $srcDll = Join-Path $srcMediaRoot $dll
        if (-not [IO.File]::Exists($srcDll)) {
            throw "源目录缺少媒体运行库文件：$srcDll"
        }
        $dstDll = Join-Path $dstMediaRoot $dll
        if (-not [string]::Equals($srcDll, $dstDll, [StringComparison]::OrdinalIgnoreCase)) {
            [IO.File]::Copy($srcDll, $dstDll, $true)
        }
    }
}

# 部署第三方许可归档与 SHA-256 清单
$srcLicensesRoot = Join-Path $source 'THIRD_PARTY_LICENSES'
if (Test-Path -LiteralPath $srcLicensesRoot -PathType Container) {
    Assert-MoonDropNoReparsePoints $srcLicensesRoot
    $dstLicensesRoot = Join-Path $InstallDir 'THIRD_PARTY_LICENSES'
    [void][IO.Directory]::CreateDirectory($dstLicensesRoot)
    foreach ($lic in Get-ChildItem -LiteralPath $srcLicensesRoot -Recurse -File -Force) {
        $relLic = $lic.FullName.Substring($srcLicensesRoot.TrimEnd('\').Length + 1)
        $dstLic = Join-Path $dstLicensesRoot $relLic
        [void][IO.Directory]::CreateDirectory((Split-Path -Parent $dstLic))
        if (-not [string]::Equals($lic.FullName, $dstLic, [StringComparison]::OrdinalIgnoreCase)) {
            [IO.File]::Copy($lic.FullName, $dstLic, $true)
        }
    }
}

$srcManifest = Join-Path $source 'manifest.sha256.json'
if ([IO.File]::Exists($srcManifest)) {
    $dstManifest = Join-Path $InstallDir 'manifest.sha256.json'
    if (-not [string]::Equals($srcManifest, $dstManifest, [StringComparison]::OrdinalIgnoreCase)) {
        [IO.File]::Copy($srcManifest, $dstManifest, $true)
    }
}

foreach ($legacyFile in 'moondrop-ui.exe', 'moondrop-daemon.exe') {
    $legacyPath = Join-Path $InstallDir $legacyFile
    if ([IO.File]::Exists($legacyPath)) {
        try { Remove-Item -LiteralPath $legacyPath -Force } catch {}
    }
}

Write-Host "配置已保存到 $config，接收目录为 $TargetDir。" -ForegroundColor Green
Enable-MoonDropSoftwareSas
Set-MoonDropService MoonDropService ('"{0}" run --service --config "{1}"' -f $app, $config) 'MoonDrop 后台服务'
Write-Host '已配置 MoonDropService 自动启动及故障恢复。' -ForegroundColor Green

if (-not (Test-Path -LiteralPath $runKey)) { New-Item -Path $runKey -Force | Out-Null }
if (Get-ItemProperty -LiteralPath $runKey -Name MoonDropUI -ErrorAction SilentlyContinue) {
    Remove-ItemProperty -LiteralPath $runKey -Name MoonDropUI -ErrorAction SilentlyContinue
}
New-ItemProperty -LiteralPath $runKey -Name MoonDrop -PropertyType String -Value ('"{0}"' -f $app) -Force | Out-Null

Set-MoonDropFirewall $app ([uint16]$TransferPort) ([uint16]$MeshPort)
Write-Host "已配置当前用户登录自启与 MoonDrop 防火墙规则组（TCP/UDP $TransferPort、$MeshPort 与捕获媒体端口）。" -ForegroundColor Green

if (-not $SkipServiceStart) {
    Start-Service -Name MoonDropService
} else {
    Write-Host '本次未启动服务，仍保留开机自动启动。' -ForegroundColor Yellow
}

Show-MoonDropReadiness $InstallDir $captureDataDir
Write-Host "部署完成。请用普通用户会话打开 $app 或重新登录 Windows。" -ForegroundColor Green
