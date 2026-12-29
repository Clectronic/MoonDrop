#Requires -Version 5.1
[CmdletBinding()]
param(
    [string]$CoordPrimaryUrl,
    [string]$CoordBackupUrl,
    [string[]]$CoordCertPins,
    [string]$BuildCacheRoot = 'F:\moondrop-build-cache',
    [string]$ReleaseRoot,
    [string]$CaptureStageDir,
    [string]$MediaBinDir,
    [string]$WintunPath,
    [string]$LicensesDir,
    [string]$BundleCacheDir,
    [string]$OutputExe,
    [string]$StageManifestPath,
    [switch]$SkipBuild
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem
. (Join-Path $PSScriptRoot 'MoonDrop.Common.ps1')

$root = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
$BuildCacheRoot = [IO.Path]::GetFullPath(
    $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($BuildCacheRoot)
).TrimEnd('\')

if ($BuildCacheRoot.StartsWith('C:\', [StringComparison]::OrdinalIgnoreCase) -or $BuildCacheRoot -ieq 'C:') {
    throw "禁止将构建缓存写入 C 盘，请使用独立构建缓存根（默认 F:\moondrop-build-cache）。当前值：$BuildCacheRoot"
}
if (-not (Test-Path -LiteralPath $BuildCacheRoot -PathType Container)) {
    throw "构建缓存根目录不存在：$BuildCacheRoot"
}

# 所有构建临时目录、Cargo 缓存与构建输出严格隔离在 BuildCacheRoot 下，绝不污染 C 盘。
$isolatedPaths = @{
    TEMP                       = 'tmp'
    TMP                        = 'tmp'
    TMPDIR                     = 'tmp'
    CARGO_HOME                 = 'cargo-home'
    CARGO_TARGET_DIR           = 'target'
    VCPKG_ROOT                 = 'vcpkg'
    VCPKG_DOWNLOADS            = 'downloads'
    VCPKG_DEFAULT_BINARY_CACHE = 'vcpkg-cache'
    SCCACHE_DIR                = 'sccache'
}
foreach ($envKey in $isolatedPaths.Keys) {
    $envDir = Join-Path $BuildCacheRoot $isolatedPaths[$envKey]
    [void][IO.Directory]::CreateDirectory($envDir)
    [Environment]::SetEnvironmentVariable($envKey, $envDir, 'Process')
}
[Environment]::SetEnvironmentVariable('CARGO_INCREMENTAL', '0', 'Process')
[Environment]::SetEnvironmentVariable('VCPKG_DISABLE_METRICS', '1', 'Process')
[Environment]::SetEnvironmentVariable('CARGO_NET_GIT_FETCH_WITH_CLI', 'true', 'Process')

$protocExe = Join-Path $BuildCacheRoot 'deps\protoc\bin\protoc.exe'
$protocInc = Join-Path $BuildCacheRoot 'deps\protoc\include'
if ([IO.File]::Exists($protocExe)) {
    [Environment]::SetEnvironmentVariable('PROTOC', $protocExe, 'Process')
    [Environment]::SetEnvironmentVariable('PROTOC_INCLUDE', $protocInc, 'Process')
    $protocBinDir = Split-Path -Parent $protocExe
    if ($env:PATH -notlike "*$protocBinDir*") {
        [Environment]::SetEnvironmentVariable('PATH', "$protocBinDir;$env:PATH", 'Process')
    }
}

if (-not $ReleaseRoot) { $ReleaseRoot = Join-Path $BuildCacheRoot 'target\release' }
if (-not $CaptureStageDir) { $CaptureStageDir = Join-Path $BuildCacheRoot 'stage\capture' }
if (-not $MediaBinDir) { $MediaBinDir = Join-Path $BuildCacheRoot 'deps\ffmpeg\bin' }
if (-not $BundleCacheDir) { $BundleCacheDir = Join-Path $BuildCacheRoot 'stage' }
if (-not $OutputExe) { $OutputExe = Join-Path $BundleCacheDir 'MoonDrop-Setup-x64.exe' }
if (-not $StageManifestPath) { $StageManifestPath = Join-Path $BundleCacheDir 'manifest.sha256.json' }

$ReleaseRoot = [IO.Path]::GetFullPath($ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($ReleaseRoot))
$CaptureStageDir = [IO.Path]::GetFullPath($ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($CaptureStageDir))
$MediaBinDir = [IO.Path]::GetFullPath($ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($MediaBinDir))
$BundleCacheDir = [IO.Path]::GetFullPath($ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($BundleCacheDir))
$OutputExe = [IO.Path]::GetFullPath($ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputExe))
$StageManifestPath = [IO.Path]::GetFullPath($ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($StageManifestPath))

if (-not $CoordPrimaryUrl) {
    $config = @($BundleCacheDir, $root, $PSScriptRoot, $ReleaseRoot) |
        ForEach-Object { Join-Path $_ 'prod_endpoints.json' } |
        Where-Object { [IO.File]::Exists($_) } |
        Select-Object -First 1
    if (-not $config) { throw '请传入 -CoordPrimaryUrl 或提供 prod_endpoints.json。' }
    $defaults = [IO.File]::ReadAllText($config, [Text.UTF8Encoding]::new($false, $true)) | ConvertFrom-Json
    $CoordPrimaryUrl = $defaults.coord_urls[0]
    if (-not $CoordBackupUrl -and $defaults.coord_urls.Count -gt 1) { $CoordBackupUrl = $defaults.coord_urls[1] }
    if (-not $PSBoundParameters.ContainsKey('CoordCertPins') -and $defaults.PSObject.Properties['coord_cert_pins']) {
        $CoordCertPins = $defaults.coord_cert_pins
    }
}

$urls = @($CoordPrimaryUrl.TrimEnd('/'))
if ($CoordBackupUrl) { $urls += $CoordBackupUrl.TrimEnd('/') }
$pins = @()
foreach ($pin in $CoordCertPins) {
    if ($pin -notmatch '^[0-9a-fA-F]{64}$') { throw '证书指纹必须为 64 个十六进制字符。' }
    $pins += $pin.ToLowerInvariant()
}
foreach ($base in $urls) {
    $uri = [uri]$base
    if (-not $uri.IsAbsoluteUri -or -not $uri.Host -or $uri.UserInfo -or $uri.Query -or $uri.Fragment -or
        ($uri.Scheme -ne 'https' -and -not ($uri.Scheme -eq 'http' -and $uri.IsLoopback -and -not $pins.Count))) {
        throw '协调服务器需要 HTTPS 基础地址。仅未固定证书的回环地址允许 HTTP。'
    }
}

if (-not $SkipBuild) {
    Push-Location -LiteralPath $root
    try {
        & cargo build --release --locked -p moondrop-ui -p moondrop-installer
        if ($LASTEXITCODE -ne 0) { throw "Cargo 构建失败，退出码 $LASTEXITCODE" }
    } finally { Pop-Location }
}

function Get-Sha256Hex([string]$FilePath) {
    (Get-FileHash -Algorithm SHA256 -LiteralPath $FilePath).Hash.ToUpperInvariant()
}

function Get-Sha256HexFromBytes([byte[]]$Buffer) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        ([BitConverter]::ToString($sha.ComputeHash($Buffer))).Replace('-', '').ToUpperInvariant()
    } finally { $sha.Dispose() }
}

$timer = [Diagnostics.Stopwatch]::StartNew()
$stub = Join-Path $ReleaseRoot 'moondrop-installer.exe'
$files = [ordered]@{}

# 1. 核心可执行文件与安装/卸载脚本
$files['MoonDrop.exe'] = Join-Path $ReleaseRoot 'MoonDrop.exe'
foreach ($scriptName in 'install-moondrop.ps1', 'uninstall-moondrop.ps1', 'MoonDrop.Common.ps1') {
    $files[$scriptName] = Join-Path $PSScriptRoot $scriptName
}

# 2. 可选 Wintun 驱动库（仅当存在已校验副本时收入）
if (-not $WintunPath) {
    $wintunCandidates = @(
        (Join-Path $BuildCacheRoot 'stage\network\wintun.dll')
        (Join-Path $BuildCacheRoot 'deps\wintun\amd64\wintun.dll')
        (Join-Path $ReleaseRoot 'wintun.dll')
    )
    $WintunPath = $wintunCandidates | Where-Object { [IO.File]::Exists($_) } | Select-Object -First 1
    if (-not $WintunPath) {
        $crateWintun = Get-ChildItem -Path $BuildCacheRoot -Directory -Filter 'cargo-home*' -ErrorAction SilentlyContinue |
            ForEach-Object {
                $regSrc = Join-Path $_.FullName 'registry\src'
                if (Test-Path -LiteralPath $regSrc) {
                    Get-ChildItem -Path $regSrc -Directory -ErrorAction SilentlyContinue |
                        ForEach-Object {
                            Get-ChildItem -Path $_.FullName -Directory -Filter 'wintun-*' -ErrorAction SilentlyContinue |
                                ForEach-Object { Join-Path $_.FullName 'wintun\bin\amd64\wintun.dll' }
                        }
                }
            } |
            Where-Object { [IO.File]::Exists($_) } |
            Select-Object -First 1
        if ($crateWintun) { $WintunPath = $crateWintun }
    }
}
if ($WintunPath) {
    $WintunPath = [IO.Path]::GetFullPath($ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($WintunPath))
    Assert-MoonDropNoReparsePoints $WintunPath
    $files['wintun.dll'] = $WintunPath
}

# 3. 捕获引擎精确 36 文件白名单（moondrop-capture.exe + assets/apps.json + 34 份 DirectX HLSL 着色器）
if (-not (Test-Path -LiteralPath $CaptureStageDir -PathType Container)) {
    throw "缺少捕获引擎暂存目录：$CaptureStageDir"
}
Assert-MoonDropNoReparsePoints $CaptureStageDir
$captureWhitelist = @(Get-MoonDropCaptureWhitelist)
if ($captureWhitelist.Count -ne 36) {
    throw "捕获引擎白名单数量异常，期望 36，实际 $($captureWhitelist.Count)。"
}
$captureSet = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
foreach ($rel in $captureWhitelist) { [void]$captureSet.Add($rel) }
$actualCaptureFiles = @(Get-ChildItem -LiteralPath $CaptureStageDir -Recurse -File -Force)
foreach ($found in $actualCaptureFiles) {
    $relNorm = $found.FullName.Substring($CaptureStageDir.TrimEnd('\').Length + 1).Replace('\', '/')
    if (-not $captureSet.Contains($relNorm)) {
        throw "捕获暂存目录存在白名单外文件，拒绝打包：$relNorm"
    }
}
foreach ($rel in $captureWhitelist) {
    $srcPath = Join-Path $CaptureStageDir ($rel.Replace('/', '\'))
    if (-not [IO.File]::Exists($srcPath)) {
        throw "缺少捕获引擎白名单文件：$srcPath"
    }
    $files["runtime/capture/$rel"] = $srcPath
}

# 4. 媒体解码运行库精确 3 文件白名单（avcodec-63.dll, avutil-61.dll, swresample-7.dll）
if (-not (Test-Path -LiteralPath $MediaBinDir -PathType Container)) {
    throw "缺少媒体运行库目录：$MediaBinDir"
}
Assert-MoonDropNoReparsePoints $MediaBinDir
$mediaWhitelist = @(Get-MoonDropMediaWhitelist)
foreach ($dll in $mediaWhitelist) {
    $dllPath = Join-Path $MediaBinDir $dll
    if (-not [IO.File]::Exists($dllPath)) {
        throw "缺少媒体运行库文件：$dllPath"
    }
    $files["runtime/media/$dll"] = $dllPath
}

# 5. THIRD_PARTY_LICENSES 归档目录（GPL-3.0-only 及依赖组件许可声明）
$licenseStageDir = Join-Path $BuildCacheRoot 'stage\THIRD_PARTY_LICENSES'
if (Test-Path -LiteralPath $licenseStageDir) {
    Assert-MoonDropNoReparsePoints $licenseStageDir
    Remove-Item -LiteralPath $licenseStageDir -Recurse -Force
}
[void][IO.Directory]::CreateDirectory($licenseStageDir)

$utf8NoBom = [Text.UTF8Encoding]::new($false)
$gplSources = @()
if ($LicensesDir) { $gplSources += (Join-Path $LicensesDir 'GPL-3.0-ONLY.txt') }
$gplSources += @(
    (Join-Path $BuildCacheRoot 'deps\licenses\GPL-3.0-ONLY.txt')
    (Join-Path $root 'LICENSE')
)
$gplSource = $gplSources | Where-Object { $_ -and [IO.File]::Exists($_) } | Select-Object -First 1
$gplDest = Join-Path $licenseStageDir 'GPL-3.0-ONLY.txt'
if ($gplSource) {
    [IO.File]::Copy($gplSource, $gplDest, $true)
} else {
    $gplNotice = @(
        'MoonDrop 3.0 — GNU General Public License v3.0 only (GPL-3.0-only)'
        ''
        'SPDX-License-Identifier: GPL-3.0-only'
        ''
        'This distribution of MoonDrop 3.0 (including MoonDrop.exe, moondrop-capture.exe,'
        'and moondrop-installer.exe) incorporates components licensed under the GNU General'
        'Public License, Version 3 only (GPL-3.0-only), and the GNU Lesser General Public'
        'License, Version 3 (LGPL-3.0).'
        ''
        'Corresponding source code, build scripts, and patch records are archived with the'
        'release artifacts in accordance with GPL-3.0 Sections 4, 5, and 6.'
        'Full license text: https://www.gnu.org/licenses/gpl-3.0.txt'
    ) -join "`r`n"
    [IO.File]::WriteAllText($gplDest, $gplNotice + "`r`n", $utf8NoBom)
}

$ffmpegLicense = Join-Path (Split-Path -Parent $MediaBinDir) 'LICENSE.txt'
if ([IO.File]::Exists($ffmpegLicense)) {
    [IO.File]::Copy($ffmpegLicense, (Join-Path $licenseStageDir 'FFMPEG-LGPL-3.0.txt'), $true)
}

$noticesText = @(
    'MoonDrop 3.0 — Third-Party Dependency License Notices'
    '====================================================='
    ''
    '1. MoonDrop Unified Application & Capture Worker'
    '   License: GPL-3.0-only (see GPL-3.0-ONLY.txt)'
    ''
    '2. FFmpeg Shared Media Libraries (avcodec-63.dll, avutil-61.dll, swresample-7.dll)'
    '   License: LGPL-3.0-or-later (see FFMPEG-LGPL-3.0.txt)'
    '   Mode: Dynamically loaded shared libraries under runtime/media/'
    ''
    '3. Built-in Mesh Networking Library'
    '   License: LGPL-3.0'
    ''
    '4. Wintun Virtual Network Adapter Library (wintun.dll, WireGuard LLC)'
    '   License: GPL-2.0 (distributed unmodified with vendor Authenticode signature)'
    ''
    '5. OpenSSL (Apache-2.0), Expat (MIT), Opus (BSD-3-Clause), Rust crates (MIT / Apache-2.0 / ISC)'
    '   Complete dependency lockfile and corresponding source records are archived alongside'
    '   this release build.'
) -join "`r`n"
[IO.File]::WriteAllText((Join-Path $licenseStageDir 'NOTICES.txt'), $noticesText + "`r`n", $utf8NoBom)

if ($LicensesDir -and (Test-Path -LiteralPath $LicensesDir -PathType Container)) {
    $LicensesDir = [IO.Path]::GetFullPath($ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($LicensesDir))
    Assert-MoonDropNoReparsePoints $LicensesDir
    foreach ($extra in Get-ChildItem -LiteralPath $LicensesDir -Recurse -File -Force) {
        $relLic = $extra.FullName.Substring($LicensesDir.TrimEnd('\').Length + 1).Replace('\', '/')
        $dstLic = Join-Path $licenseStageDir ($relLic.Replace('/', '\'))
        [void][IO.Directory]::CreateDirectory((Split-Path -Parent $dstLic))
        [IO.File]::Copy($extra.FullName, $dstLic, $true)
    }
}

foreach ($licFile in Get-ChildItem -LiteralPath $licenseStageDir -Recurse -File -Force | Sort-Object FullName) {
    $relLic = $licFile.FullName.Substring($licenseStageDir.TrimEnd('\').Length + 1).Replace('\', '/')
    $files["THIRD_PARTY_LICENSES/$relLic"] = $licFile.FullName
}

# 校验所有输入文件存在、非空且不与输出目标冲突
foreach ($path in @($stub) + @($files.Values)) {
    if (-not [IO.File]::Exists($path) -or [IO.FileInfo]::new($path).Length -eq 0) {
        throw "缺少文件或内容为空：$path"
    }
    if ([string]::Equals([IO.Path]::GetFullPath($path), $OutputExe, [StringComparison]::OrdinalIgnoreCase)) {
        throw '输出文件不能覆盖输入文件。'
    }
}

$bundleDefaultsObj = [ordered]@{
    coord_urls      = $urls
    coord_cert_pins = $pins
    transfer_port   = 29876
    mesh_port       = 11010
}
$defaultsJson = $bundleDefaultsObj | ConvertTo-Json -Compress
$defaultsBytes = $utf8NoBom.GetBytes($defaultsJson)

# 生成逐文件 SHA-256 清单（含媒体 DLL 与捕获白名单摘要）
$manifestEntries = [Collections.Generic.List[object]]::new()
$expectedHashes = @{}
$expectedLengths = @{}

$defaultsHash = Get-Sha256HexFromBytes $defaultsBytes
$expectedHashes['bundle_defaults.json'] = $defaultsHash
$expectedLengths['bundle_defaults.json'] = $defaultsBytes.Length
$manifestEntries.Add([ordered]@{
    path   = 'bundle_defaults.json'
    size   = $defaultsBytes.Length
    sha256 = $defaultsHash
})

foreach ($entryKey in ($files.Keys | Sort-Object)) {
    $srcPath = $files[$entryKey]
    $fi = [IO.FileInfo]::new($srcPath)
    $sha = Get-Sha256Hex $srcPath
    $expectedHashes[$entryKey] = $sha
    $expectedLengths[$entryKey] = $fi.Length
    $manifestEntries.Add([ordered]@{
        path   = $entryKey
        size   = $fi.Length
        sha256 = $sha
    })
}

$manifestObj = [ordered]@{
    schema_version     = 3
    product            = 'MoonDrop'
    version            = '3.0.0'
    generated_utc      = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')
    capture_file_count = $captureWhitelist.Count
    media_file_count   = $mediaWhitelist.Count
    files              = $manifestEntries
}
$manifestJson = $manifestObj | ConvertTo-Json -Depth 5
$manifestBytes = $utf8NoBom.GetBytes($manifestJson)
$manifestHash = Get-Sha256HexFromBytes $manifestBytes
$expectedHashes['manifest.sha256.json'] = $manifestHash
$expectedLengths['manifest.sha256.json'] = $manifestBytes.Length

[void][IO.Directory]::CreateDirectory((Split-Path -Parent $StageManifestPath))
[IO.File]::WriteAllBytes($StageManifestPath, $manifestBytes)

$folder = [IO.Path]::GetDirectoryName($OutputExe)
[void][IO.Directory]::CreateDirectory($folder)
$temp = Join-Path $folder ([IO.Path]::GetRandomFileName())
try {
    # 将 ZIP 直接追加到 PE 安装引导程序之后，使用可寻址流记录绝对偏移。
    $dest = [IO.File]::Open($temp, [IO.FileMode]::CreateNew, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
    try {
        $source = [IO.File]::OpenRead($stub)
        try { $source.CopyTo($dest) } finally { $source.Dispose() }
        $zip = [IO.Compression.ZipArchive]::new($dest, [IO.Compression.ZipArchiveMode]::Create, $true)
        try {
            foreach ($mem in @(
                @{ Name = 'bundle_defaults.json'; Bytes = $defaultsBytes }
                @{ Name = 'manifest.sha256.json'; Bytes = $manifestBytes }
            )) {
                $entry = $zip.CreateEntry($mem.Name, [IO.Compression.CompressionLevel]::Optimal)
                $writer = $entry.Open()
                try { $writer.Write($mem.Bytes, 0, $mem.Bytes.Length) } finally { $writer.Dispose() }
            }
            foreach ($entryKey in ($files.Keys | Sort-Object)) {
                $level = if ($entryKey -match '\.(exe|dll|sys|zip)$') {
                    [IO.Compression.CompressionLevel]::NoCompression
                } else {
                    [IO.Compression.CompressionLevel]::Optimal
                }
                [void][IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip, $files[$entryKey], $entryKey, $level)
            }
        } finally { $zip.Dispose() }
    } finally { $dest.Dispose() }

    if ([IO.File]::Exists($OutputExe)) {
        [IO.File]::Replace($temp, $OutputExe, [NullString]::Value)
    } else {
        [IO.File]::Move($temp, $OutputExe)
    }
} finally {
    if ([IO.File]::Exists($temp)) { [IO.File]::Delete($temp) }
}

# 读回校验：逐条验证条目数、字节长度与 SHA-256 摘要
$check = [IO.Compression.ZipFile]::OpenRead($OutputExe)
try {
    $expectedCount = $files.Count + 2
    if ($check.Entries.Count -ne $expectedCount) {
        throw "ZIP 文件清单数量不符：期望 $expectedCount，实际 $($check.Entries.Count)。"
    }
    foreach ($name in $expectedHashes.Keys) {
        $entry = $check.GetEntry($name)
        if (-not $entry -or $entry.Length -ne $expectedLengths[$name]) {
            throw "条目缺失或长度有误：$name"
        }
        $stream = $entry.Open()
        $sha = [Security.Cryptography.SHA256]::Create()
        try {
            $actualHash = ([BitConverter]::ToString($sha.ComputeHash($stream))).Replace('-', '').ToUpperInvariant()
        } finally {
            $sha.Dispose()
            $stream.Dispose()
        }
        if ($actualHash -cne $expectedHashes[$name]) {
            throw "条目 SHA-256 校验失败：$name"
        }
    }
    $timer.Stop()
    Write-Host ('已打包并校验全部 {0} 个条目（含 36 项捕获文件、3 项媒体 DLL 与许可目录），清单已写入 {1}，用时 {2:F2} 秒。' -f $check.Entries.Count, $StageManifestPath, $timer.Elapsed.TotalSeconds)
    Get-Item -LiteralPath $OutputExe
} finally { $check.Dispose() }
