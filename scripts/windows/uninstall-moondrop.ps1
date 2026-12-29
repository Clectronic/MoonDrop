#Requires -Version 5.1
[CmdletBinding(SupportsShouldProcess)]
param(
    [string]$InstallDir = 'C:\Program Files\MoonDrop',
    [string]$DataDir = 'C:\ProgramData\MoonDrop',
    [switch]$PurgeData,
    [switch]$KeepData,
    [switch]$NoElevate
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'MoonDrop.Common.ps1')

if ($PurgeData -and $KeepData) {
    throw '不能同时指定 -PurgeData 和 -KeepData。'
}

$plan = '停止并移除 MoonDropService 服务、开机自启、开始菜单/卸载注册项、MoonDrop 防火墙规则组与程序目录'
$captureDir = Join-Path $env:ProgramData 'MoonDrop\capture'
if ($PurgeData) { $plan += "，永久删除数据目录 $DataDir 和捕获配置目录 $captureDir" }
else { $plan += "，保留数据目录 $DataDir 和捕获配置目录 $captureDir" }
if (-not $PSCmdlet.ShouldProcess($InstallDir, $plan)) { return }

function Test-MoonDropInteractiveSession {
    if (-not [Environment]::UserInteractive) { return $false }
    foreach ($arg in [Environment]::GetCommandLineArgs()) {
        if ($arg -match '(?i)^-noni(?:n(?:t(?:e(?:r(?:a(?:c(?:t(?:i(?:v(?:e)?)?)?)?)?)?)?)?)?)?$') {
            return $false
        }
    }
    try {
        if ([Console]::IsInputRedirected) { return $false }
    } catch {}
    return $true
}

function Assert-MoonDropPathSyntax([string]$Path) {
    if ($Path -notmatch '^[a-z]:[\\/]' -or $Path.Substring(2) -match '[:*?"<>|\x00-\x1f%]') {
        throw "请指定本地绝对目录，不能使用网络盘、环境变量或通配符。$Path"
    }
    return [IO.Path]::GetFullPath($Path).TrimEnd('\')
}

if (-not (Test-MoonDropAdministrator)) {
    if (-not $NoElevate -and (Test-MoonDropInteractiveSession)) {
        $elevInstall = Assert-MoonDropPathSyntax $InstallDir
        $elevData = Assert-MoonDropPathSyntax $DataDir
        $scriptPath = [IO.Path]::GetFullPath($PSCommandPath)
        if ($scriptPath -match '["\x00-\x1f]') {
            throw "卸载脚本路径包含非法字符：$scriptPath"
        }
        # 发起 UAC 提权前先离开安装目录，避免父进程继续占用 $InstallDir 工作目录句柄。
        Set-Location -LiteralPath $env:SystemRoot
        [IO.Directory]::SetCurrentDirectory($env:SystemRoot)

        $psExe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
        $argList = @(
            '-NoProfile'
            '-ExecutionPolicy', 'Bypass'
            '-File', ('"{0}"' -f $scriptPath)
            '-InstallDir', ('"{0}"' -f $elevInstall)
            '-DataDir', ('"{0}"' -f $elevData)
            '-NoElevate'
        )
        if ($PurgeData) { $argList += '-PurgeData' }
        if ($KeepData) { $argList += '-KeepData' }
        try {
            $proc = Start-Process -FilePath $psExe -ArgumentList $argList -Verb RunAs -WorkingDirectory $env:SystemRoot -Wait -PassThru
        } catch [ComponentModel.Win32Exception], [InvalidOperationException] {
            throw '已取消管理员权限提升或无法发起 UAC，卸载未执行。'
        }
        exit $proc.ExitCode
    }
    Assert-MoonDropAdministrator
}

Assert-MoonDropAdministrator
$InstallDir = Get-MoonDropDirectory $InstallDir
$DataDir = Get-MoonDropDirectory $DataDir
Assert-MoonDropLayout
$ipcDir = Get-MoonDropDirectory (Join-Path $env:ProgramData 'MoonDrop')
Assert-MoonDropOwnership $InstallDir install
if ($PurgeData) { Assert-MoonDropOwnership $DataDir data }
if ($ipcDir -ne $DataDir) { Assert-MoonDropOwnership $ipcDir ipc }

Write-Host '正在停止 MoonDrop 服务、内置捕获引擎与桌面应用…' -ForegroundColor Cyan
Stop-MoonDropProcesses
foreach ($name in 'MoonDropService', 'MoonDropDaemon') {
    if (Get-Service -Name $name -ErrorAction SilentlyContinue) {
        Invoke-MoonDropSc delete $name
        Write-Host "已移除 $name。" -ForegroundColor Green
    }
}
foreach ($runName in 'MoonDrop', 'MoonDropUI') {
    if (Get-ItemProperty -LiteralPath $runKey -Name $runName -ErrorAction SilentlyContinue) {
        Remove-ItemProperty -LiteralPath $runKey -Name $runName
    }
}

Remove-MoonDropFirewall

$ownedExes = @((Join-Path $InstallDir 'MoonDrop.exe'), (Join-Path $InstallDir 'moondrop-ui.exe'))
$shell = New-Object -ComObject WScript.Shell
$link = Join-Path ([Environment]::GetFolderPath('Desktop')) 'MoonDrop.lnk'
if ([IO.File]::Exists($link)) {
    $shortcut = $shell.CreateShortcut($link)
    if ($shortcut.TargetPath -in $ownedExes) {
        Remove-Item -LiteralPath $link -Force
    }
}

$startMenuDir = Join-Path ([Environment]::GetFolderPath('CommonPrograms')) 'MoonDrop'
if (Test-Path -LiteralPath $startMenuDir) {
    Assert-MoonDropNoReparsePoints $startMenuDir
    $startMenuLink = Join-Path $startMenuDir 'MoonDrop.lnk'
    $uninstallLink = Join-Path $startMenuDir '卸载 MoonDrop.lnk'
    $ownedStartMenu = $false
    if ([IO.File]::Exists($startMenuLink)) {
        $shortcut = $shell.CreateShortcut($startMenuLink)
        if ($shortcut.TargetPath -in $ownedExes) { $ownedStartMenu = $true }
    } elseif ([IO.File]::Exists($uninstallLink)) {
        $shortcut = $shell.CreateShortcut($uninstallLink)
        if (([string]$shortcut.Arguments).IndexOf((Join-Path $InstallDir 'uninstall-moondrop.ps1'), [StringComparison]::OrdinalIgnoreCase) -ge 0) {
            $ownedStartMenu = $true
        }
    }
    if ($ownedStartMenu) {
        Remove-Item -LiteralPath $startMenuDir -Recurse -Force
    }
}

$uninstallKey = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\MoonDrop'
if (Test-Path -LiteralPath $uninstallKey) {
    Remove-Item -LiteralPath $uninstallKey -Recurse -Force
}

# 无论调用方以何种工作目录启动卸载脚本，删除前均切换至系统目录以释放 $InstallDir 目录句柄。
Set-Location -LiteralPath $env:SystemRoot
[IO.Directory]::SetCurrentDirectory($env:SystemRoot)

if (Test-Path -LiteralPath $InstallDir) {
    Remove-Item -LiteralPath $InstallDir -Recurse -Force
}
if ($ipcDir -ne $DataDir -and (Test-Path -LiteralPath $ipcDir)) {
    if ($PurgeData -or -not [IO.Directory]::Exists($captureDir)) {
        Remove-Item -LiteralPath $ipcDir -Recurse -Force
    } else {
        # 保留捕获凭据及目录归属标记，仅移除已失效的 IPC 发现文件。
        $discovery = Join-Path $ipcDir 'ipc.json'
        if ([IO.File]::Exists($discovery)) { Remove-Item -LiteralPath $discovery -Force }
    }
}
if ($PurgeData) {
    if (Test-Path -LiteralPath $DataDir) {
        Remove-Item -LiteralPath $DataDir -Recurse -Force
    }
    Write-Host '已清除本机配置、捕获数据、设备身份与缓存。' -ForegroundColor Yellow
} else {
    Write-Host "已保留 $DataDir 和 $captureDir 中的数据与凭据。" -ForegroundColor Yellow
}
Write-Host '卸载完成。已接收的桌面文件与共享驱动不受影响。' -ForegroundColor Green
