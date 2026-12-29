#Requires -Version 5.1
# Windows PowerShell 5.1 / PowerShell 7 — MoonDrop 3.0 Shared Helpers (Zero-WMI/CIM)

function Test-MoonDropAdministrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Assert-MoonDropAdministrator {
    if (-not (Test-MoonDropAdministrator)) {
        throw '请用目标用户的管理员 PowerShell 执行，预览可使用 -WhatIf。'
    }
}

function Get-MoonDropDirectory([string]$Path) {
    if ($Path -notmatch '^[a-z]:[\\/]' -or $Path.Substring(2) -match '[:*?"<>|\x00-\x1f%]') {
        throw "请指定本地绝对目录，不能使用网络盘、环境变量或通配符。$Path"
    }
    $full = [IO.Path]::GetFullPath($Path).TrimEnd('\')
    if ($full.Length -le 3 -or $full -in @($env:ProgramFiles, $env:ProgramData, $env:SystemRoot, $env:USERPROFILE)) {
        throw "禁止使用磁盘根目录或系统共享根目录。$full"
    }
    $dir = [IO.DirectoryInfo]::new($full)
    while ($dir) {
        if ($dir.Exists -and ($dir.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw "安装和数据目录不能经过重解析点。$($dir.FullName)"
        }
        $dir = $dir.Parent
    }
    return $full
}

function Test-MoonDropInside([string]$Path, [string]$Parent) {
    return ($Path + '\').StartsWith(($Parent + '\'), [StringComparison]::OrdinalIgnoreCase)
}

function Get-MoonDropCaptureWhitelist {
    @(
        'moondrop-capture.exe'
        'assets/apps.json'
        'assets/shaders/directx/convert_yuv420_packed_uv_type0_ps.hlsl'
        'assets/shaders/directx/convert_yuv420_packed_uv_type0_ps_linear.hlsl'
        'assets/shaders/directx/convert_yuv420_packed_uv_type0_ps_perceptual_quantizer.hlsl'
        'assets/shaders/directx/convert_yuv420_packed_uv_type0_vs.hlsl'
        'assets/shaders/directx/convert_yuv420_packed_uv_type0s_ps.hlsl'
        'assets/shaders/directx/convert_yuv420_packed_uv_type0s_ps_linear.hlsl'
        'assets/shaders/directx/convert_yuv420_packed_uv_type0s_ps_perceptual_quantizer.hlsl'
        'assets/shaders/directx/convert_yuv420_packed_uv_type0s_vs.hlsl'
        'assets/shaders/directx/convert_yuv420_planar_y_ps.hlsl'
        'assets/shaders/directx/convert_yuv420_planar_y_ps_linear.hlsl'
        'assets/shaders/directx/convert_yuv420_planar_y_ps_perceptual_quantizer.hlsl'
        'assets/shaders/directx/convert_yuv420_planar_y_vs.hlsl'
        'assets/shaders/directx/convert_yuv444_packed_ayuv_ps.hlsl'
        'assets/shaders/directx/convert_yuv444_packed_ayuv_ps_linear.hlsl'
        'assets/shaders/directx/convert_yuv444_packed_vs.hlsl'
        'assets/shaders/directx/convert_yuv444_packed_y410_ps.hlsl'
        'assets/shaders/directx/convert_yuv444_packed_y410_ps_linear.hlsl'
        'assets/shaders/directx/convert_yuv444_packed_y410_ps_perceptual_quantizer.hlsl'
        'assets/shaders/directx/convert_yuv444_planar_ps.hlsl'
        'assets/shaders/directx/convert_yuv444_planar_ps_linear.hlsl'
        'assets/shaders/directx/convert_yuv444_planar_ps_perceptual_quantizer.hlsl'
        'assets/shaders/directx/convert_yuv444_planar_vs.hlsl'
        'assets/shaders/directx/cursor_ps.hlsl'
        'assets/shaders/directx/cursor_ps_normalize_white.hlsl'
        'assets/shaders/directx/cursor_vs.hlsl'
        'assets/shaders/directx/include/base_vs.hlsl'
        'assets/shaders/directx/include/base_vs_types.hlsl'
        'assets/shaders/directx/include/common.hlsl'
        'assets/shaders/directx/include/convert_base.hlsl'
        'assets/shaders/directx/include/convert_linear_base.hlsl'
        'assets/shaders/directx/include/convert_perceptual_quantizer_base.hlsl'
        'assets/shaders/directx/include/convert_yuv420_packed_uv_ps_base.hlsl'
        'assets/shaders/directx/include/convert_yuv420_planar_y_ps_base.hlsl'
        'assets/shaders/directx/include/convert_yuv444_ps_base.hlsl'
    )
}

function Get-MoonDropMediaWhitelist {
    @(
        'avcodec-63.dll'
        'avutil-61.dll'
        'swresample-7.dll'
    )
}

function Assert-MoonDropNoReparsePoints([string]$RootPath) {
    if (-not (Test-Path -LiteralPath $RootPath)) { return }
    $rootItem = Get-Item -LiteralPath $RootPath -Force
    if ($rootItem.Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw "目录本身是重解析点，已停止操作。$($rootItem.FullName)"
    }
    if (-not $rootItem.PSIsContainer) { return }
    $dirs = [Collections.Generic.Stack[string]]::new()
    $dirs.Push($rootItem.FullName)
    while ($dirs.Count) {
        foreach ($entry in Get-ChildItem -LiteralPath $dirs.Pop() -Force) {
            if ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) {
                throw "目录中存在重解析点，已停止操作。$($entry.FullName)"
            }
            if ($entry.PSIsContainer) { $dirs.Push($entry.FullName) }
        }
    }
}

function ConvertTo-MoonDropServiceRecord($Service) {
    $key = Get-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$($Service.Name)" -ErrorAction SilentlyContinue
    $path = ''
    $mode = 'Unknown'
    if ($key -and $key.PSObject.Properties['ImagePath']) { $path = [string]$key.ImagePath }
    if ($key -and $key.PSObject.Properties['Start']) {
        $mode = switch ($key.Start) {
            0 { 'Boot' }
            1 { 'System' }
            2 { 'Auto' }
            3 { 'Manual' }
            4 { 'Disabled' }
            default { 'Unknown' }
        }
    }
    [PSCustomObject]@{
        Name        = $Service.Name
        DisplayName = $Service.DisplayName
        State       = [string]$Service.Status
        StartMode   = $mode
        PathName    = $path
    }
}

function Get-MoonDropServiceRecord([string]$Name) {
    $service = Get-Service -Name $Name -ErrorAction SilentlyContinue
    if (!$service) { return $null }
    try { ConvertTo-MoonDropServiceRecord $service }
    finally { $service.Dispose() }
}

function Find-MoonDropServices([string]$Pattern) {
    foreach ($service in Get-Service -ErrorAction SilentlyContinue) {
        try {
            if ($service.Name -match $Pattern -or $service.DisplayName -match $Pattern) {
                ConvertTo-MoonDropServiceRecord $service
            }
        } finally { $service.Dispose() }
    }
}

function Assert-MoonDropLayout {
    if ((Test-MoonDropInside $InstallDir $DataDir) -or (Test-MoonDropInside $DataDir $InstallDir)) {
        throw '安装目录和数据目录必须分开，不能相互包含。'
    }
    foreach ($entry in @(
        @{ Name = 'MoonDropService'; Exes = @("$InstallDir\MoonDrop.exe") }
        @{ Name = 'MoonDropDaemon';  Exes = @("$InstallDir\moondrop-daemon.exe", "$InstallDir\MoonDrop.exe") }
    )) {
        $service = Get-MoonDropServiceRecord $entry.Name
        if (-not $service) { continue }
        $matchedExe = $false
        foreach ($exe in $entry.Exes) {
            if ($service.PathName.IndexOf($exe, [StringComparison]::OrdinalIgnoreCase) -ge 0) {
                $matchedExe = $true
                break
            }
        }
        if (-not $matchedExe -or $service.PathName.IndexOf("$DataDir\daemon.toml", [StringComparison]::OrdinalIgnoreCase) -lt 0) {
            throw '现有服务路径与参数不符，请按原安装路径指定 -InstallDir 和 -DataDir。'
        }
    }
}

# 文件标记和规范路径必须同时匹配。禁止接管无关目录或沿目录联接递归删除。
function Assert-MoonDropOwnership([string]$Path, [string]$Kind, [switch]$Installing) {
    if (-not (Test-Path -LiteralPath $Path)) { return }
    $marker = Join-Path $Path ".moondrop-$Kind"
    $marked = [IO.File]::Exists($marker) -and [IO.File]::ReadAllText($marker) -eq $Path
    if (-not $marked) {
        if (-not $Installing) { throw "目录缺少对应的 MoonDrop 安装标记，拒绝删除。$Path" }
        $allowed = switch ($Kind) {
            'data' {
                'daemon.toml', 'daemon.toml.bak', 'ipc.json', 'state.json',
                'tls', 'capture', 'logs'
            }
            'ipc' {
                'ipc.json'
            }
            'install' {
                'MoonDrop.exe', 'moondrop-daemon.exe', 'moondrop-ui.exe',
                'wintun.dll', 'uninstall-moondrop.ps1', 'install-moondrop.ps1',
                'MoonDrop.Common.ps1', 'runtime', 'THIRD_PARTY_LICENSES',
                'manifest.sha256.json'
            }
        }
        $hasDataAnchor = [IO.File]::Exists((Join-Path $Path 'daemon.toml')) -or
            [IO.Directory]::Exists((Join-Path $Path 'capture'))
        $hasInstallAnchor = [IO.File]::Exists((Join-Path $Path 'MoonDrop.exe')) -or
            [IO.File]::Exists((Join-Path $Path 'moondrop-daemon.exe')) -or
            [IO.File]::Exists((Join-Path $Path 'moondrop-ui.exe'))
        foreach ($item in Get-ChildItem -Force -LiteralPath $Path) {
            $containerAllowed = ($Kind -eq 'data' -and $hasDataAnchor) -or ($Kind -eq 'install' -and $hasInstallAnchor)
            if ($item.Name -notin $allowed -or ($item.PSIsContainer -and -not $containerAllowed)) {
                throw "请选择 MoonDrop 专用目录。$Path"
            }
        }
    }
    Assert-MoonDropNoReparsePoints $Path
}

function Invoke-MoonDropSc {
    & "$env:SystemRoot\System32\sc.exe" @args | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "sc.exe $args 失败，退出码 $LASTEXITCODE" }
}

function Set-MoonDropProtectedAcl(
    [string]$Path,
    [ValidateSet('install', 'data', 'capture', 'ipc')][string]$Kind = 'data'
) {
    # 按目录类型应用独立最小权限 ACL，禁止将当前安装者个人 SID 写入共享目录：
    # - install：Program Files\MoonDrop -> SYSTEM(F)、Administrators(F)、BUILTIN\Users(RX)，兼容多用户与 OTS-UAC。
    # - data / capture：ProgramData\MoonDrop 及 capture\{credentials,logs} -> 仅 SYSTEM(F) 与 Administrators(F)。
    # - ipc：独立 IPC 发现目录（与数据目录分离时）-> SYSTEM(F)、Administrators(F)、INTERACTIVE(RX)，不暴露敏感配置。
    $acl = [Security.AccessControl.DirectorySecurity]::new()
    $acl.SetAccessRuleProtection($true, $false)
    $admins = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
    $system = [Security.Principal.SecurityIdentifier]::new('S-1-5-18')
    $acl.SetOwner($admins)
    foreach ($sid in $system, $admins) {
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
            $sid, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))
    }
    switch ($Kind) {
        'install' {
            $users = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-545')
            $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
                $users, 'ReadAndExecute', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))
        }
        'ipc' {
            $interactive = [Security.Principal.SecurityIdentifier]::new('S-1-5-4')
            $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
                $interactive, 'ReadAndExecute', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))
        }
        'data' { }
        'capture' { }
    }
    Set-Acl -LiteralPath $Path -AclObject $acl
}

function Initialize-MoonDropDirectory(
    [string]$Path,
    [ValidateSet('install', 'data', 'capture', 'ipc')][string]$Kind
) {
    [void][IO.Directory]::CreateDirectory($Path)
    Assert-MoonDropNoReparsePoints $Path
    Set-MoonDropProtectedAcl $Path $Kind
    [IO.File]::WriteAllText((Join-Path $Path ".moondrop-$Kind"), $Path)
}

function Initialize-MoonDropCaptureDataDirectory([string]$DataDir) {
    $captureDir = Join-Path $DataDir 'capture'
    $credentialsDir = Join-Path $captureDir 'credentials'
    $logsDir = Join-Path $captureDir 'logs'
    [void][IO.Directory]::CreateDirectory($captureDir)
    [void][IO.Directory]::CreateDirectory($credentialsDir)
    [void][IO.Directory]::CreateDirectory($logsDir)
    Assert-MoonDropNoReparsePoints $captureDir
    Set-MoonDropProtectedAcl $captureDir 'capture'
    Set-MoonDropProtectedAcl $credentialsDir 'capture'
    Set-MoonDropProtectedAcl $logsDir 'capture'
    return $captureDir
}

function Update-MoonDropServiceConfig([string]$Name, [string]$CommandLine, [string]$DisplayName = '') {
    # 仅在升级时加载。直接传递完整的 Unicode 命令行，保留路径两端的引号。
    if (-not ('MoonDrop.ServiceConfig' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;

namespace MoonDrop {
    public static class ServiceConfig {
        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
        static extern IntPtr OpenSCManagerW(string machine, string database, uint access);
        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
        static extern IntPtr OpenServiceW(IntPtr manager, string name, uint access);
        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
        static extern bool ChangeServiceConfigW(IntPtr service, uint type, uint start, uint error,
            string path, string group, IntPtr tag, string dependencies, string account,
            string password, string displayName);
        [DllImport("advapi32.dll")]
        static extern bool CloseServiceHandle(IntPtr handle);

        public static void Update(string name, string commandLine, string displayName) {
            const uint Connect = 1, ChangeConfig = 2, AutoStart = 2, NoChange = UInt32.MaxValue;
            IntPtr manager = OpenSCManagerW(null, null, Connect);
            if (manager == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error());
            try {
                IntPtr service = OpenServiceW(manager, name, ChangeConfig);
                if (service == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error());
                try {
                    string display = string.IsNullOrEmpty(displayName) ? null : displayName;
                    if (!ChangeServiceConfigW(service, NoChange, AutoStart, NoChange,
                            commandLine, null, IntPtr.Zero, null, "LocalSystem", null, display))
                        throw new Win32Exception(Marshal.GetLastWin32Error());
                } finally { CloseServiceHandle(service); }
            } finally { CloseServiceHandle(manager); }
        }
    }
}
'@
    }
    [MoonDrop.ServiceConfig]::Update($Name, $CommandLine, $DisplayName)
}

function Set-MoonDropService([string]$Name, [string]$CommandLine, [string]$DisplayName = '') {
    $service = Get-Service -Name $Name -ErrorAction SilentlyContinue
    if ($service) {
        $service.Dispose()
        Update-MoonDropServiceConfig $Name $CommandLine $DisplayName
    } else {
        if ($DisplayName) {
            New-Service -Name $Name -DisplayName $DisplayName -BinaryPathName $CommandLine -StartupType Automatic | Out-Null
        } else {
            New-Service -Name $Name -BinaryPathName $CommandLine -StartupType Automatic | Out-Null
        }
    }
    $key = "HKLM:\SYSTEM\CurrentControlSet\Services\$Name"
    $actual = Get-ItemProperty -LiteralPath $key -Name ImagePath, Start
    if ($actual.ImagePath -cne $CommandLine -or $actual.Start -ne 2) {
        throw "$Name 服务命令行或自动启动设置校验失败。"
    }
    New-ItemProperty -LiteralPath $key -Name DelayedAutoStart -PropertyType DWord -Value 0 -Force | Out-Null
    Invoke-MoonDropSc failure $Name reset= 86400 actions= restart/5000/restart/15000/restart/30000
    Invoke-MoonDropSc failureflag $Name 1
}

function Stop-MoonDropProcesses([switch]$Upgrade) {
    foreach ($name in 'MoonDropService', 'MoonDropDaemon') {
        $service = Get-Service -Name $name -ErrorAction SilentlyContinue
        if ($service) {
            try {
                if ($service.Status -ne 'Stopped') {
                    Stop-Service -Name $name
                    $service.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(30))
                }
            } finally { $service.Dispose() }
        }
    }
    $session = [Diagnostics.Process]::GetCurrentProcess().SessionId
    $targets = @(
        @{ Name = 'MoonDrop';         Paths = @((Join-Path $InstallDir 'MoonDrop.exe')); IsApp = $true }
        @{ Name = 'moondrop-capture'; Paths = @((Join-Path $InstallDir 'runtime\capture\moondrop-capture.exe')); IsApp = $false }
        @{ Name = 'moondrop-ui';      Paths = @((Join-Path $InstallDir 'moondrop-ui.exe')); IsApp = $true }
        @{ Name = 'moondrop-daemon';  Paths = @((Join-Path $InstallDir 'moondrop-daemon.exe')); IsApp = $true }
    )
    foreach ($target in $targets) {
        $name = $target.Name
        foreach ($process in Get-Process -Name $name -ErrorAction SilentlyContinue) {
            try {
                if ($process.Id -eq $PID) { continue }
                $procPath = $null
                try { $procPath = $process.Path } catch {}
                $matched = $false
                if ($procPath) {
                    foreach ($exe in $target.Paths) {
                        if ([string]::Equals($procPath, $exe, [StringComparison]::OrdinalIgnoreCase)) {
                            $matched = $true
                            break
                        }
                    }
                }
                # 仅终止当前安装路径归属的 MoonDrop 进程，绝不影响无关软件。
                if (-not $matched -and -not ($Upgrade -and $target.IsApp -and $process.SessionId -eq $session)) { continue }
                if ($process.HasExited) { continue }
                if ($process.CloseMainWindow() -and $process.WaitForExit(2000)) { continue }
                if (-not $process.HasExited) { $process.Kill() }
                if (-not $process.WaitForExit(10000)) { throw "请先退出 $name。" }
            } catch {
                if (-not $process.HasExited) { throw }
            } finally { $process.Dispose() }
        }
    }
    if ($Upgrade -and $InstallDir -and (Test-Path -LiteralPath $InstallDir -PathType Container)) {
        $installPrefix = $InstallDir.TrimEnd('\') + '\'
        foreach ($process in Get-Process -ErrorAction SilentlyContinue) {
            try {
                if ($process.Id -eq $PID) { continue }
                $procPath = $null
                try { $procPath = $process.Path } catch {}
                if (-not $procPath -or -not $procPath.StartsWith($installPrefix, [StringComparison]::OrdinalIgnoreCase)) {
                    continue
                }
                if ($process.HasExited) { continue }
                if ($process.CloseMainWindow() -and $process.WaitForExit(2000)) { continue }
                if (-not $process.HasExited) { $process.Kill() }
                [void]$process.WaitForExit(10000)
            } catch {
            } finally { $process.Dispose() }
        }
    }
}

function Select-MoonDropFirewallRuleNames([string]$Rules) {
    $pattern = '(?im)^(?:Rule Name|规则名称):[ \t]*(MoonDrop (?:P2P Transfer \((?:TCP|UDP) [0-9]+\)|Mesh Transport \((?:TCP|UDP) [0-9]+\)|Capture Stream \((?:TCP|UDP)\)))[ \t]*\r?$'
    foreach ($match in [regex]::Matches($Rules, $pattern)) { $match.Groups[1].Value }
}

function Get-MoonDropFirewallPolicy {
    New-Object -ComObject HNetCfg.FwPolicy2
}

function Get-MoonDropFirewallRuleNames {
    $policy = Get-MoonDropFirewallPolicy
    $namePattern = '^MoonDrop (?:P2P Transfer \((?:TCP|UDP) [0-9]+\)|Mesh Transport \((?:TCP|UDP) [0-9]+\)|Capture Stream \((?:TCP|UDP)\))$'
    $found = [Collections.Generic.List[string]]::new()
    foreach ($rule in $policy.Rules) {
        if ($rule.Grouping -ceq 'MoonDrop' -or $rule.Name -match $namePattern) {
            $found.Add([string]$rule.Name)
        }
    }
    $found | Sort-Object -Unique
}

function Remove-MoonDropFirewall {
    $policy = Get-MoonDropFirewallPolicy
    $names = @(Get-MoonDropFirewallRuleNames)
    foreach ($name in $names) {
        # HNetCfg.FwPolicy2.Rules.Remove 每次删除一条同名规则，循环直到同名规则全部清除。
        for ($i = 0; $i -lt 32; $i++) {
            $exists = $false
            foreach ($rule in $policy.Rules) {
                if ([string]::Equals($rule.Name, $name, [StringComparison]::OrdinalIgnoreCase)) {
                    $exists = $true
                    break
                }
            }
            if (-not $exists) { break }
            $policy.Rules.Remove($name)
        }
    }
}

function Add-MoonDropFirewallRule(
    [object]$Policy,
    [string]$Name,
    [string]$Description,
    [string]$ProgramPath,
    [int]$Protocol,
    [string]$LocalPorts
) {
    $rule = New-Object -ComObject HNetCfg.FWRule
    $rule.Name = $Name
    $rule.Description = $Description
    $rule.Grouping = 'MoonDrop'
    $rule.ApplicationName = $ProgramPath
    $rule.Protocol = $Protocol
    $rule.LocalPorts = $LocalPorts
    $rule.Direction = 1            # NET_FW_RULE_DIR_IN
    $rule.Action = 1               # NET_FW_ACTION_ALLOW
    $rule.Profiles = 0x7FFFFFFF    # NET_FW_PROFILE2_ALL
    $rule.Enabled = $true
    $Policy.Rules.Add($rule)
}

function Set-MoonDropFirewall([string]$App, [uint16]$TransferPort, [uint16]$MeshPort = 11010) {
    Remove-MoonDropFirewall
    $policy = Get-MoonDropFirewallPolicy

    # 1. P2P 文件传输与终端通道（严格绑定 MoonDrop.exe 与配置端口）
    Add-MoonDropFirewallRule $policy "MoonDrop P2P Transfer (TCP $TransferPort)" 'MoonDrop P2P TCP transport' $App 6 "$TransferPort"
    Add-MoonDropFirewallRule $policy "MoonDrop P2P Transfer (UDP $TransferPort)" 'MoonDrop P2P UDP transport' $App 17 "$TransferPort"

    # 2. 内置组网传输（严格绑定 MoonDrop.exe 与组网监听端口，禁止泛放行）
    Add-MoonDropFirewallRule $policy "MoonDrop Mesh Transport (TCP $MeshPort)" 'MoonDrop built-in mesh TCP listener' $App 6 "$MeshPort"
    Add-MoonDropFirewallRule $policy "MoonDrop Mesh Transport (UDP $MeshPort)" 'MoonDrop built-in mesh UDP listener' $App 17 "$MeshPort"

    # 3. 内置捕获引擎媒体与控制端口（严格绑定 moondrop-capture.exe；管理口 TCP 47990 仅本机回环，绝不放行入站）
    $appDir = Split-Path -Parent $App
    $captureExe = Join-Path $appDir 'runtime\capture\moondrop-capture.exe'
    if ([IO.File]::Exists($captureExe)) {
        Add-MoonDropFirewallRule $policy 'MoonDrop Capture Stream (TCP)' 'MoonDrop capture signaling and RTSP TCP ports' $captureExe 6 '47984,47989,48010'
        Add-MoonDropFirewallRule $policy 'MoonDrop Capture Stream (UDP)' 'MoonDrop capture video, control, and audio UDP ports' $captureExe 17 '47998-48000'
    }
}

function Enable-MoonDropSoftwareSas {
    $policyKey = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
    if (-not (Test-Path -LiteralPath $policyKey)) {
        New-Item -Path $policyKey -Force | Out-Null
    }
    $current = Get-ItemProperty -LiteralPath $policyKey -Name SoftwareSASGeneration -ErrorAction SilentlyContinue
    $raw = if ($current -and $current.PSObject.Properties['SoftwareSASGeneration']) {
        [uint32]$current.SoftwareSASGeneration
    } else {
        0
    }
    if (($raw -band 1) -eq 0) {
        New-ItemProperty -LiteralPath $policyKey -Name SoftwareSASGeneration -PropertyType DWord -Value ([uint32]($raw -bor 1)) -Force | Out-Null
    }
}

$runKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
