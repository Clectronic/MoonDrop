﻿$ProgressPreference = 'SilentlyContinue'
# Embedded in the Rust binary together with MoonDrop.Common.ps1.
# Arguments are passed via child environment variables. Zero WMI/CIM cmdlets.
$InstallDir = Get-MoonDropDirectory $env:MD_INSTALL
$DataDir = Get-MoonDropDirectory $env:MD_DATA
$TargetDir = $env:MD_TARGET
$app = Join-Path $InstallDir 'MoonDrop.exe'
$config = Join-Path $DataDir 'daemon.toml'

function Start-MoonDropService([string]$Name) {
    Set-Service -Name $Name -StartupType Automatic
    $service = Get-Service -Name $Name
    try {
        if ($service.Status -ne 'Running') { Start-Service -Name $Name }
        $service.WaitForStatus('Running', [TimeSpan]::FromSeconds(20))
    } finally { $service.Dispose() }
}

switch ($env:MD_STEP) {
    'prepare' {
        Assert-MoonDropAdministrator
        Assert-MoonDropLayout
        if ($DataDir.Contains(',')) { throw '数据目录不能包含逗号。' }
        if ($TargetDir -notmatch '^[a-z]:[\\/]' -or $TargetDir.Substring(2) -match '[:*?"<>|]') {
            throw '请选择本地接收目录。'
        }
        $TargetDir = [IO.Path]::GetFullPath($TargetDir).TrimEnd('\')
        $ipcDir = Get-MoonDropDirectory (Join-Path $env:ProgramData 'MoonDrop')
        foreach ($path in $InstallDir, $DataDir, $ipcDir) {
            if (Test-MoonDropInside $TargetDir $path) { throw '接收目录不能位于程序或数据目录内。' }
        }
        if ($ipcDir -ne $DataDir) {
            foreach ($path in $InstallDir, $DataDir) {
                if ((Test-MoonDropInside $path $ipcDir) -or (Test-MoonDropInside $ipcDir $path)) {
                    throw '自定义目录不能与 ProgramData\MoonDrop 发现目录重叠。'
                }
            }
            Assert-MoonDropOwnership $ipcDir ipc -Installing
        }
        Assert-MoonDropOwnership $InstallDir install -Installing
        Assert-MoonDropOwnership $DataDir data -Installing
        [void][IO.Directory]::CreateDirectory($TargetDir)
        Initialize-MoonDropDirectory $InstallDir install
        Initialize-MoonDropDirectory $DataDir data
        [void](Initialize-MoonDropCaptureDataDirectory $DataDir)
        if ($ipcDir -ne $DataDir) { Initialize-MoonDropDirectory $ipcDir ipc }
    }
    'stop' {
        Stop-MoonDropProcesses -Upgrade
    }
    'register' {
        [void](Initialize-MoonDropCaptureDataDirectory $DataDir)
        Enable-MoonDropSoftwareSas
        # Ensure physical Ethernet/Wi-Fi adapters keep TCP/IPv6 bound (zero-WMI INetCfg COM).
        try { & $app enable-ipv6 | Out-Null } catch {}

        Set-MoonDropService MoonDropService ('"{0}" run --service --config "{1}"' -f $app, $config) 'MoonDrop 后台服务'

        $meshPort = if ($env:MD_MESH_PORT) { [uint16]$env:MD_MESH_PORT } else { [uint16]11010 }
        Set-MoonDropFirewall $app ([uint16]$env:MD_PORT) $meshPort

        if (-not (Test-Path -LiteralPath $runKey)) { New-Item -Path $runKey -Force | Out-Null }
        New-ItemProperty -LiteralPath $runKey -Name MoonDrop -PropertyType String -Value ('"{0}"' -f $app) -Force | Out-Null

        $desktop = [Environment]::GetFolderPath('Desktop')
        $shell = New-Object -ComObject WScript.Shell
        $shortcut = $shell.CreateShortcut((Join-Path $desktop 'MoonDrop.lnk'))
        $shortcut.TargetPath = $app
        $shortcut.WorkingDirectory = $InstallDir
        $shortcut.IconLocation = "$app,0"
        $shortcut.Description = 'MoonDrop 3.0 空月互联 · 远程桌面与文件空间'
        $shortcut.Save()

        $startMenuDir = Join-Path ([Environment]::GetFolderPath('CommonPrograms')) 'MoonDrop'
        [void][IO.Directory]::CreateDirectory($startMenuDir)
        $startShortcut = $shell.CreateShortcut((Join-Path $startMenuDir 'MoonDrop.lnk'))
        $startShortcut.TargetPath = $app
        $startShortcut.WorkingDirectory = $InstallDir
        $startShortcut.IconLocation = "$app,0"
        $startShortcut.Description = 'MoonDrop 3.0 空月互联 · 远程桌面与文件空间'
        $startShortcut.Save()

        $psExe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
        $uninstallScript = Join-Path $InstallDir 'uninstall-moondrop.ps1'
        $uninstallArgs = ('-NoProfile -ExecutionPolicy Bypass -File "{0}" -InstallDir "{1}" -DataDir "{2}"' -f $uninstallScript, $InstallDir, $DataDir)
        $uninstallLinkPath = Join-Path $startMenuDir '卸载 MoonDrop.lnk'
        $uninstallShortcut = $shell.CreateShortcut($uninstallLinkPath)
        $uninstallShortcut.TargetPath = $psExe
        $uninstallShortcut.Arguments = $uninstallArgs
        $uninstallShortcut.WorkingDirectory = $env:SystemRoot
        $uninstallShortcut.IconLocation = "$app,0"
        $uninstallShortcut.Description = '卸载 MoonDrop'
        $uninstallShortcut.Save()
        # Set standard Shell Link SLDF_RUNAS_USER flag (0x00002000 => byte[0x15] |= 0x20) for automatic UAC elevation.
        $lnkBytes = [IO.File]::ReadAllBytes($uninstallLinkPath)
        if ($lnkBytes.Length -gt 0x15) {
            $lnkBytes[0x15] = [byte]($lnkBytes[0x15] -bor 0x20)
            [IO.File]::WriteAllBytes($uninstallLinkPath, $lnkBytes)
        }

        $uninstallKey = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\MoonDrop'
        if (-not (Test-Path -LiteralPath $uninstallKey)) { New-Item -Path $uninstallKey -Force | Out-Null }
        $displayVersion = if ($env:MD_VERSION) { $env:MD_VERSION } else { '3.0.0' }
        New-ItemProperty -LiteralPath $uninstallKey -Name DisplayName -PropertyType String -Value 'MoonDrop' -Force | Out-Null
        New-ItemProperty -LiteralPath $uninstallKey -Name DisplayVersion -PropertyType String -Value $displayVersion -Force | Out-Null
        New-ItemProperty -LiteralPath $uninstallKey -Name Publisher -PropertyType String -Value 'MoonDrop' -Force | Out-Null
        New-ItemProperty -LiteralPath $uninstallKey -Name InstallLocation -PropertyType String -Value $InstallDir -Force | Out-Null
        New-ItemProperty -LiteralPath $uninstallKey -Name DisplayIcon -PropertyType String -Value "$app,0" -Force | Out-Null
        New-ItemProperty -LiteralPath $uninstallKey -Name UninstallString -PropertyType String -Value ('"{0}" {1}' -f $psExe, $uninstallArgs) -Force | Out-Null
        New-ItemProperty -LiteralPath $uninstallKey -Name NoModify -PropertyType DWord -Value 1 -Force | Out-Null
        New-ItemProperty -LiteralPath $uninstallKey -Name NoRepair -PropertyType DWord -Value 1 -Force | Out-Null

        # Start MoonDropService only after all fallible registration steps succeed.
        Start-MoonDropService MoonDropService
    }
    'cleanup' {
        $legacyDaemon = Get-Service -Name 'MoonDropDaemon' -ErrorAction SilentlyContinue
        if ($legacyDaemon) {
            try {
                if ($legacyDaemon.Status -ne 'Stopped') {
                    Stop-Service -Name 'MoonDropDaemon'
                    $legacyDaemon.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(30))
                }
            } finally { $legacyDaemon.Dispose() }
            Invoke-MoonDropSc delete 'MoonDropDaemon'
        }

        if (Get-ItemProperty -LiteralPath $runKey -Name MoonDropUI -ErrorAction SilentlyContinue) {
            try { Remove-ItemProperty -LiteralPath $runKey -Name MoonDropUI -ErrorAction SilentlyContinue } catch {}
        }

        foreach ($legacyFile in 'moondrop-ui.exe', 'moondrop-daemon.exe') {
            $legacyPath = Join-Path $InstallDir $legacyFile
            if ([IO.File]::Exists($legacyPath)) {
                try { Remove-Item -LiteralPath $legacyPath -Force } catch {}
            }
        }

        # Remove obsolete v2 helper binaries matched by exact lowercase filename SHA-256.
        $obsoleteNameHashes = @(
            '0a712d7ab25eb4e744014bb77171d32c5622aebbab171a7aa592d8749c69ffbe'
            '8188a7d7927068181af05579b157cc7e57acbd1d208e5d2b6d0989c3ac357069'
            '1494b3b8ce5a3bd49a840113d2a7de4d9d63a632555b0dbc655461de09857272'
            '91a08984460bb71d491d06ca1906d0f1466b0a51513f7c0c579ca904e9a84daa'
        )
        $sha256 = [Security.Cryptography.SHA256]::Create()
        try {
            foreach ($item in Get-ChildItem -LiteralPath $InstallDir -File -Force -ErrorAction SilentlyContinue) {
                $nameHex = ([BitConverter]::ToString($sha256.ComputeHash([Text.Encoding]::UTF8.GetBytes($item.Name.ToLowerInvariant())))).Replace('-', '').ToLowerInvariant()
                if ($nameHex -in $obsoleteNameHashes) {
                    try { Remove-Item -LiteralPath $item.FullName -Force } catch {}
                }
            }
        } finally { $sha256.Dispose() }

        $runtimeDir = Join-Path $InstallDir 'runtime'
        if (Test-Path -LiteralPath $runtimeDir -PathType Container) {
            Assert-MoonDropNoReparsePoints $runtimeDir
            foreach ($sub in Get-ChildItem -LiteralPath $runtimeDir -Directory -Force) {
                if ($sub.Name -notin @('capture', 'media')) {
                    try { Remove-Item -LiteralPath $sub.FullName -Recurse -Force } catch {}
                }
            }
        }
    }
    'rollback-clean' {
        Stop-MoonDropProcesses -Upgrade
        $svc = Get-Service -Name 'MoonDropService' -ErrorAction SilentlyContinue
        if ($svc) {
            try {
                if ($svc.Status -ne 'Stopped') {
                    Stop-Service -Name 'MoonDropService' -ErrorAction SilentlyContinue
                    try { $svc.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(20)) } catch {}
                }
            } finally { $svc.Dispose() }
            Invoke-MoonDropSc delete 'MoonDropService'
        }
    }
    'recover' {
        foreach ($svcName in 'MoonDropService', 'MoonDropDaemon') {
            $svc = Get-Service -Name $svcName -ErrorAction SilentlyContinue
            if ($svc) {
                try {
                    if ($svc.Status -ne 'Running') { Start-Service -Name $svcName }
                } finally { $svc.Dispose() }
                break
            }
        }
    }
    default { throw '未知安装步骤。' }
}
