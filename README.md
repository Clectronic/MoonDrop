# MoonDrop

MoonDrop 把同一账号下的 Windows 电脑放到一个设备列表里。选中远端电脑，点 **进入桌面** 开始串流，或把文件、文件夹拖到悬浮投放条。设备完成首次登记后，即使接收端重启后还停在 Windows 登录界面，后台服务也能把文件送到安装用户的桌面。

[Linux 双站部署与运维](deploy/linux/README.md) · [守护进程与本地 API](crates/moondrop-daemon/docs/运行说明.md) · [Moonlight 原生拖放补丁](patches/moonlight-qt/README.md)

## 组件如何配合

```text
控制端 Windows                                      被控端 Windows
MoonDrop UI ── 本机 IPC ── MoonDropDaemon  ←──→  MoonDropDaemon ── 本机 Apollo 管理 API
                              │   文件与控制走 TLS 1.3 + HTTP/2   │
Moonlight  ────────────────── 桌面串流 ──────────────────────── Apollo / Sunshine
                              │                                 │
                         国内协调主站  ──── 签名快照 ────→  海外协调备站
                         国内 EasyTier 共享节点            海外 EasyTier 共享节点
```

- **设备与会话**。UU 风格的浅色 Fluent 界面提供双列设备卡片、在线状态、路由延迟和传输队列。托盘、HUD 和 Dropzone 在登录后的用户会话中运行，浮层显示时不抢焦点。收到文件后可自动复制落盘路径。
- **免手输 PIN**。同账号设备用签名票据验证身份，MoonDrop 从 Moonlight 的配对命令读取临时 PIN，再由对端提交给本机 Apollo。发起控制前检查占用状态，已有控制者时先弹出确认，主动接管会结束前一次串流。RustDesk 提供独立的应急入口。
- **登录前可用**。`MoonDropDaemon` 由 Windows 服务管理器在开机时自动启动，失败后按 5、15、30 秒重启。`MoonDropDaemon` 服务内置托管同目录 `easytier-core.exe`，已有组网配置时会在 Windows 登录前启动隧道。UI、剪贴板和本机启动 Moonlight 需要交互式用户会话。被控端能否串流登录界面还取决于 Apollo 或 Sunshine 的服务与显示配置。
- **连接与容灾**。默认优先选择可达的 IPv6，再试局域网 IPv4 和 EasyTier。国内、海外中继按 10、20 写入配置，由 EasyTier 实际选路。协调站按顺序故障转移。服务端管理账号、登记、心跳和票据，文件直接在设备间传输，必要时走隧道中继。
- **文件夹续传**。`VirtualTarStream` 将目录映射为确定、可定位的 tar 字节流，按需读源文件，无需先生成完整压缩包。默认按 4 MiB 分块。保持源内容不变，同一个传输 ID 才能续传。重新提交一次独立发送会获得新 ID。
- **原生窗口拖放**。Moonlight-Qt v6.2.0 补丁把 `SDL_DROPFILE` 事件按批次交给本机 `/v1/drop`。普通 Moonlight 也可配合独立投放条。直接拖到串流窗口需要打补丁的客户端，建议使用无边框窗口模式。

## 快速开始

### 1. 先部署协调站

按[运维手册](deploy/linux/README.md)部署国内主站，创建一个账号或私人邀请码。有第二台服务器时再配置海外备站，完成一次 `sync-now`。记下 HTTPS **基础地址**，不要附加 `/api/v1`。域名方案可直接检查以下地址。

```powershell
Invoke-RestMethod 'https://cn.example.com:29880/api/v1/health'
Invoke-RestMethod 'https://os.example.com:29880/api/v1/health'
```

应分别看到 `Primary` 和 `Standby`。裸 IP 自签证书请按手册在服务器本机核验并取得指纹。

### 2. 在两台 Windows 电脑安装

**单文件安装**。双击 `MoonDrop-Setup-x64.exe`，同意 Windows 提权提示，核对安装与接收目录后点击「立即安装」。请使用要接收文件的 Windows 账号提权。EasyTier 随核心安装，其余三项可以取消勾选。若已有 Apollo 或 Sunshine，安装器会将管理凭据同步为 `daemon.toml` 中的值。缺少完整凭据时会生成新密码，因此需要保留既有 Apollo 密码时，请先将其配置到 MoonDrop，或跳过 Apollo。安装 RustDesk 后仍需按自己的授权方式配置访问权限。

管理员 PowerShell 中可执行以下命令进行静默安装。进度写入标准输出和 `%TEMP%\MoonDrop-Setup-*.log`。遇到 Apollo 警告时请查看安装记录，检查被控端「设置 → 安全」中的管理凭据。

```powershell
$setup = Start-Process -FilePath .\target\release\MoonDrop-Setup-x64.exe -ArgumentList '--silent','--no-launch' -PassThru -Wait -WindowStyle Hidden
$setup.ExitCode
```

安装目录、数据目录和接收目录分别使用 `--install-dir`、`--data-dir`、`--target-dir`。可选参数有 `--skip-apollo`、`--skip-rustdesk` 和 `--skip-moonlight`。重新安装时请使用原安装和数据目录。卸载脚本位于安装目录内。

**独立脚本部署**。准备 Windows x64 发行包，或先按下文构建。将配套版本的 `moondrop-daemon.exe`、`moondrop-ui.exe` 放在 `target\release` 或与 `scripts\windows` 中的三个脚本放在同一目录。以下命令均从项目根目录执行。

先在被控端安装 Apollo，配置本机管理账号及名为 `Desktop` 的应用。控制端安装 Moonlight。Sunshine 的兼容性取决于具体管理 API。需要跨网隧道时准备 [EasyTier Windows 包](https://github.com/EasyTier/EasyTier/releases/tag/v2.7.1)，保留同版本驱动和 DLL。需要救援时另装 RustDesk 服务并配置无人值守访问。

普通 PowerShell 即可预览。`-WhatIf` 在管理员校验、文件写入和系统变更前返回。

```powershell
.\scripts\windows\install-moondrop.ps1 -WhatIf
.\scripts\windows\uninstall-moondrop.ps1 -PurgeData -WhatIf
```

**使用要接收文件的 Windows 用户提权打开 64 位 PowerShell**。更换管理员账号会改变桌面和 HKCU 的归属。下面以域名部署的被控端为例。控制端若不运行 Apollo，省略凭据相关参数。无需备站时删掉 `CoordBackupUrl`。

```powershell
$params = @{
    CoordPrimaryUrl = 'https://cn.example.com:29880'
    CoordBackupUrl  = 'https://os.example.com:29880'
    EasyTierBinPath = 'C:\Program Files\EasyTier\easytier-core.exe'
}
$apollo = Get-Credential -Message '输入本机 Apollo Web 管理凭据'
.\scripts\windows\install-moondrop.ps1 @params -ApolloWebUrl 'https://127.0.0.1:47990' -ApolloUser $apollo.UserName -ApolloPass $apollo.GetNetworkCredential().Password
```

裸 IP 用户将上例地址换成真实 IP，执行安装命令前先加入以下参数。仅部署主站时只传一个指纹。

```powershell
$params.CoordCertPins = @((Read-Host '国内站 SHA-256'), (Read-Host '海外站 SHA-256'))
```

| 参数 | 默认值与行为 |
| --- | --- |
| `-InstallDir` / `-DataDir` | `C:\Program Files\MoonDrop` / `C:\ProgramData\MoonDrop`，应使用彼此独立、权限受控的专用本地目录 |
| `-TargetDir` | 安装时用 `[Environment]::GetFolderPath('Desktop')` 解析真实桌面并写入绝对路径。重定向到网络盘、云盘或加密目录时，请选登录前 SYSTEM 可写的本地目录 |
| `-CoordPrimaryUrl` / `-CoordBackupUrl` | 国内在前、海外在后。新装时可稍后在登录页填写。重装时指定主站会重建 URL 列表 |
| `-CoordCertPins` | 自签站点的 64 位十六进制叶证书 SHA-256 列表。切回公共 CA 时传 `-CoordCertPins @()` |
| `-TransferPort` | 默认 `29876`，同时更新双栈监听地址和防火墙规则。不要占用 IPC 端口 `29877` |
| `-EasyTierBinPath` | 可选。也会查找现有安装目录、发行文件旁和 Program Files 下的 EasyTier。首次登录生成 `easytier\easytier.toml` 后由 `MoonDropDaemon` 启动隧道，退出 MoonDrop 账号时停止隧道 |
| `-ApolloWebUrl` / `-ApolloUser` / `-ApolloPass` | 本机管理接口和凭据。未提供的凭据保留。安装通过标准输入合并配置，密码以明文保存在受权限保护的 `daemon.toml` 中 |
| `-SkipServiceStart` | 本轮只部署并注册，暂不启动服务，仍保留开机自启。可用 `Start-Service MoonDropDaemon` 手动启动，已有组网配置时会自动启动隧道 |

安装脚本会检查 Apollo / Sunshine、RustDesk 的服务启动类型，提示缺失项。第三方服务由各自的安装程序管理。仅从可信来源取得程序和驱动。安装用户可读服务数据和 IPC 令牌，能通过本地 API 操作服务。请在受信的单用户设备上部署，不要向其他用户开放数据目录或对外转发 IPC。

### 3. 登录、进入桌面与拖放

1. 在普通用户会话打开 `C:\Program Files\MoonDrop\moondrop-ui.exe`。以后通过当前用户的 `Run\MoonDropUI` 登录自启。首次可选 **邀请码注册**，另一台用 **账号登录** 登录同一账号。
2. 等待设备心跳，检查目标卡片是否在线。点击 **进入桌面**，首次配对请等待几秒。若提示占用，确认对方可中断后再接管。串流失败时可使用 **RustDesk 救场**，目标需已上报 RustDesk ID。
3. 点击目标的 **发文件** 或拖入悬浮投放条。使用补丁版 Moonlight 时也可以直接拖进串流窗口。在传输队列核实完成状态。默认重名文件自动改名，未完成数据保存在接收目录的 `.moondrop-staging`。
4. 默认快捷键为 `Ctrl+Alt+G` 显示或隐藏投放条，`Ctrl+Alt+F` 打开传输，`Ctrl+Alt+L` 切换限速。在设置中可调整允许控制、接收、限速、路由和程序路径。

### 4. 验收、升级与卸载

```powershell
$daemon = Get-CimInstance Win32_Service -Filter "Name='MoonDropDaemon'"
$daemon | Select-Object Name, StartMode, State, PathName
if ($daemon.ProcessId) {
    Get-CimInstance Win32_Process -Filter "Name='easytier-core.exe' AND ParentProcessId=$($daemon.ProcessId)" |
        Select-Object ProcessId, ParentProcessId, ExecutablePath
}
sc.exe qfailure MoonDropDaemon
Get-NetFirewallRule -DisplayName 'MoonDrop P2P Transfer (TCP *)' | Get-NetFirewallPortFilter
$ipc = Get-Content -Raw "$env:ProgramData\MoonDrop\ipc.json" | ConvertFrom-Json
Invoke-RestMethod "http://127.0.0.1:$($ipc.port)/v1/status" -Headers @{Authorization="Bearer $($ipc.token)"} |
    Select-Object logged_in, session_state, active_coord_url, local_easytier_ip, apollo_online
```

在被控端完成登记后**重启并停留在 Windows 登录界面**。用另一台设备确认它上线，发送小文件，登录后检查真实桌面上的文件与哈希。Windows 注销和 MoonDrop 退出账号是两个操作。后者会清除本机登录和组网信息。若失败，先检查服务、目标目录权限、网络和证书指纹，再检查 `services.msc` 中第三方服务的状态。

升级前备份数据目录，等待传输完成。用同一用户、相同目录重跑安装脚本，按需重复自定义端口和接收目录。脚本会停止旧服务和托盘再更新。修改配置文件后重启守护进程。卸载时如有自定义目录，传入原来的 `-InstallDir` 和 `-DataDir`。

```powershell
.\scripts\windows\uninstall-moondrop.ps1
# 只有确定要删除设备身份、证书、登录缓存及 Apollo 凭据时才执行以下命令
.\scripts\windows\uninstall-moondrop.ps1 -PurgeData
```

卸载默认保留数据，不移除第三方软件或已投放的桌面文件。设备退役时还应在同账号的另一台设备上解绑。

## 构建与自动验证

Windows 需要 Rust stable MSVC 工具链、Visual Studio C++ 构建工具、Windows SDK、Git 和 PowerShell。CI 分别构建 Windows 工作区、Linux 协调服务并验证补丁。补丁检查会从 GitHub 浅克隆固定版本到临时目录。

```powershell
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --release --workspace
powershell -NoProfile -ExecutionPolicy Bypass -File patches\moonlight-qt\verify_patch.ps1
```

只验证部署相关 Rust 测试可执行 `cargo test -p moondrop-coord --test deployment -p moondrop-daemon --test install_config`。构建协调服务镜像时在仓库根目录执行 `docker build -f deploy/linux/Dockerfile.coord -t moondrop-coord:local .`。可选 Qt/SDL 原生编译检查及 Windows 便携包构建见[补丁说明](patches/moonlight-qt/README.md)。

### 构建一体化安装包

将可信的 `Apollo-0.4.6.exe`、`MoonlightPortable-x64-6.2.0.zip`、`rustdesk-1.5.5-x86_64.msi` 放入 `target\bundle-cache`。同版本的 `easytier-core.exe` 和 `wintun.dll` 可放在该目录或 `target\release`。脚本默认构建工作区，已有最新 Release 产物时可传 `-SkipBuild`。

```powershell
.\scripts\windows\build-allinone-installer.ps1 -CoordPrimaryUrl 'https://cn.example.com:29880' -CoordBackupUrl 'https://os.example.com:29880'
```

自签证书需要另传 `-CoordCertPins` 字符串数组。也可将 `coord_urls` 和 `coord_cert_pins` 两个 JSON 数组写入缓存目录下的 `prod_endpoints.json`，构建时省略地址参数。输出为 `target\release\MoonDrop-Setup-x64.exe`，可用 `-BundleCacheDir` 和 `-OutputExe` 自定义路径。测试未拼接的安装器时，使用 `moondrop-installer.exe --bundle <可信的负载.zip>`。这个选项会实际安装组件。下列命令只在临时目录中验证成品，不注册服务。

```powershell
$env:MOONDROP_VERIFY_SETUP = (Resolve-Path .\target\release\MoonDrop-Setup-x64.exe).Path
cargo test -p moondrop-installer stage_selected_components_and_optional_release_artifact -- --nocapture
```

## 项目目录

```text
.
├── .dockerignore
├── .gitignore
├── .github/workflows/
│   ├── ci.yml
│   └── build-moonlight-moondrop.yml
├── Cargo.toml
├── Cargo.lock
├── README.md
├── crates/                         每个 crate 均有 Cargo.toml
│   ├── moondrop-core/              src/、tests/，协议、配置、加密、路径与虚拟 tar
│   ├── moondrop-coord/             src/（含 schema.sql）、tests/，协调 API、CLI、快照
│   ├── moondrop-daemon/            src/、tests/、docs/运行说明.md
│   ├── moondrop-installer/         src/、build.rs、app.manifest，Windows 单文件安装器
│   └── moondrop-ui/                src/（含 app/、views/）、tests/
├── deploy/linux/
│   ├── Dockerfile.coord
│   ├── README.md
│   ├── cn-primary/                 coord.toml.example、docker-compose.yml、Caddyfile.example
│   │                               moondrop-coord.service、easytier-relay.service
│   ├── overseas-backup/            与国内目录同名的五个文件，使用 Standby 配置
│   └── tailscale-derp/             Dockerfile.derper、docker-compose.derp.yml、derp-cn-overseas.json
├── patches/moonlight-qt/
│   ├── .gitattributes
│   ├── 0001-moondrop-sdl-dropfile-ipc.patch
│   ├── README.md
│   └── verify_patch.ps1
├── scripts/windows/
│   ├── MoonDrop.Common.ps1
│   ├── build-allinone-installer.ps1
│   ├── install-moondrop.ps1
│   └── uninstall-moondrop.ps1
└── target/                         Cargo 本地生成，发行程序位于 release/
```
